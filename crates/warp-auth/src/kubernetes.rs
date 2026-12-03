//! Joining with a Kubernetes service account. The joining pod presents the
//! token the kubelet projected for it; the auth service, running in the
//! same cluster, asks the API server whose token it is (`TokenReview`) and
//! matches the answer against the token's rules. Nothing is shared ahead
//! of time: the service account is the identity.
//!
//! A service in another cluster joins the same way, but its token names
//! the cluster's OIDC issuer: the auth service then checks the token's
//! signature against the keys that issuer publishes ([`IssuerVerifier`]),
//! with no route to that cluster's API server needed.
//!
//! The same client lets the auth service publish its host CA as a
//! `ConfigMap`, so pods that join this way can verify it on first contact.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

/// Where the kubelet mounts a pod's own credentials for the API server.
pub const SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Where the chart projects the token a service joins with: audience set to
/// the cluster name, so the API server's own token cannot be replayed here.
pub const JOIN_TOKEN_FILE: &str = "/var/run/secrets/warp/token";

#[derive(Debug, thiserror::Error)]
pub enum KubernetesError {
    #[error("not running in a Kubernetes pod: {0}")]
    NotInCluster(String),
    #[error("API server: {0}")]
    Api(String),
    #[error("token review refused: {0}")]
    Refused(String),
}

/// The service account a reviewed token belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceAccount {
    pub namespace: String,
    pub name: String,
}

impl ServiceAccount {
    /// `system:serviceaccount:<namespace>:<name>`, as the API server names it.
    pub fn parse(username: &str) -> Option<Self> {
        let rest = username.strip_prefix("system:serviceaccount:")?;
        let (namespace, name) = rest.split_once(':')?;
        (!namespace.is_empty() && !name.is_empty() && !name.contains(':'))
            .then(|| Self { namespace: namespace.to_owned(), name: name.to_owned() })
    }
}

/// Asks the API server who a token belongs to. A trait so tests can stand
/// in for the API server.
#[async_trait::async_trait]
pub trait TokenReviewer: Send + Sync + std::fmt::Debug {
    /// The account behind `token`, which must be meant for `audience`.
    async fn review(&self, token: &str, audience: &str) -> Result<ServiceAccount, KubernetesError>;
}

/// The API server of the cluster this process runs in, reached with the
/// pod's own service account.
#[derive(Debug)]
pub struct InCluster {
    base: String,
    token_path: PathBuf,
    http: reqwest::Client,
}

impl InCluster {
    /// Present when the kubelet mounted service account credentials and set
    /// the API server's address; absent outside a pod.
    pub fn detect() -> Result<Self, KubernetesError> {
        Self::from_env(Path::new(SERVICE_ACCOUNT_DIR))
    }

    fn from_env(dir: &Path) -> Result<Self, KubernetesError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| KubernetesError::NotInCluster("KUBERNETES_SERVICE_HOST is not set".into()))?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        let ca = std::fs::read(dir.join("ca.crt"))
            .map_err(|e| KubernetesError::NotInCluster(format!("{}/ca.crt: {e}", dir.display())))?;
        let ca = reqwest::Certificate::from_pem(&ca).map_err(|e| KubernetesError::NotInCluster(e.to_string()))?;
        let http = reqwest::Client::builder()
            .add_root_certificate(ca)
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| KubernetesError::Api(e.to_string()))?;
        let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
        Ok(Self { base: format!("https://{host}:{port}"), token_path: dir.join("token"), http })
    }

    /// The pod's own token, read on each use: the kubelet rotates it.
    fn own_token(&self) -> Result<String, KubernetesError> {
        read_token(&self.token_path)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(reqwest::StatusCode, serde_json::Value), KubernetesError> {
        let mut request = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(self.own_token()?);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|e| KubernetesError::Api(e.to_string()))?;
        let status = response.status();
        let value: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
        Ok((status, value))
    }

    /// Writes `data` to the `ConfigMap` `name` in `namespace`, creating it or
    /// replacing its data. Needs `get`, `create` and `update` on configmaps.
    pub async fn put_configmap(
        &self,
        namespace: &str,
        name: &str,
        data: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), KubernetesError> {
        let body = serde_json::json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": { "name": name, "namespace": namespace },
            "data": data,
        });
        let path = format!("/api/v1/namespaces/{namespace}/configmaps");
        let (status, value) = self.call(reqwest::Method::POST, &path, Some(&body)).await?;
        match status {
            s if s.is_success() => Ok(()),
            reqwest::StatusCode::CONFLICT => {
                let (status, value) = self.call(reqwest::Method::PUT, &format!("{path}/{name}"), Some(&body)).await?;
                if status.is_success() { Ok(()) } else { Err(api_error(status, &value)) }
            }
            _ => Err(api_error(status, &value)),
        }
    }
}

#[async_trait::async_trait]
impl TokenReviewer for InCluster {
    async fn review(&self, token: &str, audience: &str) -> Result<ServiceAccount, KubernetesError> {
        let body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
            "spec": { "token": token, "audiences": [audience] },
        });
        let (status, value) =
            self.call(reqwest::Method::POST, "/apis/authentication.k8s.io/v1/tokenreviews", Some(&body)).await?;
        if !status.is_success() {
            return Err(api_error(status, &value));
        }
        let review: TokenReviewStatus = serde_json::from_value(value["status"].clone())
            .map_err(|e| KubernetesError::Api(format!("token review response: {e}")))?;
        check(&review, audience)
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct TokenReviewStatus {
    #[serde(default)]
    authenticated: bool,
    #[serde(default)]
    user: ReviewedUser,
    #[serde(default)]
    audiences: Vec<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct ReviewedUser {
    #[serde(default)]
    username: String,
}

/// What a `TokenReview` answer must say for the token to count.
fn check(review: &TokenReviewStatus, audience: &str) -> Result<ServiceAccount, KubernetesError> {
    if !review.authenticated {
        return Err(KubernetesError::Refused(review.error.clone().unwrap_or_else(|| "not authenticated".into())));
    }
    // A token for another audience, such as the API server itself, could
    // be one a pod hands to anyone; only one minted for us is accepted.
    if !review.audiences.iter().any(|a| a == audience) {
        return Err(KubernetesError::Refused(format!("token is not meant for audience {audience:?}")));
    }
    ServiceAccount::parse(&review.user.username)
        .ok_or_else(|| KubernetesError::Refused(format!("{:?} is not a service account", review.user.username)))
}

fn api_error(status: reqwest::StatusCode, value: &serde_json::Value) -> KubernetesError {
    let message = value["message"].as_str().unwrap_or_default();
    KubernetesError::Api(format!("{status} {message}").trim().to_owned())
}

/// How long an issuer's keys are trusted before they are fetched again.
const ISSUER_KEYS_TTL: Duration = Duration::from_secs(3600);
/// The least time between two fetches for the same issuer, so tokens naming
/// unknown keys cannot make the auth service hammer it.
const ISSUER_MIN_REFETCH: Duration = Duration::from_secs(60);
/// What Kubernetes signs service account tokens with. HMAC is absent on
/// purpose: a published key must never double as a shared secret.
const ISSUER_ALGORITHMS: [Algorithm; 5] =
    [Algorithm::RS256, Algorithm::RS384, Algorithm::RS512, Algorithm::ES256, Algorithm::ES384];

/// Checks service account tokens of other clusters against the keys their
/// issuers publish through OIDC discovery.
#[derive(Debug)]
pub struct IssuerVerifier {
    http: reqwest::Client,
    keys: Mutex<HashMap<String, (Instant, JwkSet)>>,
}

#[derive(Deserialize)]
struct IssuerDiscovery {
    issuer: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct ServiceAccountClaims {
    sub: String,
}

impl IssuerVerifier {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http, keys: Mutex::new(HashMap::new()) }
    }

    /// The service account `token` belongs to, if `issuer` signed it for
    /// `audience` and it has not expired.
    pub async fn verify(&self, token: &str, issuer: &str, audience: &str) -> Result<ServiceAccount, KubernetesError> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|e| KubernetesError::Refused(format!("token header: {e}")))?;
        let mut set = self.keys(issuer, false).await?;
        let mut jwk = signing_key(&set, header.kid.as_deref());
        if jwk.is_none() {
            set = self.keys(issuer, true).await?;
            jwk = signing_key(&set, header.kid.as_deref());
        }
        let jwk =
            jwk.ok_or_else(|| KubernetesError::Refused(format!("token signed by a key {issuer} does not publish")))?;
        verify_signed(&jwk, header.alg, token, issuer, audience)
    }

    /// Trusts `set` as `issuer`'s keys without fetching them.
    #[cfg(test)]
    pub(crate) fn seed(&self, issuer: &str, set: JwkSet) {
        self.keys.lock().expect("issuer keys").insert(issuer.trim_end_matches('/').to_owned(), (Instant::now(), set));
    }

    async fn keys(&self, issuer: &str, refresh: bool) -> Result<JwkSet, KubernetesError> {
        let issuer = issuer.trim_end_matches('/');
        if let Some((at, set)) = self.keys.lock().expect("issuer keys").get(issuer)
            && (at.elapsed() < ISSUER_MIN_REFETCH || (!refresh && at.elapsed() < ISSUER_KEYS_TTL))
        {
            return Ok(set.clone());
        }
        let api = |e: reqwest::Error| KubernetesError::Api(format!("{issuer}: {e}"));
        let discovery: IssuerDiscovery = self
            .http
            .get(format!("{issuer}/.well-known/openid-configuration"))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(api)?
            .json()
            .await
            .map_err(api)?;
        // A discovery document speaking for another issuer would let its
        // keys vouch for this one.
        if discovery.issuer.trim_end_matches('/') != issuer {
            return Err(KubernetesError::Api(format!("{issuer} describes issuer {:?}", discovery.issuer)));
        }
        let set: JwkSet = self
            .http
            .get(&discovery.jwks_uri)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(api)?
            .json()
            .await
            .map_err(api)?;
        self.keys.lock().expect("issuer keys").insert(issuer.to_owned(), (Instant::now(), set.clone()));
        Ok(set)
    }
}

/// The key a token names, or the issuer's only key when it names none.
fn signing_key(set: &JwkSet, kid: Option<&str>) -> Option<Jwk> {
    match kid {
        Some(kid) => set.find(kid).cloned(),
        None if set.keys.len() == 1 => set.keys.first().cloned(),
        None => None,
    }
}

/// Checks `token` against `jwk` and reads the service account it names.
fn verify_signed(
    jwk: &Jwk,
    alg: Algorithm,
    token: &str,
    issuer: &str,
    audience: &str,
) -> Result<ServiceAccount, KubernetesError> {
    if !ISSUER_ALGORITHMS.contains(&alg) {
        return Err(KubernetesError::Refused(format!("token signed with {alg:?}")));
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|e| KubernetesError::Refused(format!("issuer key: {e}")))?;
    let mut validation = Validation::new(alg);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.set_audience(&[audience]);
    let issuer = issuer.trim_end_matches('/');
    validation.set_issuer(&[issuer, &format!("{issuer}/")]);
    let data = jsonwebtoken::decode::<ServiceAccountClaims>(token, &key, &validation)
        .map_err(|e| KubernetesError::Refused(format!("token rejected: {e}")))?;
    ServiceAccount::parse(&data.claims.sub)
        .ok_or_else(|| KubernetesError::Refused(format!("{:?} is not a service account", data.claims.sub)))
}

/// A projected service account token from `path`.
pub fn read_token(path: &Path) -> Result<String, KubernetesError> {
    let token =
        std::fs::read_to_string(path).map_err(|e| KubernetesError::NotInCluster(format!("{}: {e}", path.display())))?;
    let token = token.trim();
    if token.is_empty() {
        return Err(KubernetesError::NotInCluster(format!("{} is empty", path.display())));
    }
    Ok(token.to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) mod issuer {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use jsonwebtoken::{EncodingKey, Header};
        use rsa::pkcs8::EncodePrivateKey;
        use rsa::rand_core::{CryptoRng, RngCore};
        use rsa::traits::PublicKeyParts;

        use super::super::*;

        const ISSUER: &str = "https://oidc.example.com/tenant/cluster/";
        const AUDIENCE: &str = "warp-cluster";

        /// Deterministic bytes, enough to make a test key without a system RNG.
        struct Counter(u64);
        impl RngCore for Counter {
            fn next_u32(&mut self) -> u32 {
                u32::try_from(self.next_u64() >> 32).expect("fits")
            }
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                self.0
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                for chunk in dest.chunks_mut(8) {
                    let bytes = self.next_u64().to_le_bytes();
                    chunk.copy_from_slice(&bytes[..chunk.len()]);
                }
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
                self.fill_bytes(dest);
                Ok(())
            }
        }
        impl CryptoRng for Counter {}

        pub(crate) struct Signer {
            encoding: EncodingKey,
            pub(crate) jwk: Jwk,
        }

        pub(crate) fn signer(seed: u64, kid: &str) -> Signer {
            let key = rsa::RsaPrivateKey::new(&mut Counter(seed), 1024).expect("test key");
            let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).expect("pem");
            let jwk = serde_json::from_value(serde_json::json!({
                "kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
                "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
            }))
            .expect("jwk");
            Signer { encoding: EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key"), jwk }
        }

        pub(crate) fn token(signer: &Signer, claims: &serde_json::Value) -> String {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = signer.jwk.common.key_id.clone();
            jsonwebtoken::encode(&header, claims, &signer.encoding).expect("sign")
        }

        pub(crate) fn claims(iss: &str, aud: &str, sub: &str, exp_in: i64) -> serde_json::Value {
            let now = chrono::Utc::now().timestamp();
            serde_json::json!({"iss": iss, "aud": [aud], "sub": sub, "iat": now, "exp": now + exp_in})
        }

        const AGENT: &str = "system:serviceaccount:warp:warp-agent";

        #[test]
        fn a_token_from_the_issuer_for_us_names_its_service_account() {
            let key = signer(1, "a");
            let good = token(&key, &claims(ISSUER, AUDIENCE, AGENT, 600));
            let account = verify_signed(&key.jwk, Algorithm::RS256, &good, ISSUER, AUDIENCE).unwrap();
            assert_eq!(account, ServiceAccount { namespace: "warp".into(), name: "warp-agent".into() });
            // The issuer is matched with or without its trailing slash.
            verify_signed(&key.jwk, Algorithm::RS256, &good, ISSUER.trim_end_matches('/'), AUDIENCE).unwrap();
        }

        #[test]
        fn tokens_for_others_from_others_or_expired_are_refused() {
            let key = signer(1, "a");
            let check = |claims: &serde_json::Value| {
                verify_signed(&key.jwk, Algorithm::RS256, &token(&key, claims), ISSUER, AUDIENCE)
            };
            assert!(
                check(&claims(ISSUER, "https://kubernetes.default.svc", AGENT, 600)).is_err(),
                "API server audience"
            );
            assert!(check(&claims("https://oidc.example.com/other/", AUDIENCE, AGENT, 600)).is_err(), "other issuer");
            assert!(check(&claims(ISSUER, AUDIENCE, AGENT, -600)).is_err(), "expired");
            assert!(check(&claims(ISSUER, AUDIENCE, "system:node:aks-1", 600)).is_err(), "not a service account");
            let other = signer(2, "a");
            let forged = token(&other, &claims(ISSUER, AUDIENCE, AGENT, 600));
            assert!(verify_signed(&key.jwk, Algorithm::RS256, &forged, ISSUER, AUDIENCE).is_err(), "other key");
        }

        #[test]
        fn hmac_is_never_accepted() {
            let key = signer(1, "a");
            let hmac = jsonwebtoken::encode(
                &Header::new(Algorithm::HS256),
                &claims(ISSUER, AUDIENCE, AGENT, 600),
                &EncodingKey::from_secret(b"published-key-material"),
            )
            .expect("sign");
            assert!(verify_signed(&key.jwk, Algorithm::HS256, &hmac, ISSUER, AUDIENCE).is_err());
        }

        #[test]
        fn a_token_without_a_key_id_needs_a_single_published_key() {
            let a = signer(1, "a");
            let b = signer(2, "b");
            let one = JwkSet { keys: vec![a.jwk.clone()] };
            let two = JwkSet { keys: vec![a.jwk.clone(), b.jwk.clone()] };
            assert!(signing_key(&one, None).is_some());
            assert!(signing_key(&two, None).is_none());
            assert_eq!(signing_key(&two, Some("b")).and_then(|k| k.common.key_id), Some("b".into()));
            assert!(signing_key(&two, Some("c")).is_none());
        }
    }

    #[test]
    fn service_account_names_parse() {
        let sa = ServiceAccount::parse("system:serviceaccount:warp:warp-hub-proxy").unwrap();
        assert_eq!(sa, ServiceAccount { namespace: "warp".into(), name: "warp-hub-proxy".into() });
        assert!(ServiceAccount::parse("system:node:ip-10-0-0-1").is_none());
        assert!(ServiceAccount::parse("system:serviceaccount::x").is_none());
        assert!(ServiceAccount::parse("system:serviceaccount:warp:").is_none());
    }

    #[test]
    fn reviews_need_authentication_and_our_audience() {
        let good = TokenReviewStatus {
            authenticated: true,
            user: ReviewedUser { username: "system:serviceaccount:warp:proxy".into() },
            audiences: vec!["warp".into()],
            error: None,
        };
        assert_eq!(check(&good, "warp").unwrap().name, "proxy");
        let wrong_audience = TokenReviewStatus { audiences: vec!["https://kubernetes.default.svc".into()], ..good };
        assert!(matches!(check(&wrong_audience, "warp"), Err(KubernetesError::Refused(_))));
        let unauthenticated =
            TokenReviewStatus { authenticated: false, error: Some("expired".into()), ..Default::default() };
        assert!(check(&unauthenticated, "warp").unwrap_err().to_string().contains("expired"));
        let not_sa = TokenReviewStatus {
            authenticated: true,
            user: ReviewedUser { username: "alice".into() },
            audiences: vec!["warp".into()],
            error: None,
        };
        assert!(check(&not_sa, "warp").is_err());
    }

    #[test]
    fn outside_a_pod_is_detected() {
        let dir = std::env::temp_dir().join(format!("warp-k8s-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(matches!(read_token(&dir.join("missing")), Err(KubernetesError::NotInCluster(_))));
        std::fs::write(dir.join("token"), "  tok \n").unwrap();
        assert_eq!(read_token(&dir.join("token")).unwrap(), "tok");
        std::fs::write(dir.join("empty"), "\n").unwrap();
        assert!(read_token(&dir.join("empty")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
