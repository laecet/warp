//! Single sign-on over `OpenID` Connect or SAML. The proxy drives the
//! browser; this module owns the client secret, the state of each attempt,
//! the exchange or the assertion check, and turning claims into a Warp
//! user with roles. Both protocols end in the same place: a map of claims
//! that `claims_to_roles` or `attributes_to_roles` turns into roles.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::Utc;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use warp_backend::Key as StoreKey;
use warp_ca::PublicKey;
use warp_types::{ClaimMapping, Kind, OidcConnector, SamlConnector, Traits, User};

use crate::saml::{self, IdpMetadata};
use crate::service::{AuthService, UserCerts};
use crate::{Error, Result};

const REQUEST_TTL: Duration = Duration::from_secs(600);
/// Label naming the connector that provisions a user.
pub const SSO_LABEL: &str = "warp.dev/sso";
const DISCOVERY_TTL: Duration = Duration::from_secs(600);
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
/// Claims kept as user traits, so roles can template on them.
const TRAIT_CLAIMS: [&str; 4] = ["email", "groups", "name", "preferred_username"];

/// Which protocol a connector or a sign-in attempt speaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsoProtocol {
    #[default]
    Oidc,
    Saml,
}

/// A sign-in provider as the login page lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsoProvider {
    pub name: String,
    pub display: String,
    pub protocol: SsoProtocol,
}

/// One sign-in attempt, kept until the callback or for ten minutes.
#[derive(Debug, Serialize, Deserialize)]
pub struct SsoRequest {
    pub connector: String,
    #[serde(default)]
    pub protocol: SsoProtocol,
    /// `OpenID` Connect: expected in the ID token, and the PKCE verifier.
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub verifier: String,
    /// SAML: the `AuthnRequest` ID the response must answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub public_key: String,
    pub ttl_secs: u64,
    /// Where `wsh login --sso` listens for the result; absent for the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_redirect: Option<String>,
    /// What the proxy that started a console sign-in needs back to open the
    /// session, whichever proxy the provider answers to: the session's key
    /// and the nonce its browser cookie must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SsoSession>,
}

/// A finished sign-in: the certificates, and either where `wsh` waits for
/// them or the console session state the starting proxy left.
#[derive(Clone, Debug)]
pub struct SsoDone {
    pub connector: String,
    pub certs: UserCerts,
    pub client_redirect: Option<String>,
    pub session: Option<SsoSession>,
}

/// A console sign-in's private state, kept with the request for its ten
/// minutes rather than in one proxy's memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoSession {
    /// Seed of the Ed25519 key the certificates are issued to, base64.
    pub key_seed: String,
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: String,
}

/// Discovery documents, key sets and provider metadata, fetched at most
/// every ten minutes.
#[derive(Debug, Default)]
pub struct SsoCache {
    discovery: Mutex<HashMap<String, (Instant, Discovery)>>,
    jwks: Mutex<HashMap<String, (Instant, JwkSet)>>,
    saml: Mutex<HashMap<String, (Instant, IdpMetadata)>>,
}

impl AuthService {
    pub async fn sso_connectors(&self) -> Result<Vec<SsoProvider>> {
        let oidc: Vec<OidcConnector> = self.store().list().await?;
        let saml: Vec<SamlConnector> = self.store().list().await?;
        let mut providers: Vec<SsoProvider> = oidc
            .into_iter()
            .map(|c| SsoProvider {
                display: c.spec.display.clone().unwrap_or_else(|| c.metadata.name.clone()),
                name: c.metadata.name,
                protocol: SsoProtocol::Oidc,
            })
            .chain(saml.into_iter().map(|c| SsoProvider {
                display: c.spec.display.clone().unwrap_or_else(|| c.metadata.name.clone()),
                name: c.metadata.name,
                protocol: SsoProtocol::Saml,
            }))
            .collect();
        providers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(providers)
    }

    /// Starts a sign-in with `connector`: returns the URL to send the
    /// browser to, the state that identifies the attempt, and the protocol
    /// so the proxy knows how the answer will arrive.
    pub async fn sso_start(
        &self,
        connector: &str,
        public_key: &str,
        ttl_secs: u64,
        client_redirect: Option<String>,
        session: Option<SsoSession>,
    ) -> Result<(String, String, SsoProtocol)> {
        PublicKey::from_base64(public_key)?;
        if session.is_some() && client_redirect.is_some() {
            return Err(Error::Sso("a sign-in is for the console or for a client, not both".into()));
        }
        if let Some(redirect) = &client_redirect
            && !is_loopback_redirect(redirect)
        {
            return Err(Error::Sso("client redirect must be a plain http URL on 127.0.0.1, localhost or [::1]".into()));
        }
        let state = random_token();
        let mut request = SsoRequest {
            connector: connector.to_owned(),
            protocol: SsoProtocol::Oidc,
            nonce: String::new(),
            verifier: String::new(),
            request_id: None,
            public_key: public_key.to_owned(),
            ttl_secs,
            client_redirect,
            session,
        };
        let url = if let Some(conn) = self.store().get::<OidcConnector>(connector).await? {
            let discovery = self.discover(&conn).await?;
            request.nonce = random_token();
            request.verifier = random_token();
            let challenge = B64.encode(Sha256::digest(request.verifier.as_bytes()));
            let mut url = url::Url::parse(&discovery.authorization_endpoint).map_err(|e| Error::Invalid {
                kind: Kind::OidcConnector,
                reason: format!("authorization endpoint: {e}"),
            })?;
            url.query_pairs_mut()
                .append_pair("response_type", "code")
                .append_pair("client_id", &conn.spec.client_id)
                .append_pair("redirect_uri", &conn.spec.redirect_url)
                .append_pair("scope", &conn.spec.scopes.join(" "))
                .append_pair("state", &state)
                .append_pair("nonce", &request.nonce)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            url.to_string()
        } else {
            let conn = self
                .store()
                .get::<SamlConnector>(connector)
                .await?
                .ok_or_else(|| Error::Sso(format!("no sign-in provider named {connector}")))?;
            let metadata = self.idp_metadata(&conn).await?;
            let request_id = format!("_{}", random_token());
            request.protocol = SsoProtocol::Saml;
            request.request_id = Some(request_id.clone());
            saml::authn_request(&conn, &metadata, &request_id, &state, Utc::now())?
        };
        self.store()
            .backend()
            .put(sso_key(&state)?, serde_json::to_vec(&request)?, Some(Utc::now() + REQUEST_TTL))
            .await?;
        Ok((url, state, request.protocol))
    }

    /// Finishes a sign-in: exchanges the code or checks the posted
    /// assertion, maps claims to roles, provisions the user and issues
    /// certificates to the key given at the start.
    pub async fn sso_callback(&self, state: &str, code: Option<&str>, saml_response: Option<&str>) -> Result<SsoDone> {
        let key = sso_key(state)?;
        let Some(item) = self.store().backend().get(&key).await? else {
            return Err(Error::InvalidCredentials);
        };
        // The delete is the single-use guarantee: whoever loses the race
        // finds the key gone and is refused.
        self.store().backend().delete(&key).await.map_err(|_| Error::InvalidCredentials)?;
        let request: SsoRequest = serde_json::from_slice(&item.value)?;
        let (claims, mappings, username_claims) = match request.protocol {
            SsoProtocol::Oidc => {
                let code = code.ok_or_else(|| Error::Sso("the provider sent no code".into()))?;
                let conn: OidcConnector = self.store().expect(&request.connector).await?;
                let claims = self.oidc_claims(&conn, &request, code).await?;
                let username_claims = match &conn.spec.username_claim {
                    Some(claim) => vec![claim.clone()],
                    None => vec!["preferred_username".into(), "email".into()],
                };
                (claims, conn.spec.claims_to_roles, username_claims)
            }
            SsoProtocol::Saml => {
                let encoded = saml_response.ok_or_else(|| Error::Sso("the provider posted no SAMLResponse".into()))?;
                let conn: SamlConnector = self.store().expect(&request.connector).await?;
                let metadata = self.idp_metadata(&conn).await?;
                let request_id = request.request_id.as_deref().unwrap_or_default();
                let assertion = saml::verify_response(&conn, &metadata, encoded, request_id, Utc::now())?;
                let mappings = conn
                    .spec
                    .attributes_to_roles
                    .iter()
                    .map(|m| ClaimMapping { claim: m.name.clone(), value: m.value.clone(), roles: m.roles.clone() })
                    .collect();
                let username_claims = match &conn.spec.username_attribute {
                    Some(attribute) => vec![attribute.clone()],
                    None => vec!["email".into(), "nameid".into()],
                };
                (saml::claims_of(&assertion), mappings, username_claims)
            }
        };
        let (certs, client_redirect) = self.provision(&request, &claims, &mappings, &username_claims).await?;
        Ok(SsoDone { connector: request.connector, certs, client_redirect, session: request.session })
    }

    /// Exchanges the code and verifies the ID token it buys.
    async fn oidc_claims(&self, conn: &OidcConnector, request: &SsoRequest, code: &str) -> Result<Claims> {
        let discovery = self.discover(conn).await?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", conn.spec.redirect_url.clone()),
            ("client_id", conn.spec.client_id.clone()),
            ("code_verifier", request.verifier.clone()),
        ];
        if let Some(secret) = &conn.spec.client_secret {
            form.push(("client_secret", secret.clone()));
        }
        let response =
            self.http().post(&discovery.token_endpoint).form(&form).send().await.map_err(|e| upstream(&e))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Sso(format!(
                "token endpoint answered {status}: {}",
                body.chars().take(200).collect::<String>()
            )));
        }
        let token: TokenResponse = response.json().await.map_err(|e| upstream(&e))?;
        self.verify_id_token(conn, &discovery, &token.id_token, &request.nonce).await
    }

    /// Creates or refreshes the user the claims describe and issues the
    /// certificates the attempt asked for.
    async fn provision(
        &self,
        request: &SsoRequest,
        claims: &Claims,
        mappings: &[ClaimMapping],
        username_claims: &[String],
    ) -> Result<(UserCerts, Option<String>)> {
        let username = username_of(username_claims, claims)?;
        let roles = roles_of(mappings, claims);
        if roles.is_empty() {
            return Err(Error::Sso(format!("no role mapping matched for {username}")));
        }
        let mut traits = Traits::new();
        for (claim, value) in claims {
            if TRAIT_CLAIMS.contains(&claim.as_str()) {
                let values = claim_strings(value);
                if !values.is_empty() {
                    traits.insert(claim.clone(), values);
                }
            }
        }
        let existing: Option<User> = self.store().get(&username).await?;
        if existing.as_ref().is_some_and(|u| u.spec.disabled) {
            return Err(Error::UserDisabled(username));
        }
        // An account created locally or through another connector is not
        // this provider's to claim, whatever the claims say.
        if let Some(user) = &existing
            && user.metadata.labels.get(SSO_LABEL).map(String::as_str) != Some(request.connector.as_str())
        {
            return Err(Error::Sso(format!(
                "user {username} exists and is not managed by connector {}",
                request.connector
            )));
        }
        let mut user = existing.unwrap_or_else(|| User::new(&username, Vec::<String>::new()));
        user.spec.roles = roles;
        for (k, v) in traits {
            user.spec.traits.insert(k, v);
        }
        user.metadata.labels.insert(SSO_LABEL.into(), request.connector.clone());
        self.store().upsert(&user).await?;
        let public_key = PublicKey::from_base64(&request.public_key)?;
        let certs = self.issue_user_certs(&username, public_key, Duration::from_secs(request.ttl_secs.max(1))).await?;
        Ok((certs, request.client_redirect.clone()))
    }

    /// The metadata a SAML connector points at, from the cache when fresh.
    pub async fn idp_metadata(&self, conn: &SamlConnector) -> Result<IdpMetadata> {
        if let Some(inline) = &conn.spec.idp_metadata {
            return saml::parse_metadata(inline);
        }
        let url = conn.spec.idp_metadata_url.clone().unwrap_or_default();
        if let Some((at, cached)) = self.sso_cache().saml.lock().expect("sso cache").get(&url)
            && at.elapsed() < DISCOVERY_TTL
        {
            return Ok(cached.clone());
        }
        let text = self
            .http()
            .get(&url)
            .send()
            .await
            .map_err(|e| upstream(&e))?
            .error_for_status()
            .map_err(|e| upstream(&e))?
            .text()
            .await
            .map_err(|e| upstream(&e))?;
        let metadata = saml::parse_metadata(&text)?;
        self.sso_cache().saml.lock().expect("sso cache").insert(url, (Instant::now(), metadata.clone()));
        Ok(metadata)
    }

    async fn discover(&self, conn: &OidcConnector) -> Result<Discovery> {
        let issuer = conn.spec.issuer.trim_end_matches('/').to_owned();
        if let Some((at, cached)) = self.sso_cache().discovery.lock().expect("sso cache").get(&issuer)
            && at.elapsed() < DISCOVERY_TTL
        {
            return Ok(cached.clone());
        }
        let url = format!("{issuer}/.well-known/openid-configuration");
        let discovery: Discovery =
            self.http().get(&url).send().await.map_err(|e| upstream(&e))?.json().await.map_err(|e| upstream(&e))?;
        self.sso_cache().discovery.lock().expect("sso cache").insert(issuer, (Instant::now(), discovery.clone()));
        Ok(discovery)
    }

    async fn jwks(&self, discovery: &Discovery, refresh: bool) -> Result<JwkSet> {
        if !refresh
            && let Some((at, cached)) = self.sso_cache().jwks.lock().expect("sso cache").get(&discovery.jwks_uri)
            && at.elapsed() < DISCOVERY_TTL
        {
            return Ok(cached.clone());
        }
        let set: JwkSet = self
            .http()
            .get(&discovery.jwks_uri)
            .send()
            .await
            .map_err(|e| upstream(&e))?
            .json()
            .await
            .map_err(|e| upstream(&e))?;
        self.sso_cache()
            .jwks
            .lock()
            .expect("sso cache")
            .insert(discovery.jwks_uri.clone(), (Instant::now(), set.clone()));
        Ok(set)
    }

    async fn verify_id_token(
        &self,
        conn: &OidcConnector,
        discovery: &Discovery,
        id_token: &str,
        nonce: &str,
    ) -> Result<Claims> {
        let header = jsonwebtoken::decode_header(id_token).map_err(|e| Error::Sso(format!("id token header: {e}")))?;
        let mut set = self.jwks(discovery, false).await?;
        let mut jwk = find_key(&set, header.kid.as_deref());
        if jwk.is_none() {
            set = self.jwks(discovery, true).await?;
            jwk = find_key(&set, header.kid.as_deref());
        }
        let jwk = jwk.ok_or_else(|| Error::Sso("id token signed by an unknown key".into()))?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|e| Error::Sso(format!("jwk: {e}")))?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[conn.spec.client_id.as_str()]);
        let issuer = conn.spec.issuer.trim_end_matches('/');
        validation.set_issuer(&[issuer, &format!("{issuer}/")]);
        let data = jsonwebtoken::decode::<Claims>(id_token, &key, &validation)
            .map_err(|e| Error::Sso(format!("id token rejected: {e}")))?;
        if data.claims.get("nonce").and_then(|n| n.as_str()) != Some(nonce) {
            return Err(Error::Sso("id token nonce does not match".into()));
        }
        Ok(data.claims)
    }
}

/// Claims from an ID token or attributes from an assertion: strings, lists
/// of strings, or booleans.
pub type Claims = serde_json::Map<String, serde_json::Value>;

fn find_key(set: &JwkSet, kid: Option<&str>) -> Option<jsonwebtoken::jwk::Jwk> {
    match kid {
        Some(kid) => set.find(kid).cloned(),
        None => set.keys.first().cloned(),
    }
}

/// The string values of a claim, however it was encoded.
fn claim_strings(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        serde_json::Value::Bool(b) => vec![b.to_string()],
        _ => Vec::new(),
    }
}

/// The first non-empty candidate claim, lowercased, as the username.
fn username_of(candidates: &[String], claims: &Claims) -> Result<String> {
    for claim in candidates {
        if let Some(value) = claims.get(claim).and_then(|v| claim_strings(v).into_iter().find(|s| !s.is_empty())) {
            let name = value.to_ascii_lowercase();
            warp_types::metadata::validate_name(&name)
                .map_err(|e| Error::Sso(format!("claim {claim} {value:?} is not a valid username: {e}")))?;
            return Ok(name);
        }
    }
    Err(Error::Sso(format!("no usable username in claims {}", candidates.join(", "))))
}

/// Roles from every mapping whose claim matches, deduplicated and sorted.
pub fn roles_of(mappings: &[ClaimMapping], claims: &Claims) -> Vec<String> {
    let mut roles: Vec<String> = Vec::new();
    for mapping in mappings {
        let Some(value) = claims.get(&mapping.claim) else { continue };
        let values = claim_strings(value);
        if mapping.value == "*" || values.contains(&mapping.value) {
            roles.extend(mapping.roles.iter().cloned());
        }
    }
    roles.sort();
    roles.dedup();
    roles
}

/// Whether `redirect` can only reach a listener on this machine: `http`
/// to a loopback host with a port and no credentials in the URL.
pub fn is_loopback_redirect(redirect: &str) -> bool {
    let Ok(url) = url::Url::parse(redirect) else { return false };
    url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
        && url.port().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

fn sso_key(state: &str) -> Result<StoreKey> {
    StoreKey::new(["sso", state]).map_err(|e| Error::Invalid { kind: Kind::OidcConnector, reason: e.to_string() })
}

fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    B64.encode(bytes)
}

fn upstream(err: &reqwest::Error) -> Error {
    Error::Sso(format!("identity provider: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping(claim: &str, value: &str, roles: &[&str]) -> ClaimMapping {
        ClaimMapping {
            claim: claim.into(),
            value: value.into(),
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        }
    }

    #[test]
    fn claims_map_to_roles_by_value_list_membership_or_wildcard() {
        let mappings = [
            mapping("groups", "platform", &["admin"]),
            mapping("email_verified", "true", &["dev"]),
            mapping("email", "*", &["dev", "viewer"]),
        ];
        let claims = serde_json::json!({"groups": ["eng", "platform"], "email_verified": true, "email": "a@b.c"});
        assert_eq!(roles_of(&mappings, claims.as_object().unwrap()), ["admin", "dev", "viewer"]);
        let none = serde_json::json!({"groups": ["eng"]});
        assert!(roles_of(&mappings, none.as_object().unwrap()).is_empty());
    }

    #[test]
    fn only_real_loopback_redirects_pass() {
        assert!(is_loopback_redirect("http://127.0.0.1:4321/callback?state=x"));
        assert!(is_loopback_redirect("http://localhost:4321/cb"));
        assert!(is_loopback_redirect("http://[::1]:4321/cb"));
        assert!(!is_loopback_redirect("http://127.0.0.1:1@evil.test/"));
        assert!(!is_loopback_redirect("https://127.0.0.1:4321/"));
        assert!(!is_loopback_redirect("http://127.0.0.1.evil.test:80/"));
        assert!(!is_loopback_redirect("http://127.0.0.1/no-port"));
        assert!(!is_loopback_redirect("http://user:pw@localhost:1/"));
    }

    #[test]
    fn username_takes_the_first_candidate_present_and_lowercases() {
        let oidc = ["preferred_username".to_owned(), "email".to_owned()];
        let claims = serde_json::json!({"preferred_username": "Alice", "email": "alice@example.com"});
        assert_eq!(username_of(&oidc, claims.as_object().unwrap()).unwrap(), "alice");
        let email_only = serde_json::json!({"email": "Bob@Example.com"});
        assert_eq!(username_of(&oidc, email_only.as_object().unwrap()).unwrap(), "bob@example.com");
        let bad = serde_json::json!({"preferred_username": "no spaces allowed"});
        assert!(username_of(&oidc, bad.as_object().unwrap()).is_err());
        let saml = ["email".to_owned(), "nameid".to_owned()];
        let listed = serde_json::json!({"email": [], "nameid": ["Carol@Example.com"]});
        assert_eq!(username_of(&saml, listed.as_object().unwrap()).unwrap(), "carol@example.com");
    }

    #[test]
    fn old_requests_without_a_protocol_are_oidc() {
        let stored =
            serde_json::json!({"connector": "okta", "nonce": "n", "verifier": "v", "public_key": "k", "ttl_secs": 1});
        let request: SsoRequest = serde_json::from_value(stored).unwrap();
        assert_eq!(request.protocol, SsoProtocol::Oidc);
    }
}
