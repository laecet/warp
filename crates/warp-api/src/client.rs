use std::sync::Arc;

use reqwest::StatusCode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::de::DeserializeOwned;
use warp_types::{Kind, SystemRole};

use crate::types::*;

fn tls_err(err: impl std::fmt::Display) -> ClientError {
    ClientError::Tls(err.to_string())
}

/// Verifies the server against the CA it presents, provided that CA
/// matches a pin given out of band: how a first login or join trusts a
/// cluster before holding its CA. Every Warp service sends its host CA
/// after its own certificate, so the pinned certificate is right there.
#[derive(Debug)]
struct PinnedCa {
    pin: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates.last().unwrap_or(end_entity);
        let presented = pin_of(ca);
        if presented != self.pin {
            return Err(rustls::Error::General(format!("the server's CA pin is {presented}, not {}", self.pin)));
        }
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone().into_owned()).map_err(|e| rustls::Error::General(e.to_string()))?;
        let verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(e.to_string()))?;
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{message}")]
    Api { status: StatusCode, message: String },
    #[error("request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("tls setup: {0}")]
    Tls(String),
}

impl ClientError {
    pub fn is_mfa_required(&self) -> bool {
        matches!(self, ClientError::Api { status: StatusCode::UNAUTHORIZED, message } if message.contains("second factor"))
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Accepts any server certificate. Only for upstreams an operator marked
/// `insecure_skip_verify`; never for Warp's own services.
#[derive(Debug)]
struct AcceptAnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A verifier that accepts any server certificate, for upstreams whose
/// configuration says to skip verification.
pub fn accept_any_server(provider: Arc<CryptoProvider>) -> Arc<dyn ServerCertVerifier> {
    Arc::new(AcceptAnyServer(provider))
}

/// How the client decides whether to trust a Warp service.
#[derive(Clone, Debug)]
pub enum Trust {
    /// Verify against this host CA PEM.
    Ca(String),
    /// Verify against the CA the server presents, if its SHA-256 pin is
    /// this one (`sha256:…`, from `wctl ca pin`). For the first login or
    /// join; the CA received then is kept from there on.
    Pin(String),
}

/// The pin of a CA certificate (PEM): `sha256:` and the hex digest of its
/// DER encoding.
pub fn ca_pin(ca_pem: &str) -> Result<String> {
    let cert = CertificateDer::pem_slice_iter(ca_pem.as_bytes()).next().ok_or_else(|| tls_err("no certificate"))?;
    Ok(pin_of(&cert.map_err(tls_err)?))
}

fn pin_of(cert: &CertificateDer<'_>) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(cert.as_ref());
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// TLS for talking to a Warp service: `trust` decides which server
/// certificates to accept, `identity` is the client certificate and key,
/// `alpn` names the service wanted ([`ALPN_AUTH`] or [`ALPN_PROXY`]) so the
/// proxy's single port knows where the connection goes.
///
/// Built directly rather than through the platform verifier: Apple's
/// verifier rejects Ed25519 certificates, and the cluster's host CA is the
/// only root that should ever be trusted.
pub fn tls_config(trust: &Trust, identity: Option<(&str, &str)>, alpn: &str) -> Result<ClientConfig> {
    crate::tls::init_crypto();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder =
        ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(tls_err)?;
    let builder = match trust {
        Trust::Ca(pem) => {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(cert.map_err(tls_err)?).map_err(tls_err)?;
            }
            builder.with_root_certificates(roots)
        }
        Trust::Pin(pin) => {
            builder.dangerous().with_custom_certificate_verifier(Arc::new(PinnedCa { pin: pin.clone(), provider }))
        }
    };
    let mut config = match identity {
        Some((cert_pem, key_pem)) => {
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<std::result::Result<_, _>>()
                .map_err(tls_err)?;
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(tls_err)?;
            builder.with_client_auth_cert(chain, key).map_err(tls_err)?
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    Ok(config)
}

/// Talks to a Warp service over mutual TLS. Every request is HTTP/1.1: the
/// ALPN value is spent on naming the service, and `Upgrade` needs 1.1 anyway.
#[derive(Clone, Debug)]
pub struct Client {
    base: String,
    http: reqwest::Client,
}

impl Client {
    /// An unauthenticated client for the auth service: login, join, CA.
    pub fn anonymous(base_url: &str, trust: &Trust) -> Result<Self> {
        Self::build(base_url, trust, None, ALPN_AUTH)
    }

    /// A client for the auth service, authenticating with a certificate the
    /// cluster issued. `base_url` may be the proxy, which passes it through.
    pub fn with_identity(base_url: &str, trust: &Trust, cert_pem: &str, key_pem: &str) -> Result<Self> {
        Self::build(base_url, trust, Some((cert_pem, key_pem)), ALPN_AUTH)
    }

    /// A client for the proxy's own API, with the same certificate.
    pub fn proxy(base_url: &str, trust: &Trust, cert_pem: &str, key_pem: &str) -> Result<Self> {
        Self::build(base_url, trust, Some((cert_pem, key_pem)), ALPN_PROXY)
    }

    fn build(base_url: &str, trust: &Trust, identity: Option<(&str, &str)>, alpn: &str) -> Result<Self> {
        let config = tls_config(trust, identity, alpn)?;
        let http = reqwest::Client::builder().tls_backend_preconfigured(config).http1_only().build()?;
        Ok(Self { base: base_url.trim_end_matches('/').to_owned(), http })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Asks a proxy how to reach its cluster, trusting the platform's
    /// certificate store the way a browser does: the console's certificate is
    /// publicly trusted, the CA returned is what everything else verifies
    /// against. Fails against a self-signed console; `--ca-pin` or `--ca`
    /// covers that case.
    pub async fn find(url: &str) -> Result<FindResponse> {
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build()?;
        let url = format!("{}{FIND_PATH}", url.trim_end_matches('/'));
        let response = http.get(&url).send().await?;
        if !response.status().is_success() {
            return Err(ClientError::Api {
                status: response.status(),
                message: format!("{url}: {}", response.status()),
            });
        }
        Ok(response.json().await?)
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<UserCertsResponse> {
        self.json(self.http.post(self.url("/v1/login")).json(req)).await
    }

    /// A client for a leaf cluster reached through a root proxy: the
    /// connection goes to `root_url`'s address but names `sni_host`, which
    /// the root forwards by. `trust` is the leaf's host CA.
    pub async fn via(
        sni_host: &str,
        root_url: &str,
        trust: &Trust,
        identity: Option<(&str, &str)>,
        alpn: &str,
    ) -> Result<Self> {
        let authority = root_url.trim_start_matches("https://").split('/').next().unwrap_or_default();
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_owned(), p.parse::<u16>().unwrap_or(443)),
            _ => (authority.to_owned(), 443),
        };
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| ClientError::Tls(format!("resolve {host}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(ClientError::Tls(format!("{host} resolves to nothing")));
        }
        let config = tls_config(trust, identity, alpn)?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(config)
            .http1_only()
            .resolve_to_addrs(sni_host, &addrs)
            .build()?;
        Ok(Self { base: format!("https://{sni_host}:{port}"), http })
    }

    /// Asks a root to trust the calling leaf; see `/v1/trusted-clusters`.
    pub async fn trust_join(&self, req: &TrustJoinRequest) -> Result<TrustJoinResponse> {
        self.json(self.http.post(self.url("/v1/trusted-clusters")).json(req)).await
    }

    pub async fn clusters(&self) -> Result<Vec<ClusterInfo>> {
        self.json(self.http.get(self.url("/v1/clusters"))).await
    }

    pub async fn register(&self, req: &RegisterRequest) -> Result<HostCertsResponse> {
        self.json(self.http.post(self.url("/v1/register")).json(req)).await
    }

    pub async fn iam_challenge(&self) -> Result<IamChallengeResponse> {
        self.json(self.http.post(self.url("/v1/register/iam/challenge"))).await
    }

    pub async fn register_iam(&self, req: &IamRegisterRequest) -> Result<HostCertsResponse> {
        self.json(self.http.post(self.url("/v1/register/iam")).json(req)).await
    }

    pub async fn register_kubernetes(&self, req: &KubernetesRegisterRequest) -> Result<HostCertsResponse> {
        self.json(self.http.post(self.url("/v1/register/kubernetes")).json(req)).await
    }

    pub async fn ca(&self) -> Result<CaResponse> {
        self.json(self.http.get(self.url("/v1/ca"))).await
    }

    pub async fn whoami(&self) -> Result<WhoAmIResponse> {
        self.json(self.http.get(self.url("/v1/whoami"))).await
    }

    pub async fn list_resources(&self, kind: Kind) -> Result<Vec<serde_json::Value>> {
        self.json(self.http.get(self.url(&format!("/v1/resources/{kind}")))).await
    }

    pub async fn get_resource(&self, kind: Kind, name: &str) -> Result<serde_json::Value> {
        self.json(self.http.get(self.url(&format!("/v1/resources/{kind}/{name}")))).await
    }

    pub async fn apply_resource(&self, kind: Kind, value: &serde_json::Value) -> Result<String> {
        let reply: ApplyResponse =
            self.json(self.http.post(self.url(&format!("/v1/resources/{kind}"))).json(value)).await?;
        Ok(reply.name)
    }

    /// Applies up to [`ANNOUNCE_LIMIT`](crate::types::ANNOUNCE_LIMIT)
    /// resources of an agent in one request.
    pub async fn announce(&self, resources: &[serde_json::Value]) -> Result<AnnounceResponse> {
        let req = AnnounceRequest { resources: resources.to_vec() };
        self.json(self.http.post(self.url("/v1/announce")).json(&req)).await
    }

    pub async fn delete_resource(&self, kind: Kind, name: &str) -> Result<()> {
        self.empty(self.http.delete(self.url(&format!("/v1/resources/{kind}/{name}")))).await
    }

    /// Changes to resources of `kind` from now on, as the server sees them.
    /// The stream ends when the connection does; callers reconnect.
    pub async fn watch(&self, kind: Kind) -> Result<Watch> {
        let response = self.http.get(self.url(&format!("/v1/watch/{kind}"))).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(api_error(status, response).await);
        }
        Ok(Watch {
            body: Box::pin(response.bytes_stream()),
            buffer: Vec::new(),
            pending: std::collections::VecDeque::new(),
        })
    }

    /// A passkey challenge with no password; see [`LoginRequest::password`].
    pub async fn passwordless_challenge(
        &self,
        username: &str,
    ) -> Result<warp_auth::webauthn::RequestChallengeResponse> {
        let req = PasswordlessChallengeRequest { username: username.to_owned() };
        self.json(self.http.post(self.url("/v1/login/passwordless/challenge")).json(&req)).await
    }

    pub async fn login_challenge(&self, username: &str, password: &str) -> Result<LoginChallengeResponse> {
        let req = LoginChallengeRequest { username: username.to_owned(), password: password.to_owned() };
        self.json(self.http.post(self.url("/v1/login/challenge")).json(&req)).await
    }

    pub async fn passkeys(&self, user: &str) -> Result<Vec<PasskeyInfo>> {
        self.json(self.http.get(self.url(&format!("/v1/users/{user}/passkeys")))).await
    }

    pub async fn passkey_start(&self, user: &str) -> Result<warp_auth::webauthn::CreationChallengeResponse> {
        self.json(self.http.post(self.url(&format!("/v1/users/{user}/passkeys")))).await
    }

    pub async fn passkey_finish(&self, user: &str, req: &PasskeyFinishRequest) -> Result<PasskeyInfo> {
        self.json(self.http.post(self.url(&format!("/v1/users/{user}/passkeys/finish"))).json(req)).await
    }

    pub async fn passkey_remove(&self, user: &str, id: &str) -> Result<()> {
        self.empty(self.http.delete(self.url(&format!("/v1/users/{user}/passkeys/{id}")))).await
    }

    pub async fn upload_recording(&self, recording: &warp_types::Recording, cast: &[u8]) -> Result<()> {
        use base64::Engine;
        let req = RecordingUpload {
            recording: recording.clone(),
            cast: base64::engine::general_purpose::STANDARD.encode(cast),
        };
        self.empty(self.http.post(self.url("/v1/recordings")).json(&req)).await
    }

    pub async fn recording(&self, id: &str) -> Result<Vec<u8>> {
        let response = self.http.get(self.url(&format!("/v1/recordings/{id}"))).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(api_error(status, response).await);
        }
        Ok(response.bytes().await?.to_vec())
    }

    pub async fn sso_connectors(&self) -> Result<Vec<SsoConnectorInfo>> {
        self.json(self.http.get(self.url("/v1/sso/connectors"))).await
    }

    pub async fn sso_start(&self, req: &SsoStartRequest) -> Result<SsoStartResponse> {
        self.json(self.http.post(self.url("/v1/sso/start")).json(req)).await
    }

    pub async fn sso_callback(&self, req: &SsoCallbackRequest) -> Result<SsoCallbackResponse> {
        self.json(self.http.post(self.url("/v1/sso/callback")).json(req)).await
    }

    pub async fn sso_saml_metadata(&self, connector: &str) -> Result<SamlMetadataResponse> {
        self.json(self.http.get(self.url(&format!("/v1/sso/saml/{connector}/metadata")))).await
    }

    pub async fn record_event(&self, event: &warp_types::Event) -> Result<()> {
        self.empty(self.http.post(self.url("/v1/events")).json(event)).await
    }

    pub async fn events(&self, filter: &EventFilter) -> Result<Vec<warp_types::Event>> {
        let query = serde_urlencoded::to_string(filter).map_err(|e| ClientError::Tls(format!("encode query: {e}")))?;
        self.json(self.http.get(format!("{}?{query}", self.url("/v1/events")))).await
    }

    pub async fn renew(&self, req: &RenewRequest) -> Result<HostCertsResponse> {
        self.json(self.http.post(self.url("/v1/renew")).json(req)).await
    }

    pub async fn db_cert(&self, req: &DbCertRequest) -> Result<DbCertResponse> {
        self.json(self.http.post(self.url("/v1/db/certs")).json(req)).await
    }

    pub async fn issue_jwt(&self, username: &str, audience: &str, ttl_secs: u64) -> Result<String> {
        let req = JwtRequest { username: username.to_owned(), audience: audience.to_owned(), ttl_secs };
        let reply: JwtResponse = self.json(self.http.post(self.url("/v1/jwt")).json(&req)).await?;
        Ok(reply.token)
    }

    pub async fn create_token(&self, roles: Vec<SystemRole>, ttl_secs: u64) -> Result<String> {
        let reply: TokenResponse =
            self.json(self.http.post(self.url("/v1/tokens")).json(&TokenRequest { roles, ttl_secs })).await?;
        Ok(reply.token)
    }

    pub async fn set_password(&self, user: &str, password: &str) -> Result<()> {
        let req = PasswordRequest { password: password.to_owned(), current: None };
        self.empty(self.http.put(self.url(&format!("/v1/users/{user}/password"))).json(&req)).await
    }

    /// Changes the caller's own password, proving the current one.
    pub async fn change_password(&self, user: &str, current: &str, password: &str) -> Result<()> {
        let req = PasswordRequest { password: password.to_owned(), current: Some(current.to_owned()) };
        self.empty(self.http.put(self.url(&format!("/v1/users/{user}/password"))).json(&req)).await
    }

    pub async fn mfa_status(&self, user: &str) -> Result<String> {
        let reply: MfaStatusResponse = self.json(self.http.get(self.url(&format!("/v1/users/{user}/mfa")))).await?;
        Ok(reply.status)
    }

    pub async fn enrol_mfa(&self, user: &str) -> Result<String> {
        let reply: MfaEnrolResponse = self.json(self.http.post(self.url(&format!("/v1/users/{user}/mfa")))).await?;
        Ok(reply.uri)
    }

    pub async fn confirm_mfa(&self, user: &str, code: &str) -> Result<()> {
        let req = MfaConfirmRequest { code: code.to_owned() };
        self.empty(self.http.post(self.url(&format!("/v1/users/{user}/mfa/confirm"))).json(&req)).await
    }

    pub async fn reset_mfa(&self, user: &str) -> Result<()> {
        self.empty(self.http.delete(self.url(&format!("/v1/users/{user}/mfa")))).await
    }

    /// Resets the caller's own second factor, proving the password.
    pub async fn reset_own_mfa(&self, user: &str, password: &str) -> Result<()> {
        let req = MfaResetRequest { password: Some(password.to_owned()) };
        self.empty(self.http.delete(self.url(&format!("/v1/users/{user}/mfa"))).json(&req)).await
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn json<T: DeserializeOwned>(&self, req: reqwest::RequestBuilder) -> Result<T> {
        let response = req.send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response.json().await?);
        }
        Err(api_error(status, response).await)
    }

    async fn empty(&self, req: reqwest::RequestBuilder) -> Result<()> {
        let response = req.send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        Err(api_error(status, response).await)
    }
}

async fn api_error(status: StatusCode, response: reqwest::Response) -> ClientError {
    let message = match response.json::<ErrorResponse>().await {
        Ok(body) => body.error,
        Err(_) => status.canonical_reason().unwrap_or("request failed").to_owned(),
    };
    ClientError::Api { status, message }
}

impl Client {
    /// The underlying HTTP client, for callers that speak to other Warp
    /// services with the same identity.
    pub fn http(&self) -> reqwest::Client {
        self.http.clone()
    }
}

/// A server-sent event stream of [`WatchEvent`]s.
pub struct Watch {
    body: std::pin::Pin<Box<dyn futures::Stream<Item = reqwest::Result<bytes::Bytes>> + Send>>,
    buffer: Vec<u8>,
    pending: std::collections::VecDeque<WatchEvent>,
}

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch").finish_non_exhaustive()
    }
}

impl Watch {
    /// The next change, or `None` once the server closed the stream.
    pub async fn next(&mut self) -> Result<Option<WatchEvent>> {
        use futures::StreamExt;
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Some(event));
            }
            let Some(chunk) = self.body.next().await else {
                return Ok(None);
            };
            self.buffer.extend_from_slice(&chunk?);
            while let Some(end) = find_blank_line(&self.buffer) {
                let message = self.buffer.drain(..end).collect::<Vec<u8>>();
                self.buffer.drain(..self.buffer.len().min(2));
                for line in String::from_utf8_lossy(&message).lines() {
                    if let Some(data) = line.strip_prefix("data:")
                        && let Ok(event) = serde_json::from_str::<WatchEvent>(data.trim())
                    {
                        self.pending.push_back(event);
                    }
                }
            }
        }
    }
}

fn find_blank_line(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|w| w == b"\n\n")
}

#[cfg(test)]
mod tests {
    #[test]
    fn blank_line_marks_the_end_of_a_message() {
        assert_eq!(super::find_blank_line(b"data: 1\n\ndata: 2"), Some(7));
        assert_eq!(super::find_blank_line(b"data: 1\n"), None);
    }

    #[test]
    fn pins_are_stable_and_distinct() {
        let a = warp_ca::tls::TlsCa::new(&warp_ca::Key::generate(), "a", warp_types::CaKind::Host).unwrap();
        let b = warp_ca::tls::TlsCa::new(&warp_ca::Key::generate(), "b", warp_types::CaKind::Host).unwrap();
        let pin = super::ca_pin(&a.cert_pem()).unwrap();
        assert!(pin.starts_with("sha256:") && pin.len() == 7 + 64, "{pin}");
        assert_eq!(pin, super::ca_pin(&a.cert_pem()).unwrap());
        assert_ne!(pin, super::ca_pin(&b.cert_pem()).unwrap());
        assert!(super::ca_pin("not pem").is_err());
    }
}
