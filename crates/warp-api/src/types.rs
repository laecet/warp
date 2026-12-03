use serde::{Deserialize, Serialize};
use warp_ca::Identity;
use warp_types::SystemRole;

pub use warp_auth::EventFilter;
pub use warp_auth::sso::{SsoProtocol, SsoSession};

/// A finished recording from a server: the record and the asciicast, base64.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordingUpload {
    pub recording: warp_types::Recording,
    pub cast: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginChallengeRequest {
    pub username: String,
    pub password: String,
}

/// Which second factors a login may present. `webauthn` carries the
/// options for `navigator.credentials.get` when passkeys are registered.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginChallengeResponse {
    pub totp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<warp_auth::webauthn::RequestChallengeResponse>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyInfo {
    pub id: String,
    pub name: String,
    pub created: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyFinishRequest {
    pub name: String,
    pub credential: warp_auth::webauthn::RegisterPublicKeyCredential,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SsoConnectorInfo {
    pub name: String,
    pub display: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SsoStartRequest {
    pub connector: String,
    /// Raw Ed25519 public key, base64, that the certificates go to.
    pub public_key: String,
    pub ttl_secs: u64,
    /// Where to send the browser afterwards with the certificates, for
    /// `wsh login --sso`; the console leaves it empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_redirect: Option<String>,
    /// For a console sign-in: the session's key and browser nonce, handed
    /// back at the callback so any proxy can finish what this one started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SsoSession>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SsoStartResponse {
    pub url: String,
    pub state: String,
    /// How the answer comes back: a GET to the `OpenID` Connect callback,
    /// or a POST to the SAML assertion consumer service.
    #[serde(default)]
    pub protocol: SsoProtocol,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SsoCallbackRequest {
    pub state: String,
    /// `OpenID` Connect: the authorization code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// SAML: the `SAMLResponse` form field, base64 as posted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml_response: Option<String>,
}

/// This cluster's SAML metadata for one connector, for the provider's
/// application setup.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamlMetadataResponse {
    pub xml: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SsoCallbackResponse {
    /// The connector that signed the person in.
    #[serde(default)]
    pub connector: String,
    pub certs: UserCertsResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_redirect: Option<String>,
    /// The console session state given at the start, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SsoSession>,
}

/// `Upgrade` value and login header for SSH streams on the proxy.
pub const SSH_UPGRADE: &str = "warp-ssh";

/// TLS ALPN protocol clients offer when they want the auth service; the
/// proxy passes such connections through untouched, so the client's
/// certificate reaches the auth service itself.
pub const ALPN_AUTH: &str = "warp-auth";
/// TLS ALPN protocol for the proxy's own API: SSH, tunnels, browser sessions.
pub const ALPN_PROXY: &str = "warp-proxy";
/// Server-name prefix that routes to the proxy API, for clients that cannot
/// set ALPN.
pub const KUBE_SNI_PREFIX: &str = "kube.";
/// The server name `kubectl` is told to expect. Fixed rather than derived
/// from the proxy's address, so an IP address works too; the proxy's
/// certificate always carries it, and the client pins the cluster's host CA.
pub const KUBE_SERVER_NAME: &str = "kube.warp.local";
pub const SSH_LOGIN_HEADER: &str = "warp-login";

/// `Upgrade` value for database connections on the proxy: after it, the
/// stream carries the database's own wire protocol.
pub const DB_UPGRADE: &str = "warp-db";
/// The database user and the database a connection is for; the proxy
/// authorises them before the agent sees a byte.
pub const DB_USER_HEADER: &str = "warp-db-user";
pub const DB_NAME_HEADER: &str = "warp-db-name";

/// A database agent asking for a certificate to sign in with:
/// `POST /v1/db/certs`. Only the agent that announced the database may.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbCertRequest {
    pub database: String,
    pub db_user: String,
    /// Raw Ed25519 public key, base64.
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbCertResponse {
    pub cert_pem: String,
    pub expires: chrono::DateTime<chrono::Utc>,
    /// The CA database servers' certificates come from.
    pub db_ca_pem: String,
}

/// Default lifetime a client asks for when the user gives none.
pub const DEFAULT_LOGIN_TTL_SECS: u64 = 8 * 60 * 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    /// Empty when `webauthn` answers `/v1/login/passwordless/challenge`: a
    /// passkey with user verification signs in on its own.
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_code: Option<String>,
    /// A passkey assertion for the challenge from `/v1/login/challenge` or
    /// `/v1/login/passwordless/challenge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<warp_auth::webauthn::PublicKeyCredential>,
    /// Raw Ed25519 public key, base64.
    pub public_key: String,
    pub ttl_secs: u64,
}

/// Asks for a passkey challenge with no password: `/v1/login/passwordless/challenge`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordlessChallengeRequest {
    pub username: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserCertsResponse {
    pub identity: Identity,
    pub tls_cert_pem: String,
    pub ssh_cert: Option<String>,
    /// The user CA, which servers use to verify people.
    pub user_ca_pem: String,
    /// The host CA, which clients use to verify every Warp service.
    pub host_ca_pem: String,
    pub ssh_host_ca: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub token: String,
    /// Every role the service will run; the token must grant them all.
    pub roles: Vec<SystemRole>,
    pub hostname: String,
    #[serde(default)]
    pub names: Vec<String>,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IamChallengeResponse {
    pub challenge: String,
}

/// A join proved with AWS credentials instead of a secret token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IamRegisterRequest {
    /// The `iam` token's name; public, unlike a secret token.
    pub token: String,
    pub challenge: String,
    /// `sts:GetCallerIdentity` signed over `challenge`, not yet sent.
    pub sts: warp_auth::aws::SignedStsRequest,
    pub roles: Vec<SystemRole>,
    pub hostname: String,
    #[serde(default)]
    pub names: Vec<String>,
    pub public_key: String,
}

/// A join proved with a Kubernetes service account token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KubernetesRegisterRequest {
    /// The `kubernetes` token's name; public, like an `iam` token's.
    pub token: String,
    /// The token projected into the pod with this cluster's name as audience.
    pub service_account_token: String,
    pub roles: Vec<SystemRole>,
    pub hostname: String,
    #[serde(default)]
    pub names: Vec<String>,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostCertsResponse {
    pub identity: Identity,
    pub tls_cert_pem: String,
    pub ssh_cert: String,
    pub host_ca_pem: String,
    pub user_ca_pem: String,
    pub ssh_user_ca: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaResponse {
    pub cluster: String,
    pub user_tls_pem: String,
    pub host_tls_pem: String,
    pub user_ssh: String,
    pub host_ssh: String,
    /// The CA that signs database servers' certificates.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub db_tls_pem: String,
    /// The CA databases trust for client certificates.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub db_client_tls_pem: String,
    /// Raw Ed25519 public key, base64, that verifies `warp-jwt` tokens.
    #[serde(default)]
    pub jwt_public_key: String,
    /// The console's origin, where single sign-on starts; the proxy itself
    /// unless a load balancer serves the console elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

/// Server names under which a root proxy reaches a leaf cluster for a
/// connection: `<leaf>.cluster.warp.local` for `wsh`, `kube.<leaf>.cluster.warp.local`
/// for `kubectl`, which cannot set ALPN. The leaf's own certificates carry them.
pub const CLUSTER_SNI_SUFFIX: &str = ".cluster.warp.local";

/// The server name a connection to leaf `cluster` presents.
pub fn cluster_server_name(cluster: &str) -> String {
    format!("{cluster}{CLUSTER_SNI_SUFFIX}")
}

/// The server name `kubectl` presents for a leaf's clusters.
pub fn kube_cluster_server_name(cluster: &str) -> String {
    format!("{KUBE_SNI_PREFIX}{cluster}{CLUSTER_SNI_SUFFIX}")
}

/// The leaf a server name points at, if any.
pub fn leaf_of_server_name(name: &str) -> Option<&str> {
    let leaf = name.strip_suffix(CLUSTER_SNI_SUFFIX)?;
    let leaf = leaf.strip_prefix(KUBE_SNI_PREFIX).unwrap_or(leaf);
    (!leaf.is_empty() && !leaf.contains('.')).then_some(leaf)
}

/// A leaf asking a root to trust it: `POST /v1/trusted-clusters`, with a
/// token the root minted for the `trusted_cluster` role.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustJoinRequest {
    pub token: String,
    /// The leaf's cluster name.
    pub cluster: String,
    pub host_ca_pem: String,
    pub ssh_host_ca: String,
}

/// What the root answers with: its own name and CAs, for the leaf to accept
/// root users and dial the root proxy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustJoinResponse {
    pub cluster: String,
    pub host_ca_pem: String,
    pub user_ca_pem: String,
    pub ssh_host_ca: String,
    pub ssh_user_ca: String,
}

/// `GET /v1/clusters`: this cluster and the ones trust reaches.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterInfo {
    pub name: String,
    /// `self`, `leaf` or `root`.
    pub role: String,
    pub host_ca_pem: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_host_ca: String,
}

/// Where the web side tells a client with no trust in the cluster yet how to
/// reach it: `GET /-/warp/api/find`, verified with the console's publicly
/// trusted certificate the way a browser would.
pub const FIND_PATH: &str = "/-/warp/api/find";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FindResponse {
    pub cluster: String,
    /// The CA that signs the proxy's and the auth service's certificates.
    pub host_ca_pem: String,
    /// Where `wsh`, `kubectl` and agents connect.
    pub api_url: String,
    /// The console's origin.
    pub web_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JwtRequest {
    pub username: String,
    /// The application the token is for; apps must check it.
    pub audience: String,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JwtResponse {
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebSessionResponse {
    /// One-time code for the browser to exchange at `login_path`.
    pub code: String,
    /// Origin of the proxy's browser-facing listener, when it has one.
    pub web_url: Option<String>,
    pub login_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewRequest {
    /// Raw Ed25519 public key, base64, for the new certificates.
    pub public_key: String,
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhoAmIResponse {
    pub identity: Identity,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenRequest {
    pub roles: Vec<SystemRole>,
    pub ttl_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordRequest {
    pub password: String,
    /// The current password; required when people change their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
}

/// Body of a self-service second-factor reset: proof of the password.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MfaResetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MfaEnrolResponse {
    pub uri: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MfaConfirmRequest {
    pub code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MfaStatusResponse {
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyResponse {
    pub name: String,
}

/// `POST /v1/announce`: everything an agent serves, in one request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnnounceRequest {
    pub resources: Vec<serde_json::Value>,
}

/// What the auth service would not take; the rest is announced.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AnnounceResponse {
    #[serde(default)]
    pub refused: Vec<Refused>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Refused {
    pub name: String,
    pub error: String,
}

/// The most resources one announcement carries; agents send several.
pub const ANNOUNCE_LIMIT: usize = 500;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// One change to a watched resource kind.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WatchEvent {
    Put { resource: serde_json::Value },
    Delete { name: String },
}
