use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use futures::stream::Stream;
use warp_auth::{AuthService, MfaStatus};
use warp_backend::Event as BackendEvent;
use warp_ca::{Identity, PublicKey};
use warp_types::{Event, Kind, RemoteCluster, RemoteRole, SystemRole, Verb};

use crate::error::ApiError;
use crate::policy::authorize;
use crate::tls::PeerCerts;
use crate::trust::RemoteClusters;
use crate::types::*;
use crate::{policy, resources};

const MAX_TOKEN_TTL: Duration = Duration::from_hours(24);
/// Event types proxies and servers may report; everything else is the
/// auth service's own to record.
const REPORTABLE_EVENTS: [&str; 4] = ["session.", "access.", "web.", "db."];
/// Label naming the agent that registered a cluster or app; the proxy only
/// lets that agent tunnel the target.
pub const AGENT_LABEL: &str = "warp.dev/agent";

#[derive(Debug)]
pub struct ApiState {
    pub service: Arc<AuthService>,
    /// The clusters trust reaches; see [`crate::trust`].
    pub remotes: Arc<RemoteClusters>,
    user_ca_der: Vec<u8>,
    host_ca_der: Vec<u8>,
    web_url: Option<String>,
}

impl ApiState {
    pub fn new(service: Arc<AuthService>) -> Self {
        Self {
            user_ca_der: pem_to_der(&service.user_ca_tls_pem()),
            host_ca_der: pem_to_der(&service.host_ca_tls_pem()),
            web_url: None,
            remotes: Arc::new(RemoteClusters::default()),
            service,
        }
    }

    /// Shares the remote cluster set with whoever keeps it current.
    #[must_use]
    pub fn with_remotes(mut self, remotes: Arc<RemoteClusters>) -> Self {
        self.remotes = remotes;
        self
    }

    /// Tells clients where the console is, for `wsh login --sso`.
    #[must_use]
    pub fn with_web_url(mut self, url: Option<String>) -> Self {
        self.web_url = url;
        self
    }

    /// Writes to the audit log; a failure there must not fail the request
    /// it describes, so it is logged instead.
    async fn audit(&self, event: Event) {
        if let Err(err) = self.service.audit().record(event).await {
            tracing::error!(error = %err, "could not record audit event");
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallerKind {
    User,
    Service(Vec<SystemRole>),
    /// A user of a root cluster that trusts us with them; the identity's
    /// roles are already the local ones the role map grants.
    RemoteUser {
        cluster: String,
    },
}

/// The authenticated peer, taken from its client certificate.
#[derive(Clone, Debug)]
pub struct Caller {
    pub identity: Identity,
    pub kind: CallerKind,
}

/// Classifies a verified peer certificate: people come from the user CA,
/// services from the host CA, and a root cluster's people from its user CA
/// with their roles mapped onto ours.
pub fn caller_from_cert(
    leaf: &[u8],
    user_ca_der: &[u8],
    host_ca_der: &[u8],
    remotes: &RemoteClusters,
) -> Result<Caller, ApiError> {
    let now = Utc::now();
    if let Ok(identity) = warp_ca::tls::verify_user(leaf, &[user_ca_der], now) {
        return Ok(Caller { identity, kind: CallerKind::User });
    }
    if let Ok(identity) = warp_ca::tls::verify_user(leaf, &[host_ca_der], now) {
        let roles: Vec<SystemRole> = identity.roles.iter().filter_map(|r| system_role(r)).collect();
        if roles.is_empty() {
            return Err(ApiError::Unauthenticated("service certificate carries no system role".into()));
        }
        return Ok(Caller { identity, kind: CallerKind::Service(roles) });
    }
    if let Some((identity, cluster)) = remotes.remote_user(leaf, now) {
        return Ok(Caller { identity, kind: CallerKind::RemoteUser { cluster } });
    }
    Err(ApiError::Unauthenticated("certificate not issued by this cluster".into()))
}

#[allow(clippy::unused_async_trait_impl)]
impl FromRequestParts<Arc<ApiState>> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<ApiState>) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<PeerCerts>().cloned().unwrap_or_default();
        let Some(leaf) = peer.0.first() else {
            return Err(ApiError::Unauthenticated("client certificate required".into()));
        };
        caller_from_cert(leaf, &state.user_ca_der, &state.host_ca_der, &state.remotes)
    }
}

pub fn system_role(name: &str) -> Option<SystemRole> {
    SystemRole::ALL.into_iter().find(|r| r.as_str() == name)
}

pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/v1/login", post(login))
        .route("/v1/login/challenge", post(login_challenge))
        .route("/v1/login/passwordless/challenge", post(passwordless_challenge))
        .route("/v1/users/{name}/passkeys", get(passkeys).post(passkey_start))
        .route("/v1/users/{name}/passkeys/finish", post(passkey_finish))
        .route("/v1/users/{name}/passkeys/{id}", axum::routing::delete(passkey_remove))
        .route("/v1/register", post(register))
        .route("/v1/register/iam/challenge", post(iam_challenge))
        .route("/v1/register/iam", post(register_iam))
        .route("/v1/register/kubernetes", post(register_kubernetes))
        .route("/v1/trusted-clusters", post(trust_join))
        .route("/v1/clusters", get(clusters))
        .route("/v1/ca", get(ca))
        .route("/v1/whoami", get(whoami))
        .route("/v1/resources/{kind}", get(list_resources).post(apply_resource))
        .route("/v1/announce", post(announce))
        .route("/v1/resources/{kind}/{name}", get(get_resource).delete(delete_resource))
        .route("/v1/watch/{kind}", get(watch))
        .route("/v1/tokens", post(create_token))
        .route("/v1/jwt", post(issue_jwt))
        .route("/v1/renew", post(renew))
        .route("/v1/db/certs", post(db_cert))
        .route("/v1/events", get(list_events).post(record_event))
        .route("/v1/recordings", post(upload_recording))
        .route("/v1/recordings/{id}", get(fetch_recording))
        .route("/v1/sso/connectors", get(sso_connectors))
        .route("/v1/sso/start", post(sso_start))
        .route("/v1/sso/callback", post(sso_callback))
        .route("/v1/sso/saml/{connector}/metadata", get(saml_metadata))
        .route("/v1/users/{name}/password", put(set_password))
        .route("/v1/users/{name}/mfa", get(mfa_status).post(enrol_mfa).delete(reset_mfa))
        .route("/v1/users/{name}/mfa/confirm", post(confirm_mfa))
        .with_state(state)
}

type Reply<T> = Result<Json<T>, ApiError>;

async fn login(State(state): State<Arc<ApiState>>, Json(req): Json<LoginRequest>) -> Reply<UserCertsResponse> {
    let service = &state.service;
    let factor = warp_auth::SecondFactor { code: req.mfa_code.as_deref(), webauthn: req.webauthn.as_ref() };
    let passwordless = req.password.is_empty() && req.webauthn.is_some();
    let outcome = match (&req.webauthn, passwordless) {
        (Some(credential), true) => service.login_passwordless(&req.username, credential).await,
        _ => service.login(&req.username, &req.password, factor).await,
    };
    if let Err(err) = outcome {
        if !matches!(err, warp_auth::Error::MfaRequired) {
            state.audit(Event::new("user.login.failed").user(&req.username).detail("reason", err.to_string())).await;
        }
        return Err(err.into());
    }
    let public_key = PublicKey::from_base64(&req.public_key)?;
    let certs = service.issue_user_certs(&req.username, public_key, Duration::from_secs(req.ttl_secs.max(1))).await?;
    state
        .audit(
            Event::new("user.login")
                .user(&req.username)
                .detail("method", if passwordless { "passkey" } else { "password" })
                .detail("expires", certs.identity.expires.to_rfc3339())
                .detail("roles", serde_json::json!(certs.identity.roles)),
        )
        .await;
    Ok(Json(UserCertsResponse {
        identity: certs.identity,
        tls_cert_pem: warp_ca::tls::pem(&certs.tls_cert_der),
        ssh_cert: certs.ssh_cert,
        user_ca_pem: certs.tls_ca_pem,
        host_ca_pem: service.host_ca_tls_pem(),
        ssh_host_ca: certs.ssh_host_ca,
    }))
}

async fn register(State(state): State<Arc<ApiState>>, Json(req): Json<RegisterRequest>) -> Reply<HostCertsResponse> {
    let public_key = PublicKey::from_base64(&req.public_key)?;
    warp_types::metadata::validate_name(&req.hostname).map_err(|e| ApiError::BadRequest(format!("hostname: {e}")))?;
    let certs = match state.service.register(&req.token, &req.roles, &req.hostname, &req.names, public_key).await {
        Ok(certs) => certs,
        Err(err) => {
            state
                .audit(
                    Event::new("service.join.failed")
                        .detail("hostname", req.hostname.clone())
                        .detail("reason", err.to_string()),
                )
                .await;
            return Err(bad_names(err));
        }
    };
    state
        .audit(
            Event::new("service.joined")
                .detail("hostname", req.hostname.clone())
                .detail("roles", serde_json::json!(req.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>())),
        )
        .await;
    Ok(Json(HostCertsResponse {
        identity: certs.identity,
        tls_cert_pem: warp_ca::tls::pem(&certs.tls_cert_der),
        ssh_cert: certs.ssh_cert,
        host_ca_pem: certs.tls_ca_pem,
        user_ca_pem: state.service.user_ca_tls_pem(),
        ssh_user_ca: certs.ssh_user_ca,
    }))
}

async fn iam_challenge(State(state): State<Arc<ApiState>>) -> Reply<IamChallengeResponse> {
    Ok(Json(IamChallengeResponse { challenge: state.service.iam_challenge().await? }))
}

async fn register_iam(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<IamRegisterRequest>,
) -> Reply<HostCertsResponse> {
    let public_key = PublicKey::from_base64(&req.public_key)?;
    warp_types::metadata::validate_name(&req.hostname).map_err(|e| ApiError::BadRequest(format!("hostname: {e}")))?;
    let joined = state
        .service
        .register_iam(&req.token, &req.challenge, &req.sts, &req.roles, &req.hostname, &req.names, public_key)
        .await;
    let (certs, aws) = match joined {
        Ok(joined) => joined,
        Err(err) => {
            state
                .audit(
                    Event::new("service.join.failed")
                        .detail("hostname", req.hostname.clone())
                        .detail("method", "iam")
                        .detail("token", req.token.clone())
                        .detail("reason", err.to_string()),
                )
                .await;
            return Err(bad_names(err));
        }
    };
    state
        .audit(
            Event::new("service.joined")
                .detail("hostname", req.hostname.clone())
                .detail("method", "iam")
                .detail("token", req.token.clone())
                .detail("aws_account", aws.account)
                .detail("aws_arn", aws.arn)
                .detail("roles", serde_json::json!(req.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>())),
        )
        .await;
    Ok(Json(HostCertsResponse {
        identity: certs.identity,
        tls_cert_pem: warp_ca::tls::pem(&certs.tls_cert_der),
        ssh_cert: certs.ssh_cert,
        host_ca_pem: certs.tls_ca_pem,
        user_ca_pem: state.service.user_ca_tls_pem(),
        ssh_user_ca: certs.ssh_user_ca,
    }))
}

async fn register_kubernetes(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<KubernetesRegisterRequest>,
) -> Reply<HostCertsResponse> {
    let public_key = PublicKey::from_base64(&req.public_key)?;
    warp_types::metadata::validate_name(&req.hostname).map_err(|e| ApiError::BadRequest(format!("hostname: {e}")))?;
    let joined = state
        .service
        .register_kubernetes(&req.token, &req.service_account_token, &req.roles, &req.hostname, &req.names, public_key)
        .await;
    let (certs, account) = match joined {
        Ok(joined) => joined,
        Err(err) => {
            state
                .audit(
                    Event::new("service.join.failed")
                        .detail("hostname", req.hostname.clone())
                        .detail("method", "kubernetes")
                        .detail("token", req.token.clone())
                        .detail("reason", err.to_string()),
                )
                .await;
            return Err(bad_names(err));
        }
    };
    state
        .audit(
            Event::new("service.joined")
                .detail("hostname", req.hostname.clone())
                .detail("method", "kubernetes")
                .detail("token", req.token.clone())
                .detail("service_account", format!("{}:{}", account.namespace, account.name))
                .detail("roles", serde_json::json!(req.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>())),
        )
        .await;
    Ok(Json(HostCertsResponse {
        identity: certs.identity,
        tls_cert_pem: warp_ca::tls::pem(&certs.tls_cert_der),
        ssh_cert: certs.ssh_cert,
        host_ca_pem: certs.tls_ca_pem,
        user_ca_pem: state.service.user_ca_tls_pem(),
        ssh_user_ca: certs.ssh_user_ca,
    }))
}

async fn ca(State(state): State<Arc<ApiState>>) -> Json<CaResponse> {
    let s = &state.service;
    Json(CaResponse {
        cluster: s.cluster().to_owned(),
        user_tls_pem: s.user_ca_tls_pem(),
        host_tls_pem: s.host_ca_tls_pem(),
        user_ssh: s.user_ca_ssh(),
        host_ssh: s.host_ca_ssh(),
        db_tls_pem: s.db_ca_tls_pem(),
        db_client_tls_pem: s.db_client_ca_tls_pem(),
        jwt_public_key: s.jwt_public_key(),
        web_url: state.web_url.clone(),
    })
}

/// A certificate for one database user, for the agent that announced the
/// database and nobody else: whether a person may be that user is decided
/// by the proxy before the connection reaches the agent.
async fn db_cert(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(req): Json<DbCertRequest>,
) -> Reply<DbCertResponse> {
    let CallerKind::Service(roles) = &caller.kind else {
        return Err(warp_rbac::Denied("only database agents ask for database certificates".into()).into());
    };
    if !roles.contains(&SystemRole::Db) {
        return Err(warp_rbac::Denied("the db role is needed for database certificates".into()).into());
    }
    let database = state.service.store().expect::<warp_types::Database>(&req.database).await?;
    if database.metadata.labels.get(AGENT_LABEL).map(String::as_str) != Some(caller.identity.username.as_str()) {
        return Err(warp_rbac::Denied(format!(
            "database {:?} is not registered by {}",
            req.database, caller.identity.username
        ))
        .into());
    }
    let public_key = PublicKey::from_base64(&req.public_key)?;
    let (cert, expires) = state.service.issue_db_client_cert(public_key, &req.db_user)?;
    Ok(Json(DbCertResponse { cert_pem: warp_ca::tls::pem(&cert), expires, db_ca_pem: state.service.db_ca_tls_pem() }))
}

async fn whoami(caller: Caller) -> Json<WhoAmIResponse> {
    let kind = match &caller.kind {
        CallerKind::User => "user".to_owned(),
        CallerKind::Service(roles) => {
            format!("service:{}", roles.iter().map(|r| r.as_str()).collect::<Vec<_>>().join(","))
        }
        CallerKind::RemoteUser { cluster } => format!("remote_user:{cluster}"),
    };
    Json(WhoAmIResponse { identity: caller.identity, kind })
}

/// A leaf cluster establishing trust: the token stands in for a
/// certificate, as it does when a service joins. The leaf's host CA is kept
/// so this cluster's proxy accepts the leaf's tunnel and this cluster's
/// users can verify the leaf's services.
async fn trust_join(State(state): State<Arc<ApiState>>, Json(req): Json<TrustJoinRequest>) -> Reply<TrustJoinResponse> {
    let service = &state.service;
    warp_types::metadata::validate_name(&req.cluster).map_err(|e| ApiError::BadRequest(format!("cluster: {e}")))?;
    if req.cluster == service.cluster() {
        return Err(ApiError::BadRequest("a cluster cannot trust itself".into()));
    }
    if let Err(err) = service.consume_token(&req.token, SystemRole::TrustedCluster).await {
        state
            .audit(
                Event::new("cluster.trust.failed")
                    .detail("cluster", req.cluster.clone())
                    .detail("reason", err.to_string()),
            )
            .await;
        return Err(err.into());
    }
    let remote = RemoteCluster {
        metadata: warp_types::Metadata::new(&req.cluster),
        spec: warp_types::RemoteClusterSpec {
            role: RemoteRole::Leaf,
            proxy_url: None,
            host_ca_pem: req.host_ca_pem,
            user_ca_pem: None,
            ssh_host_ca: req.ssh_host_ca,
            role_map: Vec::new(),
        },
    };
    service.store().upsert(&remote).await?;
    state.audit(Event::new("cluster.trusted").detail("cluster", req.cluster.clone()).detail("role", "leaf")).await;
    Ok(Json(TrustJoinResponse {
        cluster: service.cluster().to_owned(),
        host_ca_pem: service.host_ca_tls_pem(),
        user_ca_pem: service.user_ca_tls_pem(),
        ssh_host_ca: service.host_ca_ssh(),
        ssh_user_ca: service.user_ca_ssh(),
    }))
}

/// This cluster and the ones trust reaches, with the CAs a client needs to
/// verify them. Any signed-in person may ask; the CAs are public.
async fn clusters(State(state): State<Arc<ApiState>>, caller: Caller) -> Reply<Vec<ClusterInfo>> {
    if matches!(caller.kind, CallerKind::Service(_)) {
        authorize(&state.service, &caller, Kind::RemoteCluster, Verb::List).await?;
    }
    let service = &state.service;
    let mut clusters = vec![ClusterInfo {
        name: service.cluster().to_owned(),
        role: "self".into(),
        host_ca_pem: service.host_ca_tls_pem(),
        ssh_host_ca: service.host_ca_ssh(),
    }];
    for remote in service.store().list::<RemoteCluster>().await? {
        clusters.push(ClusterInfo {
            name: remote.metadata.name,
            role: match remote.spec.role {
                RemoteRole::Leaf => "leaf".into(),
                RemoteRole::Root => "root".into(),
            },
            host_ca_pem: remote.spec.host_ca_pem,
            ssh_host_ca: remote.spec.ssh_host_ca,
        });
    }
    Ok(Json(clusters))
}

async fn list_resources(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(kind): Path<Kind>,
) -> Reply<Vec<serde_json::Value>> {
    authorize(&state.service, &caller, kind, Verb::List).await?;
    let mut items = resources::list(state.service.store(), kind).await?;
    for item in &mut items {
        redact_for(&caller, kind, item);
    }
    Ok(Json(items))
}

/// A browser session's keys are the proxies' business: anyone else reading
/// the resource sees who is signed in, not how to act as them.
fn redact_for(caller: &Caller, kind: Kind, value: &mut serde_json::Value) {
    if kind == Kind::WebSession
        && !matches!(caller.kind, CallerKind::Service(_))
        && let Some(spec) = value.get_mut("spec").and_then(serde_json::Value::as_object_mut)
    {
        for secret in ["key_pem", "tls_cert_pem", "ssh_key", "ssh_cert", "code"] {
            spec.remove(secret);
        }
    }
}

async fn get_resource(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path((kind, name)): Path<(Kind, String)>,
) -> Reply<serde_json::Value> {
    authorize(&state.service, &caller, kind, Verb::Read).await?;
    let mut item = resources::get(state.service.store(), kind, &name).await?;
    redact_for(&caller, kind, &mut item);
    Ok(Json(item))
}

async fn apply_resource(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(kind): Path<Kind>,
    Json(value): Json<serde_json::Value>,
) -> Reply<ApplyResponse> {
    let declared = resources::kind_of(&value)?;
    if declared != kind {
        return Err(ApiError::BadRequest(format!("document is a {declared}, not a {kind}")));
    }
    Ok(Json(ApplyResponse { name: apply(&state, &caller, kind, value).await? }))
}

/// Everything an agent serves, applied one by one under the rules of
/// `apply_resource`; what is refused is named and the rest goes through.
async fn announce(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(req): Json<AnnounceRequest>,
) -> Reply<AnnounceResponse> {
    let CallerKind::Service(roles) = &caller.kind else {
        return Err(warp_rbac::Denied("only agents announce".into()).into());
    };
    if req.resources.len() > ANNOUNCE_LIMIT {
        return Err(ApiError::BadRequest(format!("more than {ANNOUNCE_LIMIT} resources in one announcement")));
    }
    let mut refused = Vec::new();
    for value in req.resources {
        let name = value["metadata"]["name"].as_str().unwrap_or_default().to_owned();
        let applied = match resources::kind_of(&value) {
            Ok(kind) if policy::must_label_as_self(roles, kind) || policy::must_register_as_self(roles, kind) => {
                apply(&state, &caller, kind, value).await
            }
            Ok(kind) => Err(warp_rbac::Denied(format!("a {kind} is not announced")).into()),
            Err(err) => Err(err.into()),
        };
        if let Err(err) = applied {
            refused.push(Refused { name, error: err.to_string() });
        }
    }
    Ok(Json(AnnounceResponse { refused }))
}

async fn apply(state: &ApiState, caller: &Caller, kind: Kind, value: serde_json::Value) -> Result<String, ApiError> {
    let name = value["metadata"]["name"].as_str().unwrap_or_default().to_owned();
    let exists = state.service.store().backend().get(&warp_auth::Store::key(kind, &name)?).await?.is_some();
    let verb = if exists { Verb::Update } else { Verb::Create };
    authorize(&state.service, caller, kind, verb).await?;
    if kind == Kind::Token {
        if caller.kind != CallerKind::User {
            return Err(warp_rbac::Denied("services do not apply tokens".into()).into());
        }
        let roles: Vec<SystemRole> = serde_json::from_value(value["spec"]["roles"].clone())
            .map_err(|e| ApiError::BadRequest(format!("token roles: {e}")))?;
        authorize_token_grant(&state.service, caller, &roles).await?;
    }
    if let CallerKind::Service(roles) = &caller.kind
        && policy::must_register_as_self(roles, kind)
        && name != caller.identity.username
    {
        return Err(warp_rbac::Denied(format!("a server may only register itself, not {name:?}")).into());
    }
    // An agent repeating what it announced, with a later expiry.
    let mut renewal = false;
    if let CallerKind::Service(roles) = &caller.kind
        && policy::must_label_as_self(roles, kind)
    {
        let me = caller.identity.username.as_str();
        let labelled = value["metadata"]["labels"][AGENT_LABEL].as_str();
        if labelled != Some(me) {
            return Err(warp_rbac::Denied(format!(
                "an agent registers {kind} {name:?} under its own {AGENT_LABEL} label"
            ))
            .into());
        }
        if exists {
            let current = resources::get(state.service.store(), kind, &name).await?;
            let owner = current["metadata"]["labels"][AGENT_LABEL].as_str();
            // Announcements expire unless renewed; one without an expiry
            // predates that and is never renewed, so its name may be taken.
            let renewed = !current["metadata"]["expires"].is_null();
            if renewed && owner.is_some_and(|o| o != me) {
                return Err(warp_rbac::Denied(format!(
                    "{kind} {name:?} is registered by {}",
                    owner.unwrap_or_default()
                ))
                .into());
            }
            renewal = renewed
                && current["spec"] == value["spec"]
                && current["metadata"]["labels"] == value["metadata"]["labels"];
        }
    }
    let name = resources::put(state.service.store(), kind, value).await?;
    if !is_proxy_bookkeeping(kind) && !renewal {
        let actor = actor_of(caller);
        state
            .audit(
                Event::new(if exists { "resource.updated" } else { "resource.created" })
                    .user(&actor)
                    .detail("kind", kind.as_str())
                    .detail("name", name.clone()),
            )
            .await;
    }
    Ok(name)
}

/// Records proxies write and rewrite every few seconds; their churn is
/// not an audit trail, the sessions and logins they describe are.
fn is_proxy_bookkeeping(kind: Kind) -> bool {
    matches!(kind, Kind::Session | Kind::WebSession | Kind::Proxy | Kind::Tunnel)
}

fn actor_of(caller: &Caller) -> String {
    match &caller.kind {
        CallerKind::User | CallerKind::RemoteUser { .. } => caller.identity.username.clone(),
        CallerKind::Service(_) => format!("service:{}", caller.identity.username),
    }
}

async fn delete_resource(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path((kind, name)): Path<(Kind, String)>,
) -> Result<(), ApiError> {
    authorize(&state.service, &caller, kind, Verb::Delete).await?;
    if let CallerKind::Service(roles) = &caller.kind
        && policy::must_label_as_self(roles, kind)
    {
        let current = resources::get(state.service.store(), kind, &name).await?;
        let owner = current["metadata"]["labels"][AGENT_LABEL].as_str();
        if owner != Some(caller.identity.username.as_str()) {
            return Err(warp_rbac::Denied(format!(
                "{kind} {name:?} is not registered by {}",
                caller.identity.username
            ))
            .into());
        }
    }
    state.service.store().delete(kind, &name).await?;
    if kind == Kind::User {
        state.service.credentials().delete_all(&name).await?;
    }
    if !is_proxy_bookkeeping(kind) || matches!(caller.kind, CallerKind::User) {
        state
            .audit(
                Event::new("resource.deleted")
                    .user(actor_of(&caller))
                    .detail("kind", kind.as_str())
                    .detail("name", name),
            )
            .await;
    }
    Ok(())
}

/// A proxy or server reporting what happened on its side. The reporter's
/// name is taken from its certificate, never from the body.
async fn record_event(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(mut event): Json<Event>,
) -> Result<(), ApiError> {
    let CallerKind::Service(_) = &caller.kind else {
        return Err(warp_rbac::Denied("only services record events".into()).into());
    };
    if !REPORTABLE_EVENTS.iter().any(|p| event.spec.event_type.starts_with(p)) {
        return Err(ApiError::BadRequest(format!("services may not report {:?} events", event.spec.event_type)));
    }
    if serde_json::to_vec(&event.spec.details).map_or(usize::MAX, |b| b.len()) > 8192 {
        return Err(ApiError::BadRequest("event details exceed 8 KiB".into()));
    }
    // Name, time and reporter come from here, so a service can neither
    // back-date an event nor speak for another service.
    let mut stamped = Event::new(event.spec.event_type.clone());
    stamped.spec.user = event.spec.user.take();
    stamped.spec.details = std::mem::take(&mut event.spec.details);
    stamped.spec.service = Some(caller.identity.username.clone());
    state.service.audit().record(stamped).await?;
    Ok(())
}

async fn list_events(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    axum::extract::Query(filter): axum::extract::Query<EventFilter>,
) -> Reply<Vec<Event>> {
    authorize(&state.service, &caller, Kind::Event, Verb::List).await?;
    Ok(Json(state.service.audit().list(&filter).await?))
}

async fn watch(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(kind): Path<Kind>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    authorize(&state.service, &caller, kind, Verb::List).await?;
    let mut watcher = state.service.store().watch(kind);
    let stream = async_stream(move |tx| async move {
        while let Ok(event) = watcher.next().await {
            let payload = match event {
                BackendEvent::Put(item) => match serde_json::from_slice::<serde_json::Value>(&item.value) {
                    Ok(mut resource) => {
                        resource["metadata"]["revision"] = serde_json::json!(item.revision);
                        if kind == Kind::CertAuthority {
                            strip_private_keys(&mut resource);
                        }
                        if kind == Kind::OidcConnector
                            && let Some(spec) = resource.get_mut("spec").and_then(serde_json::Value::as_object_mut)
                        {
                            spec.remove("client_secret");
                        }
                        redact_for(&caller, kind, &mut resource);
                        WatchEvent::Put { resource }
                    }
                    Err(_) => continue,
                },
                BackendEvent::Delete { key, .. } => WatchEvent::Delete { name: key.last_segment().to_owned() },
            };
            if let Ok(event) = SseEvent::default().json_data(&payload)
                && tx.send(Ok(event)).await.is_err()
            {
                return;
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

fn strip_private_keys(ca: &mut serde_json::Value) {
    if let Some(active) = ca.pointer_mut("/spec/active").and_then(serde_json::Value::as_object_mut) {
        active.remove("private");
    }
    if let Some(retired) = ca.pointer_mut("/spec/retired").and_then(serde_json::Value::as_array_mut) {
        for key in retired.iter_mut().filter_map(serde_json::Value::as_object_mut) {
            key.remove("private");
        }
    }
}

fn async_stream<T, F, Fut>(producer: F) -> impl Stream<Item = T>
where
    T: Send + 'static,
    F: FnOnce(tokio::sync::mpsc::Sender<T>) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(producer(tx));
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

async fn create_token(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(req): Json<TokenRequest>,
) -> Reply<TokenResponse> {
    authorize(&state.service, &caller, Kind::Token, Verb::Create).await?;
    if caller.kind == CallerKind::User {
        authorize_token_grant(&state.service, &caller, &req.roles).await?;
    }
    let ttl = Duration::from_secs(req.ttl_secs);
    if ttl.is_zero() || ttl > MAX_TOKEN_TTL {
        return Err(ApiError::BadRequest(format!("token ttl must be between 1s and {}s", MAX_TOKEN_TTL.as_secs())));
    }
    let token = state.service.create_token(req.roles.clone(), ttl).await?;
    state
        .audit(
            Event::new("token.created")
                .user(actor_of(&caller))
                .detail("roles", serde_json::json!(req.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>())),
        )
        .await;
    Ok(Json(TokenResponse { token }))
}

/// A person may only hand out service roles whose resources they could write themselves.
async fn authorize_token_grant(service: &AuthService, caller: &Caller, roles: &[SystemRole]) -> Result<(), ApiError> {
    for role in roles {
        for kind in policy::token_grant_requires(*role) {
            authorize(service, caller, *kind, Verb::Create).await.map_err(|_| {
                warp_rbac::Denied(format!("granting the {} role needs create on {kind}", role.as_str()))
            })?;
        }
    }
    Ok(())
}

/// People may manage their own credentials by proving the current
/// password; anyone else needs the `update` rule on users.
fn is_self(caller: &Caller, name: &str) -> bool {
    caller.kind == CallerKind::User && caller.identity.username == name
}

async fn set_password(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
    Json(req): Json<PasswordRequest>,
) -> Result<(), ApiError> {
    if !is_self(&caller, &name) {
        authorize(&state.service, &caller, Kind::User, Verb::Update).await?;
    }
    state.service.store().expect::<warp_types::User>(&name).await?;
    state.service.require_local_user(&name).await?;
    if is_self(&caller, &name) {
        let current = req.current.as_deref().ok_or_else(|| ApiError::BadRequest("current password required".into()))?;
        state.service.credentials().check_password(&name, current).await?;
    }
    state.service.credentials().set_password(&name, &req.password).await?;
    state.audit(Event::new("user.password.changed").user(actor_of(&caller)).detail("name", name.clone())).await;
    Ok(())
}

async fn mfa_status(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
) -> Reply<MfaStatusResponse> {
    if !is_self(&caller, &name) {
        authorize(&state.service, &caller, Kind::User, Verb::Read).await?;
    }
    let status = match state.service.credentials().mfa_status(&name).await? {
        MfaStatus::None => "none",
        MfaStatus::Pending => "pending",
        MfaStatus::Enabled => "enabled",
    };
    Ok(Json(MfaStatusResponse { status: status.to_owned() }))
}

async fn enrol_mfa(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
) -> Reply<MfaEnrolResponse> {
    if !is_self(&caller, &name) {
        authorize(&state.service, &caller, Kind::User, Verb::Update).await?;
    }
    state.service.store().expect::<warp_types::User>(&name).await?;
    state.service.require_local_user(&name).await?;
    let uri = state.service.credentials().enrol_totp(&name, state.service.cluster()).await?;
    Ok(Json(MfaEnrolResponse { uri }))
}

async fn confirm_mfa(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
    Json(req): Json<MfaConfirmRequest>,
) -> Result<(), ApiError> {
    if !is_self(&caller, &name) {
        authorize(&state.service, &caller, Kind::User, Verb::Update).await?;
    }
    state.service.credentials().confirm_totp(&name, &req.code).await?;
    state.audit(Event::new("user.mfa.enabled").user(actor_of(&caller)).detail("name", name.clone())).await;
    Ok(())
}

async fn reset_mfa(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
    body: Option<Json<MfaResetRequest>>,
) -> Result<(), ApiError> {
    if is_self(&caller, &name) {
        let password = body
            .as_ref()
            .and_then(|b| b.password.as_deref())
            .ok_or_else(|| ApiError::BadRequest("password required to reset your own second factor".into()))?;
        state.service.credentials().check_password(&name, password).await?;
    } else {
        authorize(&state.service, &caller, Kind::User, Verb::Update).await?;
    }
    state.service.credentials().reset_totp(&name).await?;
    state.audit(Event::new("user.mfa.reset").user(actor_of(&caller)).detail("name", name.clone())).await;
    Ok(())
}

pub fn pem_to_der(pem: &str) -> Vec<u8> {
    use rustls_pki_types::pem::PemObject;
    rustls_pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).map_or_default(|c| c.to_vec())
}

/// Only the proxy mints application tokens: it has already verified the
/// user's certificate on its own listener.
async fn issue_jwt(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(req): Json<JwtRequest>,
) -> Reply<JwtResponse> {
    match &caller.kind {
        CallerKind::Service(roles) if roles.iter().any(|r| matches!(r, SystemRole::Proxy | SystemRole::Auth)) => {}
        _ => return Err(warp_rbac::Denied("only the proxy may request application tokens".into()).into()),
    }
    let ttl = Duration::from_secs(req.ttl_secs.clamp(1, 24 * 60 * 60));
    let token = state.service.issue_app_token(&req.username, &req.audience, ttl).await?;
    Ok(Json(JwtResponse { token }))
}

/// A certificate authority refusing a name the caller supplied is the
/// caller's mistake, not a server fault.
fn bad_names(err: warp_auth::Error) -> ApiError {
    match err {
        warp_auth::Error::Ca(warp_ca::Error::Certificate(reason)) => {
            ApiError::BadRequest(format!("certificate names: {reason}"))
        }
        other => other.into(),
    }
}

/// A service renewing its own certificates before they expire. It keeps
/// its hostname and roles; only the key and dates change.
async fn renew(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Extension(peer): Extension<PeerCerts>,
    Json(req): Json<RenewRequest>,
) -> Reply<HostCertsResponse> {
    let CallerKind::Service(roles) = &caller.kind else {
        return Err(warp_rbac::Denied("only services renew host certificates".into()).into());
    };
    let public_key = PublicKey::from_base64(&req.public_key)?;
    // `caller` already verified this certificate.
    let held = peer.0.first().map(|leaf| warp_ca::tls::certificate_names(leaf)).transpose()?.unwrap_or_default();
    let certs = state
        .service
        .renew(&caller.identity.username, roles, &req.names, &held, public_key)
        .await
        .map_err(bad_names)?;
    state.audit(Event::new("service.renewed").detail("hostname", caller.identity.username.clone())).await;
    Ok(Json(HostCertsResponse {
        identity: certs.identity,
        tls_cert_pem: warp_ca::tls::pem(&certs.tls_cert_der),
        ssh_cert: certs.ssh_cert,
        host_ca_pem: certs.tls_ca_pem,
        user_ca_pem: state.service.user_ca_tls_pem(),
        ssh_user_ca: certs.ssh_user_ca,
    }))
}

/// Names and labels of the sign-in providers, for login pages; no secrets.
async fn sso_connectors(State(state): State<Arc<ApiState>>) -> Reply<Vec<SsoConnectorInfo>> {
    let infos = state
        .service
        .sso_connectors()
        .await?
        .into_iter()
        .map(|p| SsoConnectorInfo { name: p.name, display: p.display })
        .collect();
    Ok(Json(infos))
}

fn proxy_only(caller: &Caller) -> Result<(), ApiError> {
    match &caller.kind {
        CallerKind::Service(roles) if roles.contains(&SystemRole::Proxy) => Ok(()),
        _ => Err(warp_rbac::Denied("only proxies drive single sign-on".into()).into()),
    }
}

async fn sso_start(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(req): Json<SsoStartRequest>,
) -> Reply<SsoStartResponse> {
    proxy_only(&caller)?;
    let (url, sso_state, protocol) = state
        .service
        .sso_start(&req.connector, &req.public_key, req.ttl_secs, req.client_redirect, req.session)
        .await?;
    Ok(Json(SsoStartResponse { url, state: sso_state, protocol }))
}

async fn sso_callback(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(req): Json<SsoCallbackRequest>,
) -> Reply<SsoCallbackResponse> {
    proxy_only(&caller)?;
    let done = match state.service.sso_callback(&req.state, req.code.as_deref(), req.saml_response.as_deref()).await {
        Ok(done) => done,
        Err(err) => {
            state
                .audit(Event::new("user.login.failed").detail("method", "sso").detail("reason", err.to_string()))
                .await;
            return Err(err.into());
        }
    };
    let certs = done.certs;
    state
        .audit(
            Event::new("user.login")
                .user(&certs.identity.username)
                .detail("method", "sso")
                .detail("expires", certs.identity.expires.to_rfc3339())
                .detail("roles", serde_json::json!(certs.identity.roles)),
        )
        .await;
    Ok(Json(SsoCallbackResponse {
        connector: done.connector,
        certs: UserCertsResponse {
            identity: certs.identity,
            tls_cert_pem: warp_ca::tls::pem(&certs.tls_cert_der),
            ssh_cert: certs.ssh_cert,
            user_ca_pem: certs.tls_ca_pem,
            host_ca_pem: state.service.host_ca_tls_pem(),
            ssh_host_ca: certs.ssh_host_ca,
        },
        client_redirect: done.client_redirect,
        session: done.session,
    }))
}

/// This cluster's SAML metadata for `connector`, served by the proxy.
async fn saml_metadata(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(connector): Path<String>,
) -> Reply<SamlMetadataResponse> {
    proxy_only(&caller)?;
    let conn: warp_types::SamlConnector = state.service.store().expect(&connector).await?;
    Ok(Json(SamlMetadataResponse { xml: warp_auth::saml::sp_metadata(&conn) }))
}

/// After the password is right, says which second factor to present and
/// starts the passkey ceremony when the user has passkeys.
async fn passwordless_challenge(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<PasswordlessChallengeRequest>,
) -> Reply<warp_auth::webauthn::RequestChallengeResponse> {
    state.service.require_local_user(&req.username).await?;
    let webauthn = state.service.webauthn()?;
    Ok(Json(state.service.credentials().start_passwordless(webauthn, &req.username).await?))
}

async fn login_challenge(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<LoginChallengeRequest>,
) -> Reply<LoginChallengeResponse> {
    let credentials = state.service.credentials();
    state.service.require_local_user(&req.username).await?;
    if let Err(err) = credentials.check_password(&req.username, &req.password).await {
        state.audit(Event::new("user.login.failed").user(&req.username).detail("reason", err.to_string())).await;
        return Err(err.into());
    }
    let totp = credentials.totp_enabled(&req.username).await?;
    let webauthn = match state.service.webauthn() {
        Ok(webauthn) => credentials.start_passkey_authentication(webauthn, &req.username).await?,
        Err(_) => None,
    };
    Ok(Json(LoginChallengeResponse { totp, webauthn }))
}

async fn self_or_admin(state: &ApiState, caller: &Caller, name: &str, verb: Verb) -> Result<(), ApiError> {
    if is_self(caller, name) { Ok(()) } else { Ok(authorize(&state.service, caller, Kind::User, verb).await?) }
}

async fn passkeys(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
) -> Reply<Vec<PasskeyInfo>> {
    self_or_admin(&state, &caller, &name, Verb::Read).await?;
    let keys = state.service.credentials().passkeys(&name).await?;
    Ok(Json(keys.into_iter().map(|k| PasskeyInfo { id: k.id, name: k.name, created: k.created }).collect()))
}

async fn passkey_start(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
) -> Reply<warp_auth::webauthn::CreationChallengeResponse> {
    if !is_self(&caller, &name) {
        return Err(warp_rbac::Denied("only the owner can add a passkey".into()).into());
    }
    state.service.store().expect::<warp_types::User>(&name).await?;
    state.service.require_local_user(&name).await?;
    Ok(Json(state.service.credentials().start_passkey_registration(state.service.webauthn()?, &name).await?))
}

async fn passkey_finish(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(name): Path<String>,
    Json(req): Json<PasskeyFinishRequest>,
) -> Reply<PasskeyInfo> {
    if !is_self(&caller, &name) {
        return Err(warp_rbac::Denied("only the owner can add a passkey".into()).into());
    }
    state.service.require_local_user(&name).await?;
    let stored = state
        .service
        .credentials()
        .finish_passkey_registration(state.service.webauthn()?, &name, &req.name, &req.credential)
        .await?;
    state.audit(Event::new("user.passkey.added").user(&name).detail("passkey", stored.name.clone())).await;
    Ok(Json(PasskeyInfo { id: stored.id, name: stored.name, created: stored.created }))
}

async fn passkey_remove(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path((name, id)): Path<(String, String)>,
) -> Result<(), ApiError> {
    self_or_admin(&state, &caller, &name, Verb::Update).await?;
    state.service.credentials().remove_passkey(&name, &id).await?;
    state.audit(Event::new("user.passkey.removed").user(actor_of(&caller)).detail("name", name.clone())).await;
    Ok(())
}

/// A server handing in a finished session recording. The server name in
/// the record is taken from its certificate.
async fn upload_recording(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Json(mut req): Json<RecordingUpload>,
) -> Result<(), ApiError> {
    use base64::Engine;
    authorize(&state.service, &caller, Kind::Recording, Verb::Create).await?;
    if let CallerKind::Service(_) = &caller.kind {
        req.recording.spec.server = caller.identity.username.clone();
    }
    let cast = base64::engine::general_purpose::STANDARD
        .decode(&req.cast)
        .map_err(|e| ApiError::BadRequest(format!("cast is not base64: {e}")))?;
    state.service.recordings().save(req.recording.clone(), &cast).await?;
    state
        .audit(
            Event::new("session.recorded")
                .user(&req.recording.spec.user)
                .detail("recording", req.recording.metadata.name.clone())
                .detail("server", req.recording.spec.server.clone())
                .detail("bytes", cast.len()),
        )
        .await;
    Ok(())
}

async fn fetch_recording(
    State(state): State<Arc<ApiState>>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    authorize(&state.service, &caller, Kind::Recording, Verb::Read).await?;
    let cast = state
        .service
        .recordings()
        .cast(&id)
        .await?
        .ok_or_else(|| warp_auth::Error::NotFound { kind: Kind::Recording, name: id })?;
    Ok(([(axum::http::header::CONTENT_TYPE, "application/x-asciicast")], cast).into_response())
}
