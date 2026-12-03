//! The web console: a single-page app embedded from `web/dist`, and the
//! JSON API it talks to, both on the browser-facing listener.
//!
//! A browser holds no certificate, so a password login here has the auth
//! service issue certificates to a key the proxy keeps for the session;
//! every console request then goes to the auth API as that person, with
//! their roles deciding what they see. Sessions started from `wsh apps
//! login` have no such key and get the application list only.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{CONTENT_TYPE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use warp_api::client::{ClientError, Trust};
use warp_api::{Client, DEFAULT_LOGIN_TTL_SECS, EventFilter, LoginRequest};
use warp_ca::Key;
use warp_types::{Event, Kind, User};

use crate::apps::SESSION_COOKIE;
use crate::sessions::{Credentials, WebSession};
use crate::terminal;
use crate::web::START_PATH;
use crate::{ProxyError, ProxyState};

pub const UI_PATH: &str = "/-/warp/ui";
pub const API_PATH: &str = "/-/warp/api";
/// Requests that change something must carry this header; a form on
/// another site cannot add it, so the cookie alone is not enough.
pub const CSRF_HEADER: &str = "x-warp-ui";

#[derive(RustEmbed)]
#[folder = "../../web/dist/"]
struct Assets;

pub fn routes(router: Router<Arc<ProxyState>>) -> Router<Arc<ProxyState>> {
    router
        .route(UI_PATH, get(index))
        .route(&format!("{UI_PATH}/"), get(index))
        .route(&format!("{UI_PATH}/{{*path}}"), get(asset))
        .route(&format!("{API_PATH}/login"), post(login))
        .route(&format!("{API_PATH}/login/cli"), post(login_cli))
        .route(&format!("{API_PATH}/login/passwordless/challenge"), post(passwordless_challenge))
        .route(&format!("{API_PATH}/me/passkeys"), get(passkeys).post(passkey_start))
        .route(&format!("{API_PATH}/me/passkeys/finish"), post(passkey_finish))
        .route(&format!("{API_PATH}/me/passkeys/{{id}}"), axum::routing::delete(passkey_remove))
        .route(&format!("{API_PATH}/logout"), post(logout))
        .route(&format!("{API_PATH}/me"), get(me))
        .route(&format!("{API_PATH}/sso"), get(sso_connectors))
        .route(&format!("{API_PATH}/apps"), get(apps))
        .route(&format!("{API_PATH}/events"), get(events))
        .route(&format!("{API_PATH}/recordings/{{id}}"), get(recording))
        .route(&format!("{API_PATH}/resources/{{kind}}"), get(list).post(apply))
        .route(&format!("{API_PATH}/resources/{{kind}}/{{name}}"), get(get_one).delete(delete))
        .route(&format!("{API_PATH}/users/{{name}}/lock"), post(lock))
        .route(&format!("{API_PATH}/users/{{name}}/unlock"), post(unlock))
        .route(&format!("{API_PATH}/users/{{name}}/password"), axum::routing::put(admin_password))
        .route(&format!("{API_PATH}/users/{{name}}/mfa/reset"), post(admin_reset_mfa))
        .route(&format!("{API_PATH}/me/password"), axum::routing::put(change_password))
        .route(&format!("{API_PATH}/me/mfa"), get(mfa_status).post(enrol_mfa))
        .route(&format!("{API_PATH}/me/mfa/confirm"), post(confirm_mfa))
        .route(&format!("{API_PATH}/me/mfa/reset"), post(reset_mfa))
        .route(&format!("{API_PATH}/ssh/{{server}}"), get(terminal::connect))
}

async fn index() -> Response {
    serve("index.html")
}

async fn asset(Path(path): Path<String>) -> Response {
    if Assets::get(&path).is_some() { serve(&path) } else { serve("index.html") }
}

/// A file from the built UI. Hashed assets are immutable; the page is not.
fn serve(path: &str) -> Response {
    let Some(file) = Assets::get(path) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    (
        [(CONTENT_TYPE, mime.as_ref().to_owned()), (axum::http::header::CACHE_CONTROL, cache.to_owned())],
        Body::from(file.data.into_owned()),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct Problem {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mfa_required: Option<bool>,
}

fn problem(status: StatusCode, error: impl Into<String>) -> Response {
    (status, Json(Problem { error: error.into(), mfa_required: None })).into_response()
}

/// An early reply; boxed so the `Result`s that carry it stay small.
type Early = Box<Response>;

#[allow(clippy::unnecessary_box_returns)]
fn early(status: StatusCode, error: impl Into<String>) -> Early {
    Box::new(problem(status, error))
}

/// Passes an auth API outcome to the browser with its status intact, so a
/// 403 from a role rule reads as one.
fn pass<T: Serialize>(result: Result<T, ClientError>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(ClientError::Api { status, message }) => problem(status, message),
        Err(err) => problem(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

/// What a console request carries: the session cookie and whether the
/// anti-forgery header is present. Extracted up front so handlers never
/// hold the request body across an await.
#[derive(Debug)]
pub struct Browser {
    token: Option<String>,
    csrf: bool,
}

impl<S: Send + Sync> FromRequestParts<S> for Browser {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(parts: &mut Parts, _state: &S) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Self {
            token: crate::web::token_of(&parts.headers),
            csrf: parts.headers.contains_key(CSRF_HEADER),
        }))
    }
}

/// The session behind the cookie, with its user still allowed in.
async fn session(state: &ProxyState, browser: &Browser) -> Result<Arc<WebSession>, Early> {
    let found = match &browser.token {
        Some(token) => state.sessions.get(token).await.map_err(|e| early(e.status(), e.to_string()))?,
        None => None,
    };
    let Some(session) = found else {
        return Err(early(StatusCode::UNAUTHORIZED, "not signed in"));
    };
    if let Err(err) = state.user_status(&session.identity.username).await {
        state.sessions.remove(&session.token).await;
        return Err(early(StatusCode::UNAUTHORIZED, err.to_string()));
    }
    Ok(session)
}

/// A session that can call the auth API as its user.
async fn console(state: &ProxyState, browser: &Browser) -> Result<(Arc<WebSession>, Client), Early> {
    let session = session(state, browser).await?;
    let Some(client) = session.client.clone() else {
        return Err(early(StatusCode::FORBIDDEN, "sign in with your password to use the console"));
    };
    Ok((session, client))
}

fn csrf(browser: &Browser) -> Result<(), Early> {
    if browser.csrf { Ok(()) } else { Err(early(StatusCode::FORBIDDEN, format!("missing {CSRF_HEADER} header"))) }
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    username: String,
    /// Empty when `webauthn` answers a passwordless challenge.
    #[serde(default)]
    password: String,
    #[serde(default)]
    mfa_code: Option<String>,
    #[serde(default)]
    webauthn: Option<warp_api::webauthn::PublicKeyCredential>,
}

#[derive(Debug, Serialize)]
struct MfaProblem {
    error: String,
    mfa_required: bool,
    totp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    webauthn: Option<warp_api::webauthn::RequestChallengeResponse>,
}

/// The 401 that tells the page which second factor to collect, with the
/// passkey challenge when the user has passkeys.
#[derive(Debug, Deserialize)]
struct PasswordlessBody {
    username: String,
}

/// Hands out the auth service's passwordless challenge for a user, so the
/// login page can offer "sign in with a passkey" before any password.
async fn passwordless_challenge(State(state): State<Arc<ProxyState>>, Json(body): Json<PasswordlessBody>) -> Response {
    let identity = state.identity();
    let anonymous = match Client::anonymous(&identity.auth_url, &Trust::Ca(identity.host_ca_pem.clone())) {
        Ok(client) => client,
        Err(err) => return problem(StatusCode::BAD_GATEWAY, err.to_string()),
    };
    match anonymous.passwordless_challenge(&body.username).await {
        Ok(options) => Json(options).into_response(),
        Err(ClientError::Api { status, message }) => problem(status, message),
        Err(err) => problem(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

async fn mfa_problem(anonymous: &Client, username: &str, password: &str) -> Response {
    let (totp, webauthn) = match anonymous.login_challenge(username, password).await {
        Ok(challenge) => (challenge.totp, challenge.webauthn),
        Err(_) => (true, None),
    };
    (
        StatusCode::UNAUTHORIZED,
        Json(MfaProblem { error: "second factor required".into(), mfa_required: true, totp, webauthn }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct Me {
    username: String,
    roles: Vec<String>,
    expires: chrono::DateTime<chrono::Utc>,
    /// Whether this session can use the console, not only open apps.
    console: bool,
    /// Unix logins the roles grant, for the browser terminal.
    logins: Vec<String>,
    /// Whether the session holds an SSH certificate for the terminal.
    terminal: bool,
    /// The connector the person signed in through; such accounts hold no
    /// password, passkey or code.
    sso: Option<String>,
}

async fn me_of(state: &ProxyState, session: &WebSession) -> Me {
    let logins = match state.roles.checker(&session.identity).await {
        Ok(checker) => checker.logins(),
        Err(_) => Vec::new(),
    };
    Me {
        username: session.identity.username.clone(),
        roles: session.identity.roles.clone(),
        expires: session.expires,
        console: session.client.is_some(),
        logins,
        terminal: session.ssh.as_ref().is_some_and(|s| s.cert.is_some()),
        sso: session.sso.clone(),
    }
}

async fn login(State(state): State<Arc<ProxyState>>, browser: Browser, Json(body): Json<LoginBody>) -> Response {
    if let Some(previous) = &browser.token {
        state.sessions.remove(previous).await;
    }
    let identity = state.identity();
    let trust = Trust::Ca(identity.host_ca_pem.clone());
    let anonymous = match Client::anonymous(&identity.auth_url, &trust) {
        Ok(client) => client,
        Err(err) => return problem(StatusCode::BAD_GATEWAY, err.to_string()),
    };
    let key = Key::generate();
    let request = LoginRequest {
        username: body.username.clone(),
        password: body.password.clone(),
        mfa_code: body.mfa_code,
        webauthn: body.webauthn,
        public_key: key.public().to_base64(),
        ttl_secs: DEFAULT_LOGIN_TTL_SECS,
    };
    let certs = match anonymous.login(&request).await {
        Ok(certs) => certs,
        Err(err) if err.is_mfa_required() => return mfa_problem(&anonymous, &body.username, &body.password).await,
        Err(ClientError::Api { status, message }) => return problem(status, message),
        Err(err) => return problem(StatusCode::BAD_GATEWAY, err.to_string()),
    };
    let key_pem = match key.pkcs8_pem() {
        Ok(pem) => pem.to_string(),
        Err(err) => return problem(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let ssh_key = match key.to_openssh_private() {
        Ok(openssh) => Some(openssh.to_string()),
        Err(err) => {
            tracing::warn!(error = %err, "could not keep ssh credentials for the session");
            None
        }
    };
    let credentials = Credentials {
        key_pem: Some(key_pem),
        tls_cert_pem: Some(certs.tls_cert_pem.clone()),
        ssh_key,
        ssh_cert: certs.ssh_cert.clone(),
        sso: None,
    };
    let session = match state.sessions.start(certs.identity, credentials).await {
        Ok(session) => session,
        Err(err) => return problem(err.status(), err.to_string()),
    };
    state.audit(Event::new("web.login").user(&body.username).detail("method", "password"));
    tracing::info!(user = %body.username, "console login");
    let mut response = Json(me_of(&state, &session).await).into_response();
    response.headers_mut().insert(SET_COOKIE, cookie(&session.token));
    response
}

fn cookie(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("{SESSION_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax"))
        .expect("cookie is ascii")
}

async fn logout(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    if let Some(token) = &browser.token {
        state.sessions.remove(token).await;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    let clear = format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly");
    response.headers_mut().insert(SET_COOKIE, HeaderValue::from_str(&clear).expect("cookie is ascii"));
    response
}

async fn me(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    match session(&state, &browser).await {
        Ok(session) => Json(me_of(&state, &session).await).into_response(),
        Err(response) => *response,
    }
}

#[derive(Debug, Serialize)]
struct AppCard {
    name: String,
    description: Option<String>,
    labels: warp_types::Labels,
    /// Where to send the browser; absent when the app has no public address.
    start_url: Option<String>,
}

/// The applications the session's roles allow, with their start links.
async fn apps(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    let session = match session(&state, &browser).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let result: Result<Vec<AppCard>, ProxyError> = async {
        let checker = state.roles.checker(&session.identity).await?;
        let all = state.apps.all().await?;
        let mut cards: Vec<AppCard> = all
            .values()
            .filter(|a| checker.check_app(a).is_ok())
            .map(|a| AppCard {
                name: a.metadata.name.clone(),
                description: a.metadata.description.clone(),
                labels: a.metadata.labels.clone(),
                start_url: a.spec.public_addr.as_ref().map(|_| format!("{START_PATH}?app={}", a.metadata.name)),
            })
            .collect();
        cards.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(cards)
    }
    .await;
    match result {
        Ok(cards) => Json(cards).into_response(),
        Err(err) => problem(err.status(), err.to_string()),
    }
}

async fn events(State(state): State<Arc<ProxyState>>, Query(filter): Query<EventFilter>, browser: Browser) -> Response {
    match console(&state, &browser).await {
        Ok((_, client)) => pass(client.events(&filter).await),
        Err(response) => *response,
    }
}

async fn list(State(state): State<Arc<ProxyState>>, Path(kind): Path<Kind>, browser: Browser) -> Response {
    match console(&state, &browser).await {
        Ok((_, client)) => pass(client.list_resources(kind).await),
        Err(response) => *response,
    }
}

async fn get_one(
    State(state): State<Arc<ProxyState>>,
    Path((kind, name)): Path<(Kind, String)>,
    browser: Browser,
) -> Response {
    match console(&state, &browser).await {
        Ok((_, client)) => pass(client.get_resource(kind, &name).await),
        Err(response) => *response,
    }
}

async fn apply(
    State(state): State<Arc<ProxyState>>,
    Path(kind): Path<Kind>,
    browser: Browser,
    Json(value): Json<serde_json::Value>,
) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    let (_, client) = match console(&state, &browser).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    pass(client.apply_resource(kind, &value).await.map(|name| serde_json::json!({ "name": name })))
}

async fn delete(
    State(state): State<Arc<ProxyState>>,
    Path((kind, name)): Path<(Kind, String)>,
    browser: Browser,
) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((_, client)) => {
            pass(client.delete_resource(kind, &name).await.map(|()| serde_json::json!({ "name": name })))
        }
        Err(response) => *response,
    }
}

async fn lock(State(state): State<Arc<ProxyState>>, Path(name): Path<String>, browser: Browser) -> Response {
    set_lock(&state, &name, true, &browser).await
}

async fn unlock(State(state): State<Arc<ProxyState>>, Path(name): Path<String>, browser: Browser) -> Response {
    set_lock(&state, &name, false, &browser).await
}

async fn set_lock(state: &ProxyState, name: &str, lock: bool, browser: &Browser) -> Response {
    if let Err(response) = csrf(browser) {
        return *response;
    }
    let (_, client) = match console(state, browser).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let result = async {
        let mut user: User = serde_json::from_value(client.get_resource(Kind::User, name).await?)
            .map_err(|e| ClientError::Api { status: StatusCode::BAD_GATEWAY, message: e.to_string() })?;
        user.spec.disabled = lock;
        let value = serde_json::to_value(&user)
            .map_err(|e| ClientError::Api { status: StatusCode::BAD_GATEWAY, message: e.to_string() })?;
        client.apply_resource(Kind::User, &value).await?;
        Ok::<_, ClientError>(serde_json::json!({ "name": name, "disabled": lock }))
    }
    .await;
    pass(result)
}

#[derive(Debug, Deserialize)]
struct PasswordChange {
    current: String,
    password: String,
}

async fn change_password(
    State(state): State<Arc<ProxyState>>,
    browser: Browser,
    Json(body): Json<PasswordChange>,
) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => pass(
            client
                .change_password(&session.identity.username, &body.current, &body.password)
                .await
                .map(|()| serde_json::json!({ "changed": true })),
        ),
        Err(response) => *response,
    }
}

async fn mfa_status(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    match console(&state, &browser).await {
        Ok((session, client)) => pass(
            client.mfa_status(&session.identity.username).await.map(|status| serde_json::json!({ "status": status })),
        ),
        Err(response) => *response,
    }
}

async fn enrol_mfa(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => {
            pass(client.enrol_mfa(&session.identity.username).await.map(|uri| serde_json::json!({ "uri": uri })))
        }
        Err(response) => *response,
    }
}

#[derive(Debug, Deserialize)]
struct Code {
    code: String,
}

async fn confirm_mfa(State(state): State<Arc<ProxyState>>, browser: Browser, Json(body): Json<Code>) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => pass(
            client
                .confirm_mfa(&session.identity.username, &body.code)
                .await
                .map(|()| serde_json::json!({ "status": "enabled" })),
        ),
        Err(response) => *response,
    }
}

#[derive(Debug, Deserialize)]
struct Proof {
    password: String,
}

async fn reset_mfa(State(state): State<Arc<ProxyState>>, browser: Browser, Json(body): Json<Proof>) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => pass(
            client
                .reset_own_mfa(&session.identity.username, &body.password)
                .await
                .map(|()| serde_json::json!({ "status": "none" })),
        ),
        Err(response) => *response,
    }
}

#[derive(Debug, Deserialize)]
struct NewPassword {
    password: String,
}

async fn admin_password(
    State(state): State<Arc<ProxyState>>,
    Path(name): Path<String>,
    browser: Browser,
    Json(body): Json<NewPassword>,
) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((_, client)) => {
            pass(client.set_password(&name, &body.password).await.map(|()| serde_json::json!({ "name": name })))
        }
        Err(response) => *response,
    }
}

async fn admin_reset_mfa(State(state): State<Arc<ProxyState>>, Path(name): Path<String>, browser: Browser) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((_, client)) => pass(client.reset_mfa(&name).await.map(|()| serde_json::json!({ "name": name }))),
        Err(response) => *response,
    }
}

/// The pieces the terminal needs from a request, checked the same way as
/// the rest of the console.
pub(crate) async fn terminal_session(state: &ProxyState, browser: &Browser) -> Result<Arc<WebSession>, Early> {
    let (session, _) = console(state, browser).await?;
    if session.ssh.as_ref().is_none_or(|s| s.cert.is_none()) {
        return Err(early(StatusCode::FORBIDDEN, "your roles grant no Unix logins"));
    }
    Ok(session)
}

pub(crate) fn early_response(status: StatusCode, error: impl Into<String>) -> Response {
    problem(status, error)
}

/// Sign-in providers for the login page; public, like the page itself.
async fn sso_connectors(State(state): State<Arc<ProxyState>>) -> Response {
    pass(state.client().sso_connectors().await)
}

#[derive(Debug, Deserialize)]
struct CliLoginBody {
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    mfa_code: Option<String>,
    #[serde(default)]
    webauthn: Option<warp_api::webauthn::PublicKeyCredential>,
    /// `wsh`'s key; the certificates go there, not into a session.
    public_key: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

/// `wsh login --web-login`: the page signs in with password and passkey, and the
/// certificates for the key `wsh` generated are returned for the page to
/// hand to its localhost listener.
async fn login_cli(State(state): State<Arc<ProxyState>>, browser: Browser, Json(body): Json<CliLoginBody>) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    let identity = state.identity();
    let trust = Trust::Ca(identity.host_ca_pem.clone());
    let anonymous = match Client::anonymous(&identity.auth_url, &trust) {
        Ok(client) => client,
        Err(err) => return problem(StatusCode::BAD_GATEWAY, err.to_string()),
    };
    let request = LoginRequest {
        username: body.username.clone(),
        password: body.password.clone(),
        mfa_code: body.mfa_code,
        webauthn: body.webauthn,
        public_key: body.public_key,
        ttl_secs: body.ttl_secs.unwrap_or(DEFAULT_LOGIN_TTL_SECS),
    };
    match anonymous.login(&request).await {
        Ok(certs) => {
            state.audit(
                Event::new("web.login")
                    .user(&body.username)
                    .detail("method", if body.password.is_empty() { "passkey" } else { "password" })
                    .detail("client", "wsh"),
            );
            Json(certs).into_response()
        }
        Err(err) if err.is_mfa_required() => mfa_problem(&anonymous, &body.username, &body.password).await,
        Err(ClientError::Api { status, message }) => problem(status, message),
        Err(err) => problem(StatusCode::BAD_GATEWAY, err.to_string()),
    }
}

async fn passkeys(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    match console(&state, &browser).await {
        Ok((session, client)) => pass(client.passkeys(&session.identity.username).await),
        Err(response) => *response,
    }
}

async fn passkey_start(State(state): State<Arc<ProxyState>>, browser: Browser) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => pass(client.passkey_start(&session.identity.username).await),
        Err(response) => *response,
    }
}

async fn passkey_finish(
    State(state): State<Arc<ProxyState>>,
    browser: Browser,
    Json(body): Json<warp_api::PasskeyFinishRequest>,
) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => pass(client.passkey_finish(&session.identity.username, &body).await),
        Err(response) => *response,
    }
}

async fn passkey_remove(State(state): State<Arc<ProxyState>>, Path(id): Path<String>, browser: Browser) -> Response {
    if let Err(response) = csrf(&browser) {
        return *response;
    }
    match console(&state, &browser).await {
        Ok((session, client)) => {
            pass(client.passkey_remove(&session.identity.username, &id).await.map(|()| serde_json::json!({ "id": id })))
        }
        Err(response) => *response,
    }
}

/// The asciicast of a recording, for the player.
async fn recording(State(state): State<Arc<ProxyState>>, Path(id): Path<String>, browser: Browser) -> Response {
    match console(&state, &browser).await {
        Ok((_, client)) => match client.recording(&id).await {
            Ok(cast) => ([(CONTENT_TYPE, "application/x-asciicast")], Body::from(cast)).into_response(),
            Err(ClientError::Api { status, message }) => problem(status, message),
            Err(err) => problem(StatusCode::BAD_GATEWAY, err.to_string()),
        },
        Err(response) => *response,
    }
}
