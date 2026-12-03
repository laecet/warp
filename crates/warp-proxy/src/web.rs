//! The browser-facing listener: a conventional TLS certificate, a session
//! cookie, the console (see [`crate::ui`]) on the portal hostname, and the
//! apps themselves on theirs.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::header::{ACCEPT, COOKIE, HOST, LOCATION, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use serde::Deserialize;
use warp_api::html::{Tone, escape, page};
use warp_api::{FIND_PATH, FindResponse};

use crate::apps::{AppCaller, SESSION_COOKIE};
use crate::sessions::{Credentials, WebSession};
use crate::{ProxyError, ProxyState};

pub const LOGIN_PATH: &str = "/-/warp/login";
pub const START_PATH: &str = "/-/warp/start";
pub const LOGOUT_PATH: &str = "/-/warp/logout";
pub const SSO_CALLBACK_PATH: &str = "/-/warp/sso/callback";
/// Where SAML providers post assertions; under the SSO path so the nonce
/// cookie travels with the POST.
pub const SAML_ACS_PATH: &str = "/-/warp/sso/saml/acs";

/// Self-signed ECDSA certificate for `names`, for development. Browsers
/// and platform TLS stacks accept ECDSA where they reject Ed25519.
pub fn self_signed(names: &[String]) -> Result<(String, String), ProxyError> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(cfg)?;
    let mut params = rcgen::CertificateParams::new(names.to_vec()).map_err(cfg)?;
    params.distinguished_name.push(rcgen::DnType::CommonName, names.first().map_or("warp", String::as_str));
    let cert = params.self_signed(&key).map_err(cfg)?;
    Ok((cert.pem(), key.serialize_pem()))
}

pub fn router(state: Arc<ProxyState>) -> Router {
    // The console, its API and sign-in live on the console hostname only;
    // an application's hostname gets the code exchange and logout, nothing
    // that could act as the person.
    let console = crate::downloads::routes(crate::ui::routes(Router::new()))
        .route(START_PATH, get(start))
        .route("/-/warp/sso/{connector}/start", get(sso_start))
        .route(SSO_CALLBACK_PATH, get(sso_callback))
        .route(SAML_ACS_PATH, post(saml_acs))
        .route("/-/warp/sso/{connector}/metadata", get(saml_metadata))
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), console_host_only));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(FIND_PATH, get(find))
        .route(LOGIN_PATH, get(login))
        .route(LOGOUT_PATH, get(logout))
        .merge(console)
        .fallback(dispatch)
        .with_state(state)
}

/// Answers on every hostname, not just the console's: a client holding only
/// the proxy's address must be able to ask.
async fn find(State(state): State<Arc<ProxyState>>) -> Result<Json<FindResponse>, ProxyError> {
    let ca = state.client().ca().await?;
    let web_url = state.web.as_ref().map_or_else(|| state.public_url.clone(), |w| w.url.clone());
    Ok(Json(FindResponse {
        cluster: ca.cluster,
        host_ca_pem: ca.host_tls_pem,
        api_url: state.public_url.clone(),
        web_url,
    }))
}

async fn console_host_only(
    State(state): State<Arc<ProxyState>>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    match &state.web {
        Some(web) if host_of(&req) != web.domain.to_ascii_lowercase() => {
            (StatusCode::NOT_FOUND, Html(page(Tone::Plain, "Not found", "The console is served on its own hostname.")))
                .into_response()
        }
        _ => next.run(req).await,
    }
}

const SSO_NONCE_COOKIE: &str = "warp_sso";
/// Where a console SSO sign-in returns to, set beside the nonce.
const SSO_NEXT_COOKIE: &str = "warp_sso_next";

#[derive(Deserialize)]
struct LoginQuery {
    code: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
struct StartQuery {
    app: String,
    #[serde(default)]
    next: Option<String>,
}

/// The Host header, or the `:authority` HTTP/2 carries instead.
fn host_of(req: &Request) -> String {
    req.headers()
        .get(HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| req.uri().host())
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// The session token from the cookie header, if any.
pub(crate) fn token_of(headers: &axum::http::HeaderMap) -> Option<String> {
    let cookies = headers.get(COOKIE)?.to_str().ok()?;
    cookies.split(';').map(str::trim).find_map(|c| c.strip_prefix(&format!("{SESSION_COOKIE}="))).map(str::to_owned)
}

/// The cookie's session, unless its user has been locked or deleted since
/// it started; then the session is dropped too. Takes the token rather than
/// the request, which must not be held across the await: bodies are not
/// `Sync`.
async fn live_session(state: &ProxyState, token: Option<String>) -> Result<Option<Arc<WebSession>>, ProxyError> {
    let Some(token) = token else { return Ok(None) };
    let Some(session) = state.sessions.get(&token).await? else { return Ok(None) };
    if let Err(err) = state.user_status(&session.identity.username).await {
        tracing::info!(user = %session.identity.username, error = %err, "ending browser session");
        state.sessions.remove(&session.token).await;
        return Ok(None);
    }
    Ok(Some(session))
}

/// A `next` path we are willing to send the browser to: relative to this
/// origin, so neither `//host` nor `/\host`, which browsers read as a host.
fn safe_next(next: Option<String>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') && !n.contains("/\u{2f}") => n,
        _ => "/".to_owned(),
    }
}

/// Appends the certificates to a client redirect that may already carry a
/// query (the CLI's state).
/// A console sign-in only ever returns to the start of an app; anything
/// else lands on the console.
fn start_next(next: Option<String>) -> Option<String> {
    let next = safe_next(next);
    next.starts_with(&format!("{START_PATH}?")).then_some(next)
}

fn with_response(client_redirect: &str, encoded: &str) -> String {
    let joiner = if client_redirect.contains('?') { '&' } else { '?' };
    format!("{client_redirect}{joiner}response={encoded}")
}

fn redirect(location: &str) -> Response {
    (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response()
}

async fn login(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<LoginQuery>,
    req: Request,
) -> Result<Response, ProxyError> {
    let Some(session) = state.sessions.redeem(&q.code).await? else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Html(page(Tone::Failed, "Login code is invalid or expired", "Run <code>wsh apps login</code> again.")),
        )
            .into_response());
    };
    // An app's own identity provider may answer with a cross-site POST (SAML),
    // which only a None cookie accompanies; the app then still defends itself
    // with its own cookie. The console's cookie never has to survive one.
    let same_site = match &state.web_domain {
        Some(domain) if host_of(&req) != domain.to_ascii_lowercase() => "None",
        _ => "Lax",
    };
    let cookie = format!("{SESSION_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite={same_site}", session.token);
    let mut response = redirect(&safe_next(q.next));
    response.headers_mut().insert(SET_COOKIE, HeaderValue::from_str(&cookie).expect("cookie is ascii"));
    Ok(response)
}

#[derive(Deserialize)]
struct SsoStartQuery {
    /// Set by `wsh login --sso`: its key and where it listens. The console
    /// leaves both out and the proxy keeps a key for the session.
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    redirect: Option<String>,
    #[serde(default)]
    ttl: Option<u64>,
    /// The start URL a console sign-in returns to.
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
struct SsoCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct SamlAcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(default, rename = "RelayState")]
    relay_state: Option<String>,
}

/// Sends the browser to the identity provider.
async fn sso_start(
    State(state): State<Arc<ProxyState>>,
    axum::extract::Path(connector): axum::extract::Path<String>,
    Query(q): Query<SsoStartQuery>,
) -> Result<Response, ProxyError> {
    if let Some(redirect) = &q.redirect
        && !warp_auth_loopback(redirect)
    {
        return Err(ProxyError::Unauthenticated("redirect must be a plain http URL on this machine".into()));
    }
    let ttl_secs = q.ttl.unwrap_or(warp_api::DEFAULT_LOGIN_TTL_SECS);
    // A console sign-in's key and nonce travel with the request to the
    // auth service, so the proxy the provider answers to need not be the
    // one that started it. The nonce cookie ties the callback to the
    // browser that started the sign-in, so a stolen callback URL signs
    // nobody else in.
    let (public_key, session) = match &q.public_key {
        Some(pk) if q.redirect.is_some() => (pk.clone(), None),
        _ => {
            let key = warp_ca::Key::generate();
            let seed = base64::engine::general_purpose::STANDARD.encode(*key.seed());
            (key.public().to_base64(), Some(warp_api::SsoSession { key_seed: seed, nonce: random_nonce() }))
        }
    };
    let nonce = session.as_ref().map(|s| s.nonce.clone());
    let next = start_next(q.next.clone());
    let started = state
        .client()
        .sso_start(&warp_api::SsoStartRequest { connector, public_key, ttl_secs, client_redirect: q.redirect, session })
        .await?;
    let mut response = redirect(&started.url);
    if let Some(nonce) = nonce {
        // A SAML provider answers with a cross-site POST, which a Lax
        // cookie would not accompany.
        let same_site = match started.protocol {
            warp_api::SsoProtocol::Oidc => "Lax",
            warp_api::SsoProtocol::Saml => "None",
        };
        let cookie = format!(
            "{SSO_NONCE_COOKIE}={nonce}; Path=/-/warp/sso; Max-Age=600; Secure; HttpOnly; SameSite={same_site}"
        );
        response.headers_mut().insert(SET_COOKIE, HeaderValue::from_str(&cookie).expect("cookie is ascii"));
        if let Some(next) = next {
            let next = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(next);
            let cookie = format!(
                "{SSO_NEXT_COOKIE}={next}; Path=/-/warp/sso; Max-Age=600; Secure; HttpOnly; SameSite={same_site}"
            );
            response.headers_mut().append(SET_COOKIE, HeaderValue::from_str(&cookie).expect("cookie is ascii"));
        }
    }
    Ok(response)
}

/// Back from an `OpenID` Connect provider with a code.
async fn sso_callback(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<SsoCallbackQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ProxyError> {
    if let Some(error) = q.error {
        let detail = match q.error_description.filter(|d| !d.is_empty()) {
            Some(description) => format!("{} <code>{}</code>", escape(&description), escape(&error)),
            None => format!("<code>{}</code>", escape(&error)),
        };
        return Ok((StatusCode::UNAUTHORIZED, Html(page(Tone::Failed, "Sign-in failed", &detail))).into_response());
    }
    let (Some(code), Some(sso_state)) = (q.code, q.state) else {
        return Ok((StatusCode::BAD_REQUEST, Html(page(Tone::Failed, "Sign-in failed", "The provider sent no code.")))
            .into_response());
    };
    let request = warp_api::SsoCallbackRequest { state: sso_state, code: Some(code), saml_response: None };
    finish_sso(&state, &headers, request).await
}

/// The SAML assertion consumer service: the provider posts the response
/// here with the state as `RelayState`.
async fn saml_acs(
    State(state): State<Arc<ProxyState>>,
    headers: axum::http::HeaderMap,
    Form(form): Form<SamlAcsForm>,
) -> Result<Response, ProxyError> {
    let Some(sso_state) = form.relay_state.filter(|s| !s.is_empty()) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Html(page(Tone::Failed, "Sign-in failed", "The provider sent no RelayState.")),
        )
            .into_response());
    };
    let request =
        warp_api::SsoCallbackRequest { state: sso_state, code: None, saml_response: Some(form.saml_response) };
    finish_sso(&state, &headers, request).await
}

/// This cluster's SAML metadata for a connector, to hand to the provider.
async fn saml_metadata(
    State(state): State<Arc<ProxyState>>,
    axum::extract::Path(connector): axum::extract::Path<String>,
) -> Result<Response, ProxyError> {
    let metadata = state.client().sso_saml_metadata(&connector).await?;
    Ok(([(axum::http::header::CONTENT_TYPE, "application/samlmetadata+xml")], metadata.xml).into_response())
}

/// Finishes a sign-in with the auth service, then either opens a console
/// session or hands the certificates to `wsh` waiting on localhost.
async fn finish_sso(
    state: &Arc<ProxyState>,
    headers: &axum::http::HeaderMap,
    request: warp_api::SsoCallbackRequest,
) -> Result<Response, ProxyError> {
    let done = match state.client().sso_callback(&request).await {
        Ok(done) => done,
        Err(err) => {
            return Ok((
                StatusCode::UNAUTHORIZED,
                Html(page(Tone::Failed, "Sign-in failed", &escape(&err.to_string()))),
            )
                .into_response());
        }
    };
    let username = done.certs.identity.username.clone();
    if let Some(client_redirect) = done.client_redirect {
        let payload = serde_json::to_vec(&done.certs).map_err(cfg)?;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        state
            .audit(warp_types::Event::new("web.login").user(&username).detail("method", "sso").detail("client", "wsh"));
        return Ok(redirect(&with_response(&client_redirect, &encoded)));
    }
    let Some(pending) = done.session else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Html(page(Tone::Failed, "Sign-in failed", "This sign-in started elsewhere or expired.")),
        )
            .into_response());
    };
    if cookie_value(headers, SSO_NONCE_COOKIE).as_deref() != Some(pending.nonce.as_str()) {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Html(page(Tone::Failed, "Sign-in failed", "This sign-in did not start in this browser.")),
        )
            .into_response());
    }
    let key = warp_ca::Key::from_seed_base64(&pending.key_seed).map_err(cfg)?;
    let credentials = Credentials {
        key_pem: Some(key.pkcs8_pem().map_err(cfg)?.to_string()),
        tls_cert_pem: Some(done.certs.tls_cert_pem.clone()),
        ssh_key: key.to_openssh_private().ok().map(|k| k.to_string()),
        ssh_cert: done.certs.ssh_cert.clone(),
        sso: Some(done.connector.clone()),
    };
    let session = state.sessions.start(done.certs.identity, credentials).await?;
    state.audit(warp_types::Event::new("web.login").user(&username).detail("method", "sso"));
    tracing::info!(user = %username, "console login via sso");
    let cookie = format!("{SESSION_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax", session.token);
    let next = cookie_value(headers, SSO_NEXT_COOKIE)
        .and_then(|n| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(n).ok())
        .and_then(|n| String::from_utf8(n).ok());
    let mut response = redirect(&start_next(next).unwrap_or_else(|| format!("{}/", crate::ui::UI_PATH)));
    response.headers_mut().insert(SET_COOKIE, HeaderValue::from_str(&cookie).expect("cookie is ascii"));
    let clear = format!("{SSO_NEXT_COOKIE}=; Path=/-/warp/sso; Max-Age=0; Secure; HttpOnly");
    response.headers_mut().append(SET_COOKIE, HeaderValue::from_str(&clear).expect("cookie is ascii"));
    Ok(response)
}

/// From the portal, carries the session to an app's hostname.
async fn start(
    State(state): State<Arc<ProxyState>>,
    Query(q): Query<StartQuery>,
    req: Request,
) -> Result<Response, ProxyError> {
    let token = token_of(req.headers());
    let Some(session) = live_session(&state, token).await? else {
        if !wants_html(&req) {
            return Ok(not_logged_in());
        }
        let back = req.uri().path_and_query().map_or(START_PATH, |p| p.as_str());
        return Ok(redirect(&format!("{}/login?next={}", crate::ui::UI_PATH, urlencode(back))));
    };
    let app = state.app(&q.app).await?.ok_or_else(|| ProxyError::UnknownCluster(q.app.clone()))?;
    let Some(public_addr) = state.app_public_addr(&app) else {
        return Err(ProxyError::Config(format!("app {} has no public address", q.app)));
    };
    state.roles.checker(&session.identity).await?.check_app(&app)?;
    // The app host gets its own session: it can open apps as the person
    // but holds no console client or SSH credentials.
    let app_session = state.sessions.start(session.identity.clone(), Credentials::default()).await?;
    let code = state.sessions.new_code(&app_session.token).await?;
    let next = encode(&safe_next(q.next));
    Ok(redirect(&format!("https://{public_addr}{LOGIN_PATH}?code={code}&next={next}")))
}

async fn logout(State(state): State<Arc<ProxyState>>, req: Request) -> Response {
    if let Some(token) = token_of(req.headers()) {
        state.sessions.remove(&token).await;
    }
    let mut response =
        (StatusCode::OK, Html(page(Tone::Done, "Signed out", "You can close this tab."))).into_response();
    let clear = format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly");
    response.headers_mut().insert(SET_COOKIE, HeaderValue::from_str(&clear).expect("cookie is ascii"));
    response
}

/// Everything else: the portal on its own hostname, apps on theirs.
async fn dispatch(State(state): State<Arc<ProxyState>>, req: Request) -> Result<Response, ProxyError> {
    let host = host_of(&req);
    let token = token_of(req.headers());
    let session = live_session(&state, token).await?;
    let Some(app) = state.app_by_host(&host).await? else {
        return Ok(portal(&req));
    };
    let Some(session) = session else {
        return Ok(match &state.web_domain {
            Some(_) => {
                let origin = state.web.as_ref().map_or_default(|w| w.url.as_str());
                let next = req.uri().path_and_query().map_or("/", |p| p.as_str());
                redirect(&format!("{origin}{START_PATH}?app={}&next={}", app.metadata.name, encode(next)))
            }
            None => not_logged_in(),
        });
    };
    let checker = state.roles.checker(&session.identity).await?;
    checker.check_app(&app)?;
    let name = app.metadata.name.clone();
    let jwt = if let Some(jwt) = session.jwt_for(&name) {
        jwt
    } else {
        let ttl = (session.expires - chrono::Utc::now()).num_seconds().max(1);
        let jwt = state.client().issue_jwt(&session.identity.username, &name, ttl.unsigned_abs()).await?;
        session.remember_jwt(&name, jwt.clone());
        jwt
    };
    let caller = AppCaller { user: session.identity.username.clone(), roles: session.identity.roles.clone(), jwt };
    let path = req.uri().path().to_owned();
    let response = state.forward_app(&app, req, &path, &caller, &host).await?;
    tracing::info!(user = %caller.user, app = %name, %path, status = response.status().as_u16(), "app");
    Ok(response)
}

/// The portal hostname serves the console; anything but the root is a
/// request for a page the console does not have.
fn portal(req: &Request) -> Response {
    match req.uri().path() {
        "/" | "" => redirect(&format!("{}/", crate::ui::UI_PATH)),
        _ => (StatusCode::NOT_FOUND, Html(page(Tone::Plain, "Not found", "There is no such page on this proxy.")))
            .into_response(),
    }
}

fn not_logged_in() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Html(page(Tone::Plain, "Not signed in", "Run <code>wsh apps login</code> and open the link it prints.")),
    )
        .into_response()
}

/// A browser navigating, as opposed to a script that wants a status code.
fn wants_html(req: &Request) -> bool {
    req.headers().get(ACCEPT).and_then(|a| a.to_str().ok()).is_some_and(|a| a.contains("text/html"))
}

/// Percent-encodes a whole URL for use as a query value, `=` included,
/// which [`encode`] leaves alone for paths.
fn urlencode(s: &str) -> String {
    encode(s).replace('=', "%3D")
}

/// Percent-encodes a path for use as a query value.
fn encode(s: &str) -> String {
    s.replace('%', "%25").replace('&', "%26").replace('?', "%3F").replace('#', "%23").replace('+', "%2B")
}

fn warp_auth_loopback(redirect: &str) -> bool {
    warp_api::is_loopback_redirect(redirect)
}

fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let cookies = headers.get(COOKIE)?.to_str().ok()?;
    cookies.split(';').map(str::trim).find_map(|c| c.strip_prefix(&format!("{name}="))).map(str::to_owned)
}

fn random_nonce() -> String {
    let bytes: [u8; 16] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn cfg(err: impl std::fmt::Display) -> ProxyError {
    ProxyError::Config(err.to_string())
}

/// Serves the web router with no client certificates expected.
pub fn tls_config(cert_pem: &str, key_pem: &str) -> Result<Arc<rustls::ServerConfig>, ProxyError> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    warp_api::tls::init_crypto();
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<_, _>>().map_err(cfg)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(cfg)?;
    let mut config = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(chain, key).map_err(cfg)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub fn body_from(response: Response) -> Response<Body> {
    response
}
