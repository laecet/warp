//! Application access through the browser-facing side, with the apps
//! announced by an agent.

mod common;

use std::sync::Arc;

use common::{Auth, join_token, start_auth, start_echo, user_client};
use warp_api::client::Trust;
use warp_api::tls;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::apps::AppUpstream;
use warp_proxy::{ProxyState, Renewable, ServiceIdentity, WebInfo, web};
use warp_types::SystemRole;

const PORTAL: &str = "portal.test";
const APP_HOST: &str = "echo.portal.test";

struct Harness {
    auth: Auth,
    proxy_url: String,
    web_port: u16,
    state: Arc<ProxyState>,
}

async fn start() -> Harness {
    let auth = start_auth().await;
    let echo = start_echo().await;

    let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = web_listener.local_addr().unwrap().port();

    let roles = vec![SystemRole::Proxy];
    let token = join_token(&auth, &roles).await;
    let identity = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        roles,
        "localhost",
        vec!["127.0.0.1".into()],
    )
    .await
    .unwrap();
    let web = WebInfo { url: format!("https://{PORTAL}:{web_port}"), domain: PORTAL.into() };
    let state = Arc::new(ProxyState::new(Renewable::new(identity, None).unwrap(), Some(web), "https://127.0.0.1"));
    let app = AppUpstream::new(
        "echo",
        &format!("http://{echo}"),
        Some(format!("{APP_HOST}:{web_port}")),
        warp_types::labels::labels([("team", "platform")]),
        false,
    )
    .unwrap();
    let secret = AppUpstream::new(
        "secret",
        &format!("http://{echo}"),
        Some(format!("secret.portal.test:{web_port}")),
        warp_types::Labels::default(),
        false,
    )
    .unwrap();
    let token = join_token(&auth, &[SystemRole::App]).await;
    let agent_identity = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::App],
        "agent-1",
        vec![],
    )
    .await
    .unwrap();
    let agent = Arc::new(Agent::new(
        Renewable::new(agent_identity.clone(), None).unwrap(),
        vec![Target::App(app), Target::App(secret)],
    ));
    agent.register(&agent_identity.client().unwrap()).await.unwrap();

    let (cert, key) = web::self_signed(&[PORTAL.into(), APP_HOST.into(), "secret.portal.test".into()]).unwrap();
    tokio::spawn(tls::serve(
        web_listener,
        web::tls_config(&cert, &key).unwrap(),
        web::router(state.clone()),
        std::future::pending(),
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));
    let run_url = proxy_url.clone();
    tokio::spawn(async move { agent.run(&run_url).await });
    for _ in 0..100 {
        if state.tunnels.get("app/echo").is_some() && state.tunnels.get("app/secret").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(state.tunnels.targets().len(), 2, "agent connected");
    Harness { auth, proxy_url, web_port, state }
}

/// A browser: cookies, redirects, and our test hostnames resolved locally.
fn browser(h: &Harness) -> reqwest::Client {
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", h.web_port).parse().unwrap();
    reqwest::Client::builder()
        .cookie_store(true)
        .danger_accept_invalid_certs(true)
        .resolve(PORTAL, addr)
        .resolve(APP_HOST, addr)
        .resolve("secret.portal.test", addr)
        .build()
        .unwrap()
}

async fn session_code(h: &Harness, user: &str, password: &str) -> String {
    let api = user_client(&h.auth, &h.proxy_url, user, password).await;
    let response = api.http().post(format!("{}/v1/web/sessions", h.proxy_url)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let body: warp_api::WebSessionResponse = response.json().await.unwrap();
    assert_eq!(body.web_url.as_deref(), Some(format!("https://{PORTAL}:{}", h.web_port).as_str()));
    body.code
}

#[tokio::test]
async fn code_exchange_portal_and_app_forwarding() {
    let h = start().await;
    let browser = browser(&h);
    let code = session_code(&h, "alice", "alice-password-1").await;

    let portal_url = format!("https://{PORTAL}:{}", h.web_port);
    let response = browser.get(format!("{portal_url}/-/warp/login?code={code}")).send().await.unwrap();
    assert_eq!(response.status(), 200, "redirected to the console");
    assert!(response.url().path().starts_with("/-/warp/ui"), "{}", response.url());
    let me: serde_json::Value =
        browser.get(format!("{portal_url}/-/warp/api/me")).send().await.unwrap().json().await.unwrap();
    assert_eq!(me["username"], "alice");
    assert_eq!(me["console"], false, "a wsh session keeps the certificate on the user's machine");
    let apps: serde_json::Value =
        browser.get(format!("{portal_url}/-/warp/api/apps")).send().await.unwrap().json().await.unwrap();
    let names: Vec<&str> = apps.as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["echo", "secret"], "alice may open every app");
    assert_eq!(apps[0]["start_url"], "/-/warp/start?app=echo");
    let console = browser.get(format!("{portal_url}/-/warp/api/resources/server")).send().await.unwrap();
    assert_eq!(console.status(), 403, "console calls need a password login");

    let response = browser.get(format!("https://{APP_HOST}:{}/hello/world?x=1", h.web_port)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["path"], "/hello/world", "{body}");
    assert_eq!(body["query"], "x=1");
    assert_eq!(body["headers"]["warp-user"], "alice");
    assert_eq!(body["headers"]["warp-roles"], "dev");
    assert_eq!(body["headers"]["x-forwarded-host"], APP_HOST);
    assert!(body["headers"].get("cookie").is_none(), "session cookie must not reach the app: {body}");

    let jwt = body["headers"]["warp-jwt"].as_str().unwrap();
    let ca = h.auth.service.jwt_public_key();
    let key = warp_ca::PublicKey::from_base64(&ca).unwrap();
    let claims = warp_ca::jwt::verify(jwt, &[key], chrono::Utc::now()).unwrap();
    assert_eq!(claims.sub, "alice");
    assert_eq!(claims.aud, "echo");
    assert_eq!(claims.roles, ["dev"]);

    let again = browser.get(format!("https://{APP_HOST}:{}/", h.web_port)).send().await.unwrap();
    assert_eq!(again.status(), 200, "the app host now has its own cookie");
}

#[tokio::test]
async fn app_cookies_accompany_cross_site_posts() {
    let h = start().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", h.web_port).parse().unwrap();
    let hop = reqwest::Client::builder()
        .cookie_store(true)
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(PORTAL, addr)
        .resolve(APP_HOST, addr)
        .build()
        .unwrap();
    let code = session_code(&h, "alice", "alice-password-1").await;
    let portal_url = format!("https://{PORTAL}:{}", h.web_port);
    let console = hop.get(format!("{portal_url}/-/warp/login?code={code}")).send().await.unwrap();
    assert_eq!(console.status(), 303);
    let cookie = console.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("SameSite=Lax"), "the console's cookie stays first-party: {cookie}");

    // Opening the app carries the session over: the portal's start hands the
    // app host a code, and the cookie it sets may follow a SAML provider's POST.
    let app_url = format!("https://{APP_HOST}:{}", h.web_port);
    let to_start = hop.get(format!("{app_url}/")).send().await.unwrap();
    assert_eq!(to_start.status(), 303);
    let start_url = to_start.headers()["location"].to_str().unwrap().to_owned();
    assert!(start_url.starts_with(&format!("{portal_url}/-/warp/start?app=echo")), "{start_url}");
    let to_app = hop.get(&start_url).send().await.unwrap();
    assert_eq!(to_app.status(), 303);
    let login_url = to_app.headers()["location"].to_str().unwrap().to_owned();
    assert!(login_url.starts_with(&format!("{app_url}/-/warp/login?code=")), "{login_url}");
    let logged_in = hop.get(&login_url).send().await.unwrap();
    assert_eq!(logged_in.status(), 303);
    let cookie = logged_in.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("SameSite=None"), "{cookie}");
    assert!(cookie.contains("Secure"), "{cookie}");
}

#[tokio::test]
async fn codes_are_single_use_and_sessions_can_end() {
    let h = start().await;
    let browser = browser(&h);
    let code = session_code(&h, "alice", "alice-password-1").await;
    let portal_url = format!("https://{PORTAL}:{}", h.web_port);
    assert_eq!(browser.get(format!("{portal_url}/-/warp/login?code={code}")).send().await.unwrap().status(), 200);
    let reused = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(PORTAL, format!("127.0.0.1:{}", h.web_port).parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(reused.get(format!("{portal_url}/-/warp/login?code={code}")).send().await.unwrap().status(), 401);
    assert_eq!(browser.get(format!("{portal_url}/-/warp/logout")).send().await.unwrap().status(), 200);
    assert_eq!(browser.get(format!("{portal_url}/-/warp/api/me")).send().await.unwrap().status(), 401);
    assert_eq!(h.state.tunnels.targets().len(), 2, "ending a browser session leaves the agent connected");
}

#[tokio::test]
async fn users_without_app_access_are_refused() {
    let h = start().await;
    let browser = browser(&h);
    let code = session_code(&h, "otto", "otto-password-12").await;
    let portal_url = format!("https://{PORTAL}:{}", h.web_port);
    let response = browser.get(format!("{portal_url}/-/warp/login?code={code}")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let apps: serde_json::Value =
        browser.get(format!("{portal_url}/-/warp/api/apps")).send().await.unwrap().json().await.unwrap();
    assert_eq!(apps, serde_json::json!([]), "otto's role allows no apps");
    let response = browser.get(format!("https://{APP_HOST}:{}/", h.web_port)).send().await.unwrap();
    assert_eq!(response.status(), 403);
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", h.web_port).parse().unwrap();
    let anonymous = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(APP_HOST, addr)
        .resolve(PORTAL, addr)
        .build()
        .unwrap();
    let response = anonymous.get(format!("https://{APP_HOST}:{}/", h.web_port)).send().await.unwrap();
    assert_eq!(response.status(), 401, "no session anywhere ends at the portal's sign-in page");
}

#[tokio::test]
async fn signed_out_browsers_are_sent_to_sign_in_and_back() {
    let h = start().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", h.web_port).parse().unwrap();
    let anonymous = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(PORTAL, addr)
        .build()
        .unwrap();
    let start_url = format!("https://{PORTAL}:{}/-/warp/start?app=echo&next=/applications", h.web_port);
    let response = anonymous.get(&start_url).header("accept", "text/html").send().await.unwrap();
    assert_eq!(response.status(), 303);
    let location = response.headers()["location"].to_str().unwrap();
    assert_eq!(location, "/-/warp/ui/login?next=/-/warp/start%3Fapp%3Decho%26next%3D/applications");
    let script = anonymous.get(&start_url).send().await.unwrap();
    assert_eq!(script.status(), 401, "a client that asks for no page still gets a status");
}
