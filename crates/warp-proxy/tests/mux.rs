//! One port, four kinds of client: `wsh` talking to the auth service, `wsh`
//! talking to the proxy, `kubectl`, and a browser.

mod common;

use std::sync::Arc;

use common::{Auth, join_token, start_auth};
use warp_api::client::{Trust, tls_config};
use warp_api::{ALPN_PROXY, Client, KUBE_SERVER_NAME, LoginRequest};
use warp_ca::Key;
use warp_proxy::mux::{self, Mux};
use warp_proxy::{ProxyState, Renewable, ServiceIdentity, WebInfo, web};
use warp_types::SystemRole;

const PORTAL: &str = "portal.test";

struct Harness {
    auth: Auth,
    url: String,
    port: u16,
    web_cert: String,
}

async fn start() -> Harness {
    let auth = start_auth().await;
    let roles = vec![SystemRole::Proxy];
    let token = join_token(&auth, &roles).await;
    let names = vec!["127.0.0.1".into(), KUBE_SERVER_NAME.into()];
    let identity =
        ServiceIdentity::join(&auth.url, &Trust::Ca(auth.host_ca.clone()), &token, roles, "localhost", names)
            .await
            .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let web = WebInfo { url: format!("https://{PORTAL}:{port}"), domain: PORTAL.into() };
    let url = format!("https://127.0.0.1:{port}");
    let state = Arc::new(ProxyState::new(Renewable::new(identity, None).unwrap(), Some(web), &url));
    let (cert, key) = web::self_signed(&[PORTAL.into(), "localhost".into()]).unwrap();
    let tls_state = state.clone();
    let mux = Mux {
        proxy_tls: Box::new(move || tls_state.tls()),
        proxy: warp_proxy::router(state.clone()),
        web: Some((web::tls_config(&cert, &key).unwrap(), web::router(state))),
        plain_http: true,
        auth_addr: auth.url.trim_start_matches("https://").to_owned(),
        state: None,
        cluster: "test".into(),
    };
    tokio::spawn(mux::serve(listener, mux, std::future::pending()));
    Harness { auth, url, port, web_cert: cert }
}

#[tokio::test]
async fn auth_traffic_passes_through_to_the_auth_service() {
    let h = start().await;
    let anonymous = Client::anonymous(&h.url, &Trust::Ca(h.auth.host_ca.clone())).unwrap();
    let ca = anonymous.ca().await.unwrap();
    assert_eq!(ca.host_tls_pem, h.auth.host_ca, "the auth service answered, with its own certificate chain");

    let key = Key::generate();
    let certs = anonymous
        .login(&LoginRequest {
            username: "alice".into(),
            password: "alice-password-1".into(),
            mfa_code: None,
            webauthn: None,
            public_key: key.public().to_base64(),
            ttl_secs: 600,
        })
        .await
        .unwrap();
    let alice = Client::with_identity(
        &h.url,
        &Trust::Ca(h.auth.host_ca.clone()),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(alice.whoami().await.unwrap().identity.username, "alice", "the client certificate reached auth");

    let proxy =
        Client::proxy(&h.url, &Trust::Ca(h.auth.host_ca.clone()), &certs.tls_cert_pem, &key.pkcs8_pem().unwrap())
            .unwrap();
    let response = proxy.http().post(format!("{}/v1/web/sessions", h.url)).send().await.unwrap();
    assert_eq!(response.status(), 200, "the same certificate works on the proxy api");
    let session: warp_api::WebSessionResponse = response.json().await.unwrap();
    assert_eq!(session.web_url.as_deref(), Some(format!("https://{PORTAL}:{}", h.port).as_str()));
}

#[tokio::test]
async fn kubectl_reaches_the_proxy_api_by_server_name() {
    let h = start().await;
    let alice = common::user_client(&h.auth, &h.auth.url, "alice", "alice-password-1").await;
    // kubectl offers HTTP ALPN only and names the server `kube.warp.local`.
    let (cert, key) = alice_certs(&h.auth).await;
    let config = tls_config(&Trust::Ca(h.auth.host_ca.clone()), Some((&cert, &key)), "http/1.1").unwrap();
    let kubectl = reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .resolve(KUBE_SERVER_NAME, ([127, 0, 0, 1], h.port).into())
        .build()
        .unwrap();
    let response = kubectl.get(format!("https://{KUBE_SERVER_NAME}:{}/kube/missing/api", h.port)).send().await.unwrap();
    assert_eq!(response.status(), 404, "proxy api answered: the cluster is unknown, the route was right");
    drop(alice);
}

#[tokio::test]
async fn browsers_get_the_web_side_and_load_balancers_may_speak_plain_http() {
    let h = start().await;
    let config = tls_config(&Trust::Ca(h.web_cert.clone()), None, "http/1.1").unwrap();
    let browser = reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(PORTAL, ([127, 0, 0, 1], h.port).into())
        .build()
        .unwrap();
    let response = browser.get(format!("https://{PORTAL}:{}/", h.port)).send().await.unwrap();
    assert_eq!(response.status(), 303, "the portal redirects to the console");
    assert!(response.headers()["location"].to_str().unwrap().starts_with("/-/warp/ui"));

    let plain = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let response = plain.get(format!("http://127.0.0.1:{}/healthz", h.port)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok");

    // Without the proxy's ALPN or kube server name, a user certificate still
    // lands on the web side, which does not know it.
    let (cert, key) = alice_certs(&h.auth).await;
    let config = tls_config(&Trust::Ca(h.web_cert.clone()), Some((&cert, &key)), "http/1.1").unwrap();
    let stray = reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .resolve("localhost", ([127, 0, 0, 1], h.port).into())
        .build()
        .unwrap();
    let response = stray.get(format!("https://localhost:{}/v1/web/sessions", h.port)).send().await.unwrap();
    assert_ne!(response.status(), 200);
}

#[tokio::test]
async fn a_stranger_learns_the_ca_and_the_address_from_any_hostname() {
    let h = start().await;
    // Over the load balancer's plain HTTP, and over TLS on a name that is
    // not the console's: `--proxy` may name either side.
    let plain = reqwest::Client::new();
    let found: warp_api::FindResponse = plain
        .get(format!("http://127.0.0.1:{}{}", h.port, warp_api::FIND_PATH))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(found.host_ca_pem, h.auth.host_ca);
    assert_eq!(found.api_url, h.url);
    assert_eq!(found.web_url, format!("https://{PORTAL}:{}", h.port));
    assert!(!found.cluster.is_empty());

    let config = tls_config(&Trust::Ca(h.web_cert.clone()), None, "http/1.1").unwrap();
    let stranger = reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .resolve("localhost", ([127, 0, 0, 1], h.port).into())
        .build()
        .unwrap();
    let response = stranger.get(format!("https://localhost:{}{}", h.port, warp_api::FIND_PATH)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let again: warp_api::FindResponse = response.json().await.unwrap();
    assert_eq!(again.host_ca_pem, found.host_ca_pem);
}

async fn alice_certs(auth: &Auth) -> (String, String) {
    let anonymous = Client::anonymous(&auth.url, &Trust::Ca(auth.host_ca.clone())).unwrap();
    let key = Key::generate();
    let certs = anonymous
        .login(&LoginRequest {
            username: "alice".into(),
            password: "alice-password-1".into(),
            mfa_code: None,
            webauthn: None,
            public_key: key.public().to_base64(),
            ttl_secs: 600,
        })
        .await
        .unwrap();
    (certs.tls_cert_pem, key.pkcs8_pem().unwrap().to_string())
}

#[allow(dead_code)]
const _: &str = ALPN_PROXY;
