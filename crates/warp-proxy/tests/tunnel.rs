//! An agent tunnelling a cluster and an app out to the proxy.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Auth, get_json, join_token, kubeconfig_for, start_auth, start_echo, user_client};
use warp_api::client::Trust;
use warp_api::tls;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::apps::AppUpstream;
use warp_proxy::kube::KubeUpstream;
use warp_proxy::{ProxyState, Renewable, ServiceIdentity, WebInfo, web};
use warp_types::{Kind, SystemRole};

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
    let dir = tempfile::tempdir().unwrap();
    let kubeconfig = kubeconfig_for(dir.path(), echo);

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
    let (cert, key) = web::self_signed(&[PORTAL.into(), APP_HOST.into()]).unwrap();
    tokio::spawn(tls::serve(
        web_listener,
        web::tls_config(&cert, &key).unwrap(),
        web::router(state.clone()),
        std::future::pending(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));

    let targets = vec![
        Target::Kube(
            KubeUpstream::from_kubeconfig("dev", &kubeconfig, None, warp_types::labels::labels([("env", "dev")]))
                .unwrap(),
        ),
        Target::App(
            AppUpstream::new(
                "echo",
                &format!("http://{echo}"),
                Some(format!("{APP_HOST}:{web_port}")),
                warp_types::Labels::default(),
                false,
            )
            .unwrap(),
        ),
    ];
    let roles = Agent::roles_for(&targets);
    assert_eq!(roles, [SystemRole::Kube, SystemRole::App]);
    let token = join_token(&auth, &roles).await;
    let agent_identity =
        ServiceIdentity::join(&auth.url, &Trust::Ca(auth.host_ca.clone()), &token, roles, "agent-1", vec![])
            .await
            .unwrap();
    let agent = Arc::new(Agent::new(Renewable::new(agent_identity.clone(), None).unwrap(), targets));
    agent.register(&agent_identity.client().unwrap()).await.unwrap();
    let proxy = proxy_url.clone();
    tokio::spawn(async move { agent.run(&proxy).await });

    for _ in 0..100 {
        if state.tunnels.get("kube/dev").is_some() && state.tunnels.get("app/echo").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(state.tunnels.targets().len(), 2, "agent connected");
    std::mem::forget(dir);
    Harness { auth, proxy_url, web_port, state }
}

#[tokio::test]
async fn kubernetes_through_the_tunnel() {
    let h = start().await;
    assert_eq!(h.state.tunnels.targets().len(), 2);
    assert_eq!(h.auth.service.store().list::<warp_types::KubeCluster>().await.unwrap().len(), 1);
    let alice = user_client(&h.auth, &h.proxy_url, "alice", "alice-password-1").await;
    assert!(
        alice.list_resources(Kind::KubeCluster).await.is_err(),
        "alice has no API rules; the proxy reads clusters, not she"
    );
    let http = alice.http();
    let (status, body) = get_json(&http, &format!("{}/kube/dev/api/v1/pods?watch=0", h.proxy_url)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["path"], "/api/v1/pods");
    assert_eq!(body["query"], "watch=0");
    assert_eq!(body["headers"]["impersonate-user"], "alice");
    assert_eq!(body["headers"]["impersonate-group"], serde_json::json!(["developers", "payments"]));
    assert_eq!(body["headers"]["authorization"], "Bearer upstream-secret");
    assert!(body["headers"].get("warp-target").is_none(), "tunnel bookkeeping must not leak: {body}");

    let (status, _) = get_json(&http, &format!("{}/kube/nowhere/api", h.proxy_url)).await;
    assert_eq!(status, 404);
    let otto = user_client(&h.auth, &h.proxy_url, "otto", "otto-password-12").await.http();
    let (status, body) = get_json(&otto, &format!("{}/kube/dev/api", h.proxy_url)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["headers"]["impersonate-user"], "ops-bot");
}

#[tokio::test]
async fn apps_through_the_tunnel() {
    let h = start().await;
    let api = user_client(&h.auth, &h.proxy_url, "alice", "alice-password-1").await;
    let response = api.http().post(format!("{}/v1/web/sessions", h.proxy_url)).send().await.unwrap();
    let session: warp_api::WebSessionResponse = response.json().await.unwrap();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", h.web_port).parse().unwrap();
    let browser = reqwest::Client::builder()
        .cookie_store(true)
        .danger_accept_invalid_certs(true)
        .resolve(PORTAL, addr)
        .resolve(APP_HOST, addr)
        .build()
        .unwrap();
    let response = browser
        .get(format!("https://{PORTAL}:{}/-/warp/login?code={}", h.web_port, session.code))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = browser.get(format!("https://{APP_HOST}:{}/dashboard", h.web_port)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["path"], "/dashboard", "{body}");
    assert_eq!(body["headers"]["warp-user"], "alice");
    assert_eq!(body["headers"]["x-forwarded-host"], APP_HOST);
    let jwt = body["headers"]["warp-jwt"].as_str().unwrap();
    let key = warp_ca::PublicKey::from_base64(&h.auth.service.jwt_public_key()).unwrap();
    assert_eq!(warp_ca::jwt::verify(jwt, &[key], chrono::Utc::now()).unwrap().aud, "echo");
}

#[tokio::test]
async fn tunnels_need_matching_roles() {
    let auth = start_auth().await;
    let token = join_token(&auth, &[SystemRole::Proxy]).await;
    let identity = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::Proxy],
        "localhost",
        vec!["127.0.0.1".into()],
    )
    .await
    .unwrap();
    let state = Arc::new(ProxyState::new(Renewable::new(identity.clone(), None).unwrap(), None, "https://127.0.0.1"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));

    let token = join_token(&auth, &[SystemRole::App]).await;
    let app_only = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::App],
        "agent-2",
        vec![],
    )
    .await
    .unwrap();
    let response = proxy_http(&app_only, &proxy_url)
        .get(format!("{proxy_url}/v1/tunnel"))
        .header("upgrade", "warp-tunnel")
        .header("connection", "upgrade")
        .header("warp-targets", "kube/dev")
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status, 403, "an app-only agent may not announce a cluster: {body}");

    let user = user_client(&auth, &proxy_url, "alice", "alice-password-1").await.http();
    let response = user
        .get(format!("{proxy_url}/v1/tunnel"))
        .header("upgrade", "warp-tunnel")
        .header("warp-targets", "kube/dev")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401, "people cannot open tunnels");
}

#[tokio::test(flavor = "multi_thread")]
async fn agents_serve_only_the_targets_they_registered() {
    let h = start().await;
    // A second kube agent cannot announce the first agent's cluster, nor
    // register a record over it.
    let token = join_token(&h.auth, &[SystemRole::Kube]).await;
    let other = ServiceIdentity::join(
        &h.auth.url,
        &Trust::Ca(h.auth.host_ca.clone()),
        &token,
        vec![SystemRole::Kube],
        "agent-2",
        vec![],
    )
    .await
    .unwrap();
    let hijack = proxy_http(&other, &h.proxy_url)
        .get(format!("{}/v1/tunnel", h.proxy_url))
        .header("warp-targets", "kube/dev")
        .send()
        .await
        .unwrap();
    assert_eq!(hijack.status(), 403, "{}", hijack.text().await.unwrap_or_default());
    let relabel = serde_json::json!({"kind": "kube_cluster", "metadata": {"name": "dev", "labels": {"env": "dev", "warp.dev/agent": "agent-2"}}, "spec": {}});
    let took = other.client().unwrap().apply_resource(Kind::KubeCluster, &relabel).await.unwrap_err();
    assert!(matches!(took, warp_api::ClientError::Api { status, .. } if status == 403), "{took}");
    let unlabelled =
        serde_json::json!({"kind": "kube_cluster", "metadata": {"name": "mine", "labels": {"env": "dev"}}, "spec": {}});
    let missing = other.client().unwrap().apply_resource(Kind::KubeCluster, &unlabelled).await.unwrap_err();
    assert!(matches!(missing, warp_api::ClientError::Api { status, .. } if status == 403), "{missing}");
    let labelled = serde_json::json!({"kind": "kube_cluster", "metadata": {"name": "mine", "labels": {"env": "dev", "warp.dev/agent": "agent-2"}}, "spec": {}});
    other.client().unwrap().apply_resource(Kind::KubeCluster, &labelled).await.unwrap();

    // Announcements expire unless renewed, so a gone agent's names free up;
    // a record without an expiry predates that and is taken over at once.
    let dev = h.auth.service.store().get::<warp_types::KubeCluster>("dev").await.unwrap().unwrap();
    assert!(dev.metadata.expires.is_some(), "announcements carry an expiry");
    let legacy = serde_json::json!({"kind": "kube_cluster", "metadata": {"name": "old", "labels": {"warp.dev/agent": "agent-1"}}, "spec": {}});
    h.auth.service.store().upsert(&serde_json::from_value::<warp_types::KubeCluster>(legacy).unwrap()).await.unwrap();
    let claim = serde_json::json!({"kind": "kube_cluster", "metadata": {"name": "old", "labels": {"warp.dev/agent": "agent-2"}}, "spec": {}});
    other.client().unwrap().apply_resource(Kind::KubeCluster, &claim).await.unwrap();

    // Everything an agent serves goes in one request: what is refused is
    // named, the rest is announced, and repeating it is not an event.
    let later = chrono::Utc::now() + chrono::TimeDelta::seconds(90);
    let mine = |name: &str| serde_json::json!({"kind": "kube_cluster", "metadata": {"name": name, "expires": later, "labels": {"env": "dev", "warp.dev/agent": "agent-2"}}, "spec": {}});
    let role = serde_json::json!({"kind": "role", "metadata": {"name": "sneaky"}, "spec": {}});
    let batch = [mine("mine"), mine("dev"), mine("third"), role];
    let reply = other.client().unwrap().announce(&batch).await.unwrap();
    let refused: Vec<&str> = reply.refused.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(refused, ["dev", "sneaky"], "{:?}", reply.refused);
    assert!(h.auth.service.store().get::<warp_types::KubeCluster>("third").await.unwrap().is_some());
    let updates = || async {
        let filter = warp_auth::audit::EventFilter { event_type: Some("resource".into()), ..Default::default() };
        h.auth.service.audit().list(&filter).await.unwrap().len()
    };
    let before = updates().await;
    assert!(other.client().unwrap().announce(&[mine("mine"), mine("third")]).await.unwrap().refused.is_empty());
    assert_eq!(updates().await, before, "a renewal is not recorded");
    let moved = serde_json::json!({"kind": "kube_cluster", "metadata": {"name": "third", "expires": later, "labels": {"env": "prod", "warp.dev/agent": "agent-2"}}, "spec": {}});
    other.client().unwrap().announce(&[moved]).await.unwrap();
    assert_eq!(updates().await, before + 1, "a change is");
}

/// An HTTP client for the proxy API, authenticated as `service`.
fn proxy_http(service: &ServiceIdentity, proxy_url: &str) -> reqwest::Client {
    warp_api::Client::proxy(proxy_url, &Trust::Ca(service.host_ca_pem.clone()), &service.tls_cert_pem, &service.key_pem)
        .unwrap()
        .http()
}
