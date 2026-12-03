//! Kubernetes through the proxy: an agent announces two clusters backed by
//! an echo API server, and the proxy decides who may reach them as whom.

mod common;

use std::sync::Arc;

use common::{Auth, ECHO_UPGRADE, get_json, join_token, kubeconfig_for, start_auth, start_echo, user_client};
use warp_api::client::Trust;
use warp_api::tls;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::kube::KubeUpstream;
use warp_proxy::{ProxyState, Renewable, ServiceIdentity};
use warp_types::SystemRole;

struct Harness {
    auth: Auth,
    proxy_url: String,
}

async fn start() -> Harness {
    let auth = start_auth().await;
    let echo = start_echo().await;
    let dir = tempfile::tempdir().unwrap();
    let kubeconfig = kubeconfig_for(dir.path(), echo);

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
    let state = Arc::new(ProxyState::new(Renewable::new(identity, None).unwrap(), None, "https://127.0.0.1"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));

    let dev =
        KubeUpstream::from_kubeconfig("dev", &kubeconfig, None, warp_types::labels::labels([("env", "dev")])).unwrap();
    let prod = KubeUpstream::from_kubeconfig("prod", &kubeconfig, None, warp_types::labels::labels([("env", "prod")]))
        .unwrap();
    let targets = vec![Target::Kube(dev), Target::Kube(prod)];
    let token = join_token(&auth, &[SystemRole::Kube]).await;
    let agent_identity = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::Kube],
        "agent-1",
        vec![],
    )
    .await
    .unwrap();
    let client = agent_identity.client().unwrap();
    let agent = Arc::new(Agent::new(Renewable::new(agent_identity, None).unwrap(), targets));
    agent.register(&client).await.unwrap();
    let run_url = proxy_url.clone();
    tokio::spawn(async move { agent.run(&run_url).await });
    for _ in 0..100 {
        if state.tunnels.get("kube/dev").is_some() && state.tunnels.get("kube/prod").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(state.tunnels.targets().len(), 2, "agent connected");
    std::mem::forget(dir);
    Harness { auth, proxy_url }
}

#[tokio::test]
async fn forwards_with_impersonation_from_roles_and_traits() {
    let h = start().await;
    let alice = user_client(&h.auth, &h.proxy_url, "alice", "alice-password-1").await.http();
    let (status, body) = get_json(&alice, &format!("{}/kube/dev/api/v1/namespaces?limit=5", h.proxy_url)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["path"], "/api/v1/namespaces");
    assert_eq!(body["query"], "limit=5");
    assert_eq!(body["headers"]["impersonate-user"], "alice");
    assert_eq!(body["headers"]["impersonate-group"], serde_json::json!(["developers", "payments"]));
    assert_eq!(body["headers"]["authorization"], "Bearer upstream-secret");

    let (status, body) = get_json(&alice, &format!("{}/kube/dev", h.proxy_url)).await;
    assert_eq!(status, 200);
    assert_eq!(body["path"], "/");
}

#[tokio::test]
async fn labels_and_kube_users_decide_access() {
    let h = start().await;
    let alice = user_client(&h.auth, &h.proxy_url, "alice", "alice-password-1").await.http();
    let (status, body) = get_json(&alice, &format!("{}/kube/prod/api", h.proxy_url)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["kind"], "Status");
    let (status, _) = get_json(&alice, &format!("{}/kube/missing/api", h.proxy_url)).await;
    assert_eq!(status, 404);

    let otto = user_client(&h.auth, &h.proxy_url, "otto", "otto-password-12").await.http();
    let (status, body) = get_json(&otto, &format!("{}/kube/prod/api", h.proxy_url)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["headers"]["impersonate-user"], "ops-bot");
    assert!(body["headers"].get("impersonate-group").is_none());
}

#[tokio::test]
async fn client_supplied_impersonation_headers_are_dropped() {
    let h = start().await;
    let alice = user_client(&h.auth, &h.proxy_url, "alice", "alice-password-1").await.http();
    let response = alice
        .get(format!("{}/kube/dev/api", h.proxy_url))
        .header("Impersonate-User", "system:admin")
        .header("Impersonate-Group", "system:masters")
        .header("Authorization", "Bearer forged")
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["headers"]["impersonate-user"], "alice");
    assert_eq!(body["headers"]["impersonate-group"], serde_json::json!(["developers", "payments"]));
    assert_eq!(body["headers"]["authorization"], "Bearer upstream-secret");
}

#[tokio::test]
async fn anonymous_and_foreign_certificates_are_refused() {
    let h = start().await;
    let anonymous = common::anonymous_proxy_http(&h.auth);
    let (status, _) = get_json(&anonymous, &format!("{}/kube/dev/api", h.proxy_url)).await;
    assert_eq!(status, 401);
    let response = anonymous.get(format!("{}/healthz", h.proxy_url)).send().await.unwrap();
    assert_eq!(response.status(), 200);
}

/// `kubectl exec` and `port-forward` switch protocols; the bytes must flow
/// user → proxy → tunnel → agent → API server and back.
#[tokio::test]
async fn upgraded_connections_carry_bytes_both_ways() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = start().await;
    let alice = user_client(&h.auth, &h.proxy_url, "alice", "alice-password-1").await.http();
    let response = alice
        .get(format!("{}/kube/dev/api/v1/namespaces/default/pods/web/portforward", h.proxy_url))
        .header("connection", "upgrade")
        .header("upgrade", ECHO_UPGRADE)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 101, "{}", response.text().await.unwrap_or_default());
    let mut stream = response.upgrade().await.unwrap();
    for payload in [&b"ping through the tunnel"[..], &[0u8, 1, 2, 255][..]] {
        stream.write_all(payload).await.unwrap();
        let mut back = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(back, payload);
    }
}
