//! Two proxies, one cluster: an agent tunnels to one of them, and a person
//! who lands on the other is served all the same. Browser sessions are
//! shared the same way.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Auth, ECHO_UPGRADE, get_json, join_token, kubeconfig_for, start_auth, start_echo, user_client};
use warp_api::client::Trust;
use warp_api::tls;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::kube::KubeUpstream;
use warp_proxy::{PeerInfo, ProxyState, Renewable, ServiceIdentity};
use warp_types::{Kind, SystemRole};

struct Proxy {
    state: Arc<ProxyState>,
    url: String,
}

async fn start_proxy(auth: &Auth, name: &str) -> Proxy {
    let roles = vec![SystemRole::Proxy];
    let token = join_token(auth, &roles).await;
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let state = Arc::new(
        ProxyState::new(Renewable::new(identity, None).unwrap(), None, &url)
            .with_peer(PeerInfo { name: name.into(), url: url.clone() }),
    );
    tokio::spawn(tls::serve(listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));
    tokio::spawn(state.clone().announce_forever());
    tokio::spawn(state.clone().watch_forever());
    Proxy { state, url }
}

async fn wait_for(mut condition: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if condition().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not met in time");
}

struct Harness {
    auth: Auth,
    a: Proxy,
    b: Proxy,
}

/// An agent serving `dev` through proxy `a`; nothing tunnels to `b`.
async fn start() -> Harness {
    start_agent(false).await
}

/// An agent dialling both proxies through one balanced address, the way a
/// load balancer fronts them in a cluster.
async fn start_meshed() -> Harness {
    start_agent(true).await
}

async fn start_agent(balanced: bool) -> Harness {
    let auth = start_auth().await;
    let echo = start_echo().await;
    let dir = tempfile::tempdir().unwrap();
    let kubeconfig = kubeconfig_for(dir.path(), echo);
    let a = start_proxy(&auth, "proxy-a").await;
    let b = start_proxy(&auth, "proxy-b").await;
    let auth_client = auth.service.clone();
    wait_for(async || auth_client.store().get::<warp_types::Proxy>("proxy-b").await.unwrap().is_some()).await;

    let dev =
        KubeUpstream::from_kubeconfig("dev", &kubeconfig, None, warp_types::labels::labels([("env", "dev")])).unwrap();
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
    let agent = Arc::new(Agent::new(Renewable::new(agent_identity, None).unwrap(), vec![Target::Kube(dev)]));
    agent.register(&client).await.unwrap();
    let run_url = if balanced { start_balancer(&[&a.url, &b.url]).await } else { a.url.clone() };
    tokio::spawn(async move { agent.run(&run_url).await });
    let store = auth.service.clone();
    let (a_state, b_state) = (a.state.clone(), b.state.clone());
    wait_for(async || {
        a_state.tunnels.get("kube/dev").is_some()
            && store.store().get::<warp_types::Tunnel>("agent-1.proxy-a").await.unwrap().is_some()
            && (!balanced
                || (b_state.tunnels.get("kube/dev").is_some()
                    && store.store().get::<warp_types::Tunnel>("agent-1.proxy-b").await.unwrap().is_some()))
    })
    .await;
    std::mem::forget(dir);
    Harness { auth, a, b }
}

/// A TCP balancer handing connections to `backends` in turn.
async fn start_balancer(backends: &[&str]) -> String {
    let addrs: Vec<String> = backends.iter().map(|u| u.trim_start_matches("https://").to_owned()).collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        for turn in 0.. {
            let Ok((mut inbound, _)) = listener.accept().await else { return };
            let backend = addrs[turn % addrs.len()].clone();
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(backend).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    url
}

#[tokio::test]
async fn a_request_to_the_other_proxy_reaches_the_agent() {
    let h = start().await;
    assert!(h.b.state.tunnels.get("kube/dev").is_none(), "b holds no tunnel itself");
    let record: warp_types::Tunnel = h.auth.service.store().expect("agent-1.proxy-a").await.unwrap();
    assert_eq!(record.spec.proxy, "proxy-a");
    assert_eq!(record.spec.agent, "agent-1");
    assert_eq!(record.spec.targets, ["kube/dev"]);

    let alice = user_client(&h.auth, &h.b.url, "alice", "alice-password-1").await.http();
    let (status, body) = get_json(&alice, &format!("{}/kube/dev/api/v1/namespaces?limit=5", h.b.url)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["path"], "/api/v1/namespaces");
    assert_eq!(body["query"], "limit=5");
    assert_eq!(body["headers"]["impersonate-user"], "alice");
    assert_eq!(body["headers"]["impersonate-group"], serde_json::json!(["developers", "payments"]));

    // Authorisation happens on the proxy the person reached, with their
    // own roles: otto's `ops` role reaches dev as ops-bot.
    let otto = user_client(&h.auth, &h.b.url, "otto", "otto-password-12").await.http();
    let (status, body) = get_json(&otto, &format!("{}/kube/dev/api", h.b.url)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["headers"]["impersonate-user"], "ops-bot");
    let (status, _) = get_json(&otto, &format!("{}/kube/prod/api", h.b.url)).await;
    assert_eq!(status, 404, "a cluster nobody announced is unknown on every proxy");
}

#[tokio::test]
async fn an_agent_behind_a_balancer_tunnels_to_every_proxy() {
    let h = start_meshed().await;
    for (proxy, state) in [("proxy-a", &h.a.state), ("proxy-b", &h.b.state)] {
        let record: warp_types::Tunnel = h.auth.service.store().expect(&format!("agent-1.{proxy}")).await.unwrap();
        assert_eq!((record.spec.proxy.as_str(), record.spec.agent.as_str()), (proxy, "agent-1"));
        assert_eq!(state.tunnels.snapshot(), [("agent-1".to_owned(), vec!["kube/dev".to_owned()])], "one tunnel each");
    }
    let alice = user_client(&h.auth, &h.b.url, "alice", "alice-password-1").await.http();
    let (status, body) = get_json(&alice, &format!("{}/kube/dev/api", h.b.url)).await;
    assert_eq!(status, 200, "{body}");

    // The agent keeps probing; a proxy it holds answers without a second
    // tunnel, so the records stay one per proxy.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let records = h.auth.service.store().list::<warp_types::Tunnel>().await.unwrap();
    let mut names: Vec<String> = records.into_iter().map(|t| t.metadata.name).collect();
    names.sort();
    assert_eq!(names, ["agent-1.proxy-a", "agent-1.proxy-b"]);
}

#[tokio::test]
async fn the_root_path_crosses_the_peer_link() {
    let h = start().await;
    let alice = user_client(&h.auth, &h.b.url, "alice", "alice-password-1").await.http();
    for url in [format!("{}/kube/dev", h.b.url), format!("{}/kube/dev?watch=1", h.b.url)] {
        let (status, body) = get_json(&alice, &url).await;
        assert_eq!(status, 200, "{url}: {body}");
        assert_eq!(body["path"], "/");
    }
}

#[tokio::test]
async fn upgrades_cross_the_peer_link() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = start().await;
    let alice = user_client(&h.auth, &h.b.url, "alice", "alice-password-1").await.http();
    let response = alice
        .get(format!("{}/kube/dev/api/v1/namespaces/default/pods/web/portforward", h.b.url))
        .header("connection", "upgrade")
        .header("upgrade", ECHO_UPGRADE)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 101, "{}", response.text().await.unwrap_or_default());
    let mut stream = response.upgrade().await.unwrap();
    for payload in [&b"ping through two proxies"[..], &[0u8, 1, 2, 255][..]] {
        stream.write_all(payload).await.unwrap();
        let mut back = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(back, payload);
    }
}

#[tokio::test]
async fn only_proxies_may_use_the_peer_path() {
    let h = start().await;
    let alice = user_client(&h.auth, &h.a.url, "alice", "alice-password-1").await.http();
    let response = alice
        .get(format!("{}/v1/peer/api", h.a.url))
        .header(warp_proxy::tunnel::TARGET_HEADER, "kube/dev")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401, "a person's certificate is not a proxy's");
}

#[tokio::test]
async fn browser_sessions_are_shared_and_revoked_everywhere() {
    let h = start().await;
    let identity = warp_ca::Identity {
        username: "alice".into(),
        cluster: "test".into(),
        roles: vec!["dev".into()],
        traits: warp_types::Traits::new(),
        expires: chrono::Utc::now() + chrono::Duration::hours(1),
    };
    let code = h.a.state.sessions.create(identity).await.unwrap();
    // The code is redeemed on the other proxy, once.
    let session = h.b.state.sessions.redeem(&code).await.unwrap().expect("code known everywhere");
    assert_eq!(session.identity.username, "alice");
    assert!(session.client.is_none(), "an app session carries no console credentials");
    assert!(h.a.state.sessions.redeem(&code).await.unwrap().is_none(), "codes are single use");
    assert!(h.a.state.sessions.get(&session.token).await.unwrap().is_some());

    let stored = h.auth.service.store().expect::<warp_types::WebSession>(&session.token).await.unwrap();
    assert_eq!(stored.spec.user, "alice");
    assert!(stored.spec.code.is_none(), "the code is cleared when redeemed");

    // People reading the resource see who is signed in, not the keys.
    let alice = user_client(&h.auth, &h.auth.url, "alice", "alice-password-1").await;
    assert!(alice.list_resources(Kind::WebSession).await.is_err(), "the dev role has no web_session rule");

    // Locking the user on one proxy ends the session on all of them.
    let mut user: warp_types::User = h.auth.service.store().expect("alice").await.unwrap();
    user.spec.disabled = true;
    h.auth.service.store().upsert(&user).await.unwrap();
    let token = session.token.clone();
    let b = h.b.state.clone();
    wait_for(async || b.sessions.get(&token).await.unwrap().is_none()).await;
    assert!(h.a.state.sessions.get(&token).await.unwrap().is_none());
}
