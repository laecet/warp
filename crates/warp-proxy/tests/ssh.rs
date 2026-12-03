//! `wsh ssh`'s side of the proxy: a user certificate upgraded into a raw
//! stream to a server announced by an agent.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{join_token, start_auth, user_client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use warp_api::client::Trust;
use warp_api::{SSH_LOGIN_HEADER, SSH_UPGRADE, tls};
use warp_proxy::agent::{Agent, Target};
use warp_proxy::{ProxyState, Renewable, ServiceIdentity};
use warp_types::{Labels, SystemRole};
use warp_types::{Resource, Session, User};

/// Stands in for an SSH server: echoes what it reads, prefixed.
async fn start_echo_tcp() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                stream.write_all(b"SSH-2.0-fake\r\n").await.unwrap();
                let mut buf = [0u8; 256];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn ssh_streams_are_authorised_then_spliced_through_the_agent() {
    let auth = start_auth().await;
    let token = join_token(&auth, &[SystemRole::Proxy]).await;
    let identity = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::Proxy],
        "proxy",
        vec!["127.0.0.1".into()],
    )
    .await
    .unwrap();
    let state = Arc::new(ProxyState::new(Renewable::new(identity, None).unwrap(), None, "https://127.0.0.1"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let tls_state = state.clone();
    tokio::spawn(tls::serve_with(
        listener,
        move || tls_state.tls(),
        warp_proxy::router(state.clone()),
        std::future::pending(),
    ));
    tokio::spawn(state.clone().watch_forever());

    let fake_ssh = start_echo_tcp().await;
    let token = join_token(&auth, &[SystemRole::Server]).await;
    let node = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::Server],
        "node-1",
        vec![],
    )
    .await
    .unwrap();
    let node = Renewable::new(node, None).unwrap();
    let target =
        Target::Ssh { name: "node-1".into(), addr: fake_ssh, labels: Labels::from([("env".into(), "dev".into())]) };
    let agent = Arc::new(Agent::new(node.clone(), vec![target]));
    agent.register(&node.client()).await.unwrap();
    let run_url = proxy_url.clone();
    tokio::spawn(async move { agent.run(&run_url).await });
    for _ in 0..50 {
        if state.tunnels.get("ssh/node-1").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(state.tunnels.get("ssh/node-1").is_some(), "agent never connected");

    let alice = user_client(&auth, &proxy_url, "alice", "alice-password-1").await;
    let open = |client: &warp_api::Client, login: &str| {
        client
            .http()
            .get(format!("{proxy_url}/ssh/node-1"))
            .header("upgrade", SSH_UPGRADE)
            .header("connection", "upgrade")
            .header(SSH_LOGIN_HEADER, login)
            .send()
    };

    let response = open(&alice, "alice").await.unwrap();
    assert_eq!(response.status(), 101, "{}", response.text().await.unwrap_or_default());
    let mut stream = response.upgrade().await.unwrap();
    let mut banner = [0u8; 14];
    stream.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-fake\r\n");
    stream.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");

    let alice_api = user_client(&auth, &auth.url, "alice", "alice-password-1").await;
    let listed: Vec<Session> = alice_api
        .list_resources(warp_types::Kind::Session)
        .await
        .unwrap()
        .into_iter()
        .map(|v| serde_json::from_value(v).unwrap())
        .collect();
    assert_eq!(listed.len(), 1, "the live stream is a session resource");
    assert_eq!((listed[0].spec.user.as_str(), listed[0].spec.target.as_str()), ("alice", "node-1"));
    assert_eq!(listed[0].spec.login.as_deref(), Some("alice"));
    assert_eq!(state.active.len(), 1);

    // An administrator kills it: the watch, or failing that the periodic
    // check, ends it.
    auth.service.store().delete(warp_types::Kind::Session, listed[0].name()).await.unwrap();
    let _ = state.reap_once().await.unwrap();
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the stream closes once the session is killed");
    assert!(state.active.is_empty());
    for _ in 0..20 {
        let ended = auth
            .service
            .audit()
            .list(&warp_auth::EventFilter { event_type: Some("session.end".into()), ..Default::default() })
            .await
            .unwrap();
        if let Some(event) = ended.first() {
            assert_eq!(event.spec.details["reason"], "session killed");
            assert_eq!(event.spec.service.as_deref(), Some("proxy"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(stream);

    // Locking the user ends their sessions and refuses new ones; deleting
    // the user makes the certificate worthless.
    let response = open(&alice, "alice").await.unwrap();
    assert_eq!(response.status(), 101);
    let mut stream = response.upgrade().await.unwrap();
    let mut alice_user: User = auth.service.store().expect("alice").await.unwrap();
    alice_user.spec.disabled = true;
    auth.service.store().upsert(&alice_user).await.unwrap();
    let _ = state.reap_once().await.unwrap();
    let mut rest = Vec::new();
    assert!(tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await.is_ok());
    assert_eq!(open(&alice, "alice").await.unwrap().status(), 403, "locked users are refused");
    auth.service.store().delete(warp_types::Kind::User, "alice").await.unwrap();
    state.users.refresh().await.unwrap();
    assert_eq!(open(&alice, "alice").await.unwrap().status(), 401, "deleted users are refused");
    alice_user.spec.disabled = false;
    auth.service.store().upsert(&alice_user).await.unwrap();
    state.users.refresh().await.unwrap();

    // With the watch running, a kill and a lock take effect without any
    // periodic check.
    let response = open(&alice, "alice").await.unwrap();
    assert_eq!(response.status(), 101);
    let mut stream = response.upgrade().await.unwrap();
    let id = state.active.snapshot()[0].metadata.name.clone();
    auth.service.store().delete(warp_types::Kind::Session, &id).await.unwrap();
    let mut rest = Vec::new();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest)).await.is_ok(),
        "a killed session closes through the watch"
    );
    let response = open(&alice, "alice").await.unwrap();
    assert_eq!(response.status(), 101);
    let mut stream = response.upgrade().await.unwrap();
    alice_user.spec.disabled = true;
    auth.service.store().upsert(&alice_user).await.unwrap();
    let mut rest = Vec::new();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest)).await.is_ok(),
        "a lock closes sessions through the watch"
    );
    for _ in 0..30 {
        if open(&alice, "alice").await.unwrap().status() == 403 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(open(&alice, "alice").await.unwrap().status(), 403, "the lock reached the cache through the watch");
    alice_user.spec.disabled = false;
    auth.service.store().upsert(&alice_user).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let response = open(&alice, "root").await.unwrap();
    assert_eq!(response.status(), 403, "login not granted by any role");
    let response =
        alice.http().get(format!("{proxy_url}/ssh/node-1")).header("upgrade", SSH_UPGRADE).send().await.unwrap();
    assert_eq!(response.status(), 502, "a login is required");
    let response = open(&alice, "alice").await;
    assert_eq!(response.unwrap().status(), 101);

    let otto = user_client(&auth, &proxy_url, "otto", "otto-password-12").await;
    assert_eq!(open(&otto, "alice").await.unwrap().status(), 403, "ops has no servers");
    let response = open(&alice, "alice").await.unwrap();
    assert_eq!(response.status(), 101);
    drop(response);

    let response = alice
        .http()
        .get(format!("{proxy_url}/ssh/node-9"))
        .header("upgrade", SSH_UPGRADE)
        .header("connection", "upgrade")
        .header(SSH_LOGIN_HEADER, "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404, "unknown server");
}

#[tokio::test]
async fn agents_may_only_announce_their_own_hostname_as_a_server() {
    let auth = start_auth().await;
    let token = join_token(&auth, &[SystemRole::Proxy]).await;
    let identity = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::Proxy],
        "proxy",
        vec!["127.0.0.1".into()],
    )
    .await
    .unwrap();
    let state = Arc::new(ProxyState::new(Renewable::new(identity, None).unwrap(), None, "https://127.0.0.1"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));

    let token = join_token(&auth, &[SystemRole::Server]).await;
    let node = ServiceIdentity::join(
        &auth.url,
        &Trust::Ca(auth.host_ca.clone()),
        &token,
        vec![SystemRole::Server],
        "node-1",
        vec![],
    )
    .await
    .unwrap();
    let proxy_client =
        warp_api::Client::proxy(&proxy_url, &Trust::Ca(node.host_ca_pem.clone()), &node.tls_cert_pem, &node.key_pem)
            .unwrap();
    let response = proxy_client
        .http()
        .get(format!("{proxy_url}/v1/tunnel"))
        .header("warp-targets", "ssh/node-2")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403, "{}", response.text().await.unwrap_or_default());
}
