//! Two clusters, root and leaf, linked by trust: a root user reaches the
//! leaf's Kubernetes cluster through the root proxy, with the leaf's roles.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Auth, get_json, join_token, kubeconfig_for, start_auth_named, start_echo};
use warp_api::client::Trust;
use warp_api::{ALPN_AUTH, Client, KUBE_SERVER_NAME, LoginRequest, cluster_server_name, kube_cluster_server_name};
use warp_ca::Key;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::kube::KubeUpstream;
use warp_proxy::mux::{self, Mux};
use warp_proxy::{ProxyState, Renewable, ServiceIdentity, uplink};
use warp_types::{Kind, Metadata, RoleMapping, SystemRole, TrustedCluster, TrustedClusterSpec};

struct Cluster {
    auth: Auth,
    state: Arc<ProxyState>,
    url: String,
    listen: std::net::SocketAddr,
}

/// An auth service and a proxy on one port, as `warpd start` runs them.
async fn start_cluster(name: &'static str) -> Cluster {
    let auth = start_auth_named(name).await;
    let roles = vec![SystemRole::Proxy];
    let token = join_token(&auth, &roles).await;
    let names =
        vec!["127.0.0.1".into(), KUBE_SERVER_NAME.into(), cluster_server_name(name), kube_cluster_server_name(name)];
    let identity =
        ServiceIdentity::join(&auth.url, &Trust::Ca(auth.host_ca.clone()), &token, roles, "localhost", names)
            .await
            .unwrap();
    assert_eq!(identity.cluster(), name, "the certificate names its cluster");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let url = format!("https://{listen}");
    let state = Arc::new(ProxyState::new(Renewable::new(identity, None).unwrap(), None, &url));
    let tls_state = state.clone();
    let mux = Mux {
        proxy_tls: Box::new(move || tls_state.tls()),
        state: Some(state.clone()),
        cluster: name.to_owned(),
        proxy: warp_proxy::router(state.clone()),
        web: None,
        plain_http: false,
        auth_addr: auth.url.trim_start_matches("https://").to_owned(),
    };
    tokio::spawn(mux::serve(listener, mux, std::future::pending()));
    Cluster { auth, state, url, listen }
}

/// An agent of `cluster` serving an echo upstream as Kubernetes cluster `dev`.
async fn serve_kube(cluster: &Cluster) {
    let echo = start_echo().await;
    let dir = tempfile::tempdir().unwrap();
    let kubeconfig = kubeconfig_for(dir.path(), echo);
    let targets = vec![Target::Kube(
        KubeUpstream::from_kubeconfig("dev", &kubeconfig, None, warp_types::labels::labels([("env", "dev")])).unwrap(),
    )];
    let roles = Agent::roles_for(&targets);
    let token = join_token(&cluster.auth, &roles).await;
    let identity = ServiceIdentity::join(
        &cluster.auth.url,
        &Trust::Ca(cluster.auth.host_ca.clone()),
        &token,
        roles,
        "agent-1",
        vec![],
    )
    .await
    .unwrap();
    let agent = Arc::new(Agent::new(Renewable::new(identity.clone(), None).unwrap(), targets));
    agent.register(&identity.client().unwrap()).await.unwrap();
    let url = cluster.url.clone();
    tokio::spawn(async move { agent.run(&url).await });
    wait_for(|| cluster.state.tunnels.get("kube/dev").is_some()).await;
    std::mem::forget(dir);
}

async fn wait_for(mut ready: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition not met in time");
}

/// Logs `user` in at `auth` and returns the certificate and key PEMs.
async fn login(auth: &Auth, user: &str, password: &str) -> (String, String) {
    let anonymous = Client::anonymous(&auth.url, &Trust::Ca(auth.host_ca.clone())).unwrap();
    let key = Key::generate();
    let certs = anonymous
        .login(&LoginRequest {
            username: user.into(),
            password: password.into(),
            mfa_code: None,
            webauthn: None,
            public_key: key.public().to_base64(),
            ttl_secs: 600,
        })
        .await
        .unwrap();
    (certs.tls_cert_pem, key.pkcs8_pem().unwrap().to_string())
}

#[tokio::test]
async fn a_root_user_reaches_the_leaf_through_the_root_proxy() {
    let root = start_cluster("root").await;
    let leaf = start_cluster("leaf").await;
    serve_kube(&leaf).await;
    // Listing takes an explicit rule; the leaf grants root developers one.
    let viewer = warp_types::Role::new(
        "viewer",
        warp_types::RoleSpec {
            allow: warp_types::RoleConditions {
                rules: vec![warp_types::Rule {
                    resources: vec![Kind::KubeCluster, Kind::Server, Kind::App],
                    verbs: vec![warp_types::Verb::List, warp_types::Verb::Read],
                }],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    leaf.auth.service.store().create(&viewer).await.unwrap();

    // The leaf's administrator applies a trusted_cluster with a token the
    // root minted; the handshake leaves a remote_cluster on each side.
    let token =
        root.auth.service.create_token(vec![SystemRole::TrustedCluster], Duration::from_secs(60)).await.unwrap();
    let trusted = TrustedCluster {
        metadata: Metadata::new("root"),
        spec: TrustedClusterSpec {
            proxy_url: root.url.clone(),
            token: Some(token),
            ca_pem: Some(root.auth.host_ca.clone()),
            ca_pin: None,
            role_map: vec![RoleMapping { remote: "dev".into(), local: vec!["dev".into(), "viewer".into()] }],
            enabled: true,
        },
    };
    leaf.auth.service.store().create(&trusted).await.unwrap();
    let remote = warp_api::trust::establish(&leaf.auth.service, &trusted).await.unwrap();
    assert_eq!(remote.metadata.name, "root");
    assert_eq!(remote.spec.user_ca_pem.as_deref(), Some(root.auth.service.user_ca_tls_pem().as_str()));
    let on_root: warp_types::RemoteCluster = root.auth.service.store().expect("leaf").await.unwrap();
    assert_eq!(on_root.spec.host_ca_pem, leaf.auth.host_ca);
    let spent: TrustedCluster = leaf.auth.service.store().expect("root").await.unwrap();
    assert!(spent.spec.token.is_none(), "the token is spent");
    assert!(
        warp_api::trust::establish(&leaf.auth.service, &trusted).await.is_err(),
        "the same token does not work twice"
    );

    // Both proxies learn the other cluster's CA, and the leaf dials the root.
    root.state.apply_remote_cas().await.unwrap();
    leaf.state.apply_remote_cas().await.unwrap();
    tokio::spawn(uplink::run(leaf.state.clone(), uplink::loopback_of(leaf.listen)));
    wait_for(|| root.state.tunnels.get("cluster/leaf").is_some()).await;
    assert_eq!(root.state.tunnels.served_by("cluster/leaf").as_deref(), Some("localhost@leaf"));

    // alice, a root user with the dev role, lists the leaf's clusters
    // through the root proxy: the leaf's auth service answers, and knows her
    // as alice@root with the mapped role.
    let (cert, key) = login(&root.auth, "alice", "alice-password-1").await;
    let leaf_trust = Trust::Ca(leaf.auth.host_ca.clone());
    let via_auth = Client::via(&cluster_server_name("leaf"), &root.url, &leaf_trust, Some((&cert, &key)), ALPN_AUTH)
        .await
        .unwrap();
    let me = via_auth.whoami().await.unwrap();
    assert_eq!(me.kind, "remote_user:root");
    assert_eq!(me.identity.username, "alice@root");
    assert_eq!(me.identity.roles, ["dev", "viewer"]);
    let clusters = via_auth.list_resources(Kind::KubeCluster).await.unwrap();
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0]["metadata"]["name"], "dev");
    let denied = via_auth
        .apply_resource(Kind::Role, &serde_json::json!({"kind": "role", "metadata": {"name": "x"}, "spec": {}}))
        .await;
    assert!(matches!(denied, Err(warp_api::ClientError::Api { status, .. }) if status == 403), "{denied:?}");

    // kubectl: no ALPN, the kube server name for the leaf, the leaf's CA.
    let via_kube =
        Client::via(&kube_cluster_server_name("leaf"), &root.url, &leaf_trust, Some((&cert, &key)), "http/1.1")
            .await
            .unwrap();
    let (status, body) = get_json(&via_kube.http(), &format!("{}/kube/dev/api/v1/pods", via_kube.base_url())).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["headers"]["impersonate-user"], "alice@root");
    let groups = body["headers"]["impersonate-group"].clone();
    assert!(groups.to_string().contains("developers") && groups.to_string().contains("payments"), "{groups}");

    // otto's root role maps to nothing on the leaf: he is known but may do
    // nothing; a leaf cluster nobody announced is unknown.
    let (cert, key) = login(&root.auth, "otto", "otto-password-12").await;
    let otto = Client::via(&kube_cluster_server_name("leaf"), &root.url, &leaf_trust, Some((&cert, &key)), "http/1.1")
        .await
        .unwrap();
    let (status, _) = get_json(&otto.http(), &format!("{}/kube/dev/api", otto.base_url())).await;
    assert_eq!(status, 403);
    let nowhere = Client::via(&cluster_server_name("nowhere"), &root.url, &leaf_trust, Some((&cert, &key)), ALPN_AUTH)
        .await
        .unwrap();
    assert!(nowhere.whoami().await.is_err(), "no tunnel from a cluster nobody trusts");

    // The clusters endpoint tells a root user which leaves exist and how to
    // verify them.
    let (cert, key) = login(&root.auth, "alice", "alice-password-1").await;
    let at_root = Client::with_identity(&root.url, &Trust::Ca(root.auth.host_ca.clone()), &cert, &key).unwrap();
    let clusters = at_root.clusters().await.unwrap();
    let names: Vec<(&str, &str)> = clusters.iter().map(|c| (c.name.as_str(), c.role.as_str())).collect();
    assert_eq!(names, [("root", "self"), ("leaf", "leaf")]);
    assert_eq!(clusters[1].host_ca_pem, leaf.auth.host_ca);
}
