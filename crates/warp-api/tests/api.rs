//! End-to-end: a real TLS listener, the real client, both caller kinds.

use std::sync::Arc;
use std::time::Duration;

use warp_api::client::Trust;
use warp_api::{ApiState, Client, EventFilter, LoginRequest, RegisterRequest, RenewRequest, router, tls};
use warp_auth::AuthService;
use warp_backend::memory::Memory;
use warp_ca::Key;
use warp_types::{Kind, LabelSelector, Role, RoleConditions, RoleSpec, Rule, SystemRole, Traits, User, Verb};

struct Cluster {
    service: Arc<AuthService>,
    url: String,
    host_ca: String,
}

async fn start() -> Cluster {
    let service = Arc::new(AuthService::open(Arc::new(Memory::new()), "test").await.unwrap());
    let key = Key::generate();
    let certs =
        service.issue_host_certs(&[SystemRole::Auth], "localhost", &["127.0.0.1".into()], key.public()).unwrap();
    let chain = format!("{}{}", warp_ca::tls::pem(&certs.tls_cert_der), service.host_ca_tls_pem());
    let config = tls::server_config(
        &chain,
        &key.pkcs8_pem().unwrap(),
        &[&service.user_ca_tls_pem(), &service.host_ca_tls_pem()],
        warp_api::ALPN_AUTH,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(ApiState::new(service.clone()));
    tokio::spawn(tls::serve(listener, config, router(state), std::future::pending()));
    Cluster { host_ca: service.host_ca_tls_pem(), service, url: format!("https://127.0.0.1:{}", addr.port()) }
}

async fn seed_admin(cluster: &Cluster) {
    let admin = Role::new(
        "admin",
        RoleSpec {
            allow: RoleConditions {
                logins: vec!["root".into()],
                server_labels: LabelSelector::any(),
                rules: vec![Rule { resources: Kind::ALL.to_vec(), verbs: Verb::ALL.to_vec() }],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let viewer = Role::new(
        "viewer",
        RoleSpec {
            allow: RoleConditions {
                rules: vec![Rule { resources: vec![Kind::Server], verbs: vec![Verb::List, Verb::Read] }],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let store = cluster.service.store();
    store.create(&admin).await.unwrap();
    store.create(&viewer).await.unwrap();
    store.create(&User::new("alice", ["admin"]).with_traits(Traits::new())).await.unwrap();
    store.create(&User::new("bob", ["viewer"])).await.unwrap();
    cluster.service.credentials().set_password("alice", "alice-password-1").await.unwrap();
    cluster.service.credentials().set_password("bob", "bob-password-123").await.unwrap();
}

async fn login(cluster: &Cluster, user: &str, password: &str) -> Client {
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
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
    assert_eq!(certs.identity.username, user);
    assert_eq!(certs.host_ca_pem, cluster.host_ca);
    Client::with_identity(&cluster.url, &Trust::Ca(certs.host_ca_pem), &certs.tls_cert_pem, &key.pkcs8_pem().unwrap())
        .unwrap()
}

#[tokio::test]
async fn anonymous_endpoints_and_login() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    assert_eq!(anonymous.ca().await.unwrap().cluster, "test");
    let err = anonymous.whoami().await.unwrap_err();
    assert!(matches!(err, warp_api::ClientError::Api { status, .. } if status == 401), "{err}");

    let bad = anonymous
        .login(&LoginRequest {
            username: "alice".into(),
            password: "wrong".into(),
            mfa_code: None,
            webauthn: None,
            public_key: Key::generate().public().to_base64(),
            ttl_secs: 600,
        })
        .await
        .unwrap_err();
    assert!(matches!(bad, warp_api::ClientError::Api { status, .. } if status == 401));

    let alice = login(&cluster, "alice", "alice-password-1").await;
    let me = alice.whoami().await.unwrap();
    assert_eq!(me.kind, "user");
    assert_eq!(me.identity.roles, ["admin"]);

    let pin = warp_api::client::ca_pin(&cluster.host_ca).unwrap();
    let pinned = Client::anonymous(&cluster.url, &Trust::Pin(pin)).unwrap();
    assert_eq!(pinned.ca().await.unwrap().cluster, "test", "a matching pin trusts the CA the server presents");
    let wrong_pin = Client::anonymous(&cluster.url, &Trust::Pin("sha256:00".into())).unwrap();
    assert!(wrong_pin.ca().await.is_err(), "a wrong pin trusts nothing");
    let untrusting = Client::anonymous(&cluster.url, &Trust::Ca(cluster.service.user_ca_tls_pem())).unwrap();
    assert!(matches!(untrusting.ca().await.unwrap_err(), warp_api::ClientError::Transport(_)));
}

#[tokio::test]
async fn rules_decide_what_users_may_do() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let alice = login(&cluster, "alice", "alice-password-1").await;
    let bob = login(&cluster, "bob", "bob-password-123").await;

    let server = serde_json::json!({"kind": "server", "metadata": {"name": "web", "labels": {"env": "dev"}}, "spec": {"hostname": "web.internal"}});
    assert_eq!(alice.apply_resource(Kind::Server, &server).await.unwrap(), "web");
    let denied = bob.apply_resource(Kind::Server, &server).await.unwrap_err();
    assert!(matches!(denied, warp_api::ClientError::Api { status, .. } if status == 403), "{denied}");

    let listed = bob.list_resources(Kind::Server).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(
        matches!(bob.list_resources(Kind::Role).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    assert!(
        matches!(bob.create_token(vec![SystemRole::Server], 60).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );

    let mismatch = alice.apply_resource(Kind::Role, &server).await.unwrap_err();
    assert!(matches!(mismatch, warp_api::ClientError::Api { status, .. } if status == 400));

    alice.set_password("bob", "bob-new-password-9").await.unwrap();
    assert_eq!(alice.mfa_status("bob").await.unwrap(), "none");
    let uri = alice.enrol_mfa("bob").await.unwrap();
    assert!(uri.starts_with("otpauth://totp/test:bob?"));
    assert_eq!(alice.mfa_status("bob").await.unwrap(), "pending");
    alice.reset_mfa("bob").await.unwrap();

    alice.delete_resource(Kind::User, "bob").await.unwrap();
    assert!(bob.whoami().await.is_ok(), "whoami reads the certificate alone; deletion bites on authorised calls");
    assert!(
        matches!(bob.list_resources(Kind::Server).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 404)
    );
    assert!(!cluster.service.credentials().has_password("bob").await.unwrap());
}

#[tokio::test]
async fn services_join_with_tokens_and_register_themselves() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let alice = login(&cluster, "alice", "alice-password-1").await;
    let token = alice.create_token(vec![SystemRole::Server], 300).await.unwrap();

    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let key = Key::generate();
    let certs = anonymous
        .register(&RegisterRequest {
            token: token.clone(),
            roles: vec![SystemRole::Server],
            hostname: "node1".into(),
            names: vec![],
            public_key: key.public().to_base64(),
        })
        .await
        .unwrap();
    assert_eq!(certs.identity.username, "node1");
    let reuse = anonymous
        .register(&RegisterRequest {
            token,
            roles: vec![SystemRole::Server],
            hostname: "node2".into(),
            names: vec![],
            public_key: key.public().to_base64(),
        })
        .await
        .unwrap_err();
    assert!(matches!(reuse, warp_api::ClientError::Api { status, .. } if status == 401));

    let node = Client::with_identity(
        &cluster.url,
        &Trust::Ca(certs.host_ca_pem),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(node.whoami().await.unwrap().kind, "service:server");

    let itself = serde_json::json!({"kind": "server", "metadata": {"name": "node1"}, "spec": {"hostname": "node1"}});
    assert_eq!(node.apply_resource(Kind::Server, &itself).await.unwrap(), "node1");
    let other = serde_json::json!({"kind": "server", "metadata": {"name": "node9"}, "spec": {"hostname": "node9"}});
    assert!(
        matches!(node.apply_resource(Kind::Server, &other).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    assert!(
        matches!(node.list_resources(Kind::Token).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    assert!(
        matches!(node.list_resources(Kind::Role).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403),
        "a node reads nothing but the certificate authorities"
    );
    assert!(
        matches!(node.list_resources(Kind::User).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    assert!(
        matches!(node.events(&EventFilter::default()).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    let cas = node.list_resources(Kind::CertAuthority).await.unwrap();
    assert_eq!(cas.len(), 4, "user, host and the two database authorities");
    assert!(cas.iter().all(|ca| ca["spec"]["active"].get("private").is_none()));

    let fresh = Key::generate();
    let grown = node
        .renew(&RenewRequest { public_key: fresh.public().to_base64(), names: vec!["auth.example.com".into()] })
        .await
        .unwrap_err();
    assert!(
        matches!(grown, warp_api::ClientError::Api { status, .. } if status == 403),
        "renewal cannot add names: {grown}"
    );
    let renewed = node.renew(&RenewRequest { public_key: fresh.public().to_base64(), names: vec![] }).await.unwrap();
    assert_eq!(renewed.identity.username, "node1");
    assert_eq!(renewed.identity.roles, vec!["server"]);
    let renewed_node = Client::with_identity(
        &cluster.url,
        &Trust::Ca(renewed.host_ca_pem),
        &renewed.tls_cert_pem,
        &fresh.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(renewed_node.whoami().await.unwrap().kind, "service:server");
    let people =
        alice.renew(&RenewRequest { public_key: fresh.public().to_base64(), names: vec![] }).await.unwrap_err();
    assert!(matches!(people, warp_api::ClientError::Api { status, .. } if status == 403), "{people}");
}

#[tokio::test]
async fn replicas_sharing_a_hostname_each_renew_their_own_names() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let alice = login(&cluster, "alice", "alice-password-1").await;
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let mut replicas = Vec::new();
    for ip in ["10.0.0.1", "10.0.0.2"] {
        let key = Key::generate();
        let certs = anonymous
            .register(&RegisterRequest {
                token: alice.create_token(vec![SystemRole::Proxy], 300).await.unwrap(),
                roles: vec![SystemRole::Proxy],
                hostname: "proxy.example".into(),
                names: vec![ip.into()],
                public_key: key.public().to_base64(),
            })
            .await
            .unwrap();
        let client = Client::with_identity(
            &cluster.url,
            &Trust::Ca(certs.host_ca_pem),
            &certs.tls_cert_pem,
            &key.pkcs8_pem().unwrap(),
        )
        .unwrap();
        replicas.push((client, ip));
    }

    // The second join replaced the record, so the first replica's address
    // is known only from the certificate it renews with.
    let (first, ip) = &replicas[0];
    let fresh = Key::generate();
    let renewed =
        first.renew(&RenewRequest { public_key: fresh.public().to_base64(), names: vec![(*ip).into()] }).await.unwrap();
    let names = warp_ca::tls::certificate_names(&warp_api::pem_to_der(&renewed.tls_cert_pem)).unwrap();
    assert!(names.iter().any(|n| n == ip), "{names:?}");
    let other = first
        .renew(&RenewRequest { public_key: fresh.public().to_base64(), names: vec!["10.0.0.9".into()] })
        .await
        .unwrap_err();
    assert!(matches!(other, warp_api::ClientError::Api { status, .. } if status == 403), "{other}");
}

#[tokio::test]
async fn ttl_is_capped_by_roles() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let err = anonymous
        .login(&LoginRequest {
            username: "alice".into(),
            password: "alice-password-1".into(),
            mfa_code: None,
            webauthn: None,
            public_key: Key::generate().public().to_base64(),
            ttl_secs: Duration::from_hours(13).as_secs(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, warp_api::ClientError::Api { status, .. } if status == 400), "{err}");
}

#[tokio::test]
async fn audit_log_records_logins_changes_and_service_reports() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let alice = login(&cluster, "alice", "alice-password-1").await;
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let wrong = anonymous
        .login(&LoginRequest {
            username: "alice".into(),
            password: "not-the-password".into(),
            mfa_code: None,
            webauthn: None,
            public_key: Key::generate().public().to_base64(),
            ttl_secs: 60,
        })
        .await;
    assert!(wrong.is_err());

    let token = alice.create_token(vec![SystemRole::Server], 300).await.unwrap();
    let key = Key::generate();
    let certs = anonymous
        .register(&RegisterRequest {
            token,
            roles: vec![SystemRole::Server],
            hostname: "node1".into(),
            names: vec![],
            public_key: key.public().to_base64(),
        })
        .await
        .unwrap();
    let node = Client::with_identity(
        &cluster.url,
        &Trust::Ca(certs.host_ca_pem),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    node.record_event(&warp_types::Event::new("session.start").user("alice").detail("login", "root")).await.unwrap();

    let events = alice.events(&EventFilter::default()).await.unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.spec.event_type.as_str()).collect();
    for expected in ["user.login", "user.login.failed", "token.created", "service.joined", "session.start"] {
        assert!(types.contains(&expected), "missing {expected} in {types:?}");
    }
    let failed = events.iter().find(|e| e.spec.event_type == "user.login.failed").unwrap();
    assert_eq!(failed.spec.user.as_deref(), Some("alice"));
    assert!(!serde_json::to_string(&failed).unwrap().contains("not-the-password"));
    let reported = events.iter().find(|e| e.spec.event_type == "session.start").unwrap();
    assert_eq!(reported.spec.service.as_deref(), Some("node1"), "the reporter comes from the certificate");

    let only_alice = alice.events(&EventFilter { user: Some("alice".into()), ..Default::default() }).await.unwrap();
    assert!(only_alice.iter().all(|e| e.spec.user.as_deref() == Some("alice")));
    assert!(only_alice.len() >= 3);

    let forged = alice.record_event(&warp_types::Event::new("user.login").user("mallory")).await.unwrap_err();
    assert!(matches!(forged, warp_api::ClientError::Api { status, .. } if status == 403), "{forged}");
    let via_resources = alice
        .apply_resource(Kind::Event, &serde_json::to_value(warp_types::Event::new("x")).unwrap())
        .await
        .unwrap_err();
    assert!(matches!(via_resources, warp_api::ClientError::Api { status, .. } if status == 400), "{via_resources}");
    let bob = login(&cluster, "bob", "bob-password-123").await;
    assert!(
        matches!(bob.events(&EventFilter::default()).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
}

#[tokio::test]
async fn servers_upload_recordings_that_authorised_people_can_fetch() {
    let cluster = start().await;
    seed_admin(&cluster).await;
    let alice = login(&cluster, "alice", "alice-password-1").await;
    let token = alice.create_token(vec![SystemRole::Server], 300).await.unwrap();
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let key = Key::generate();
    let certs = anonymous
        .register(&RegisterRequest {
            token,
            roles: vec![SystemRole::Server],
            hostname: "node1".into(),
            names: vec![],
            public_key: key.public().to_base64(),
        })
        .await
        .unwrap();
    let node = Client::with_identity(
        &cluster.url,
        &Trust::Ca(certs.host_ca_pem),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();

    let now = chrono::Utc::now();
    let recording = warp_types::Recording {
        metadata: warp_types::Metadata::new("rec-1"),
        spec: warp_types::RecordingSpec {
            user: "alice".into(),
            login: "root".into(),
            server: "spoofed".into(),
            started: now - chrono::Duration::seconds(30),
            ended: now,
            cols: 80,
            rows: 24,
            bytes: 0,
        },
    };
    let cast = b"{\"version\":2,\"width\":80,\"height\":24}\n[0.1, \"o\", \"hello\"]\n";
    node.upload_recording(&recording, cast).await.unwrap();

    let listed = alice.list_resources(Kind::Recording).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["spec"]["server"], "node1", "the server name comes from the certificate");
    assert_eq!(listed[0]["spec"]["bytes"], cast.len());
    assert!(listed[0]["metadata"]["expires"].is_string(), "recordings expire with the retention period");
    assert_eq!(alice.recording("rec-1").await.unwrap(), cast);
    assert!(
        matches!(alice.recording("rec-9").await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 404)
    );

    let bob = login(&cluster, "bob", "bob-password-123").await;
    assert!(
        matches!(bob.recording("rec-1").await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    assert!(
        matches!(bob.upload_recording(&recording, cast).await.unwrap_err(), warp_api::ClientError::Api { status, .. } if status == 403)
    );
    let recorded =
        alice.events(&EventFilter { event_type: Some("session.recorded".into()), ..Default::default() }).await.unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].spec.details["recording"], "rec-1");
}
