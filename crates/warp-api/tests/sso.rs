//! Single sign-on against a fake `OpenID` Connect provider.

mod common;

use std::sync::Arc;

use common::idp::Idp;
use warp_api::client::Trust;
use warp_api::{ApiState, Client, LoginRequest, RegisterRequest, SsoCallbackRequest, SsoStartRequest, router, tls};
use warp_auth::AuthService;
use warp_backend::memory::Memory;
use warp_ca::Key;
use warp_types::{ClaimMapping, Kind, Metadata, OidcConnector, OidcConnectorSpec, Role, SystemRole};

struct Cluster {
    service: Arc<AuthService>,
    url: String,
    host_ca: String,
}

async fn start() -> Cluster {
    let service = Arc::new(AuthService::open(Arc::new(Memory::new()), "sso").await.unwrap());
    for name in ["dev", "admin"] {
        service.store().create(&Role::new(name, warp_types::RoleSpec::default())).await.unwrap();
    }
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
    let url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(
        listener,
        config,
        router(Arc::new(ApiState::new(service.clone()))),
        std::future::pending(),
    ));
    Cluster { host_ca: service.host_ca_tls_pem(), service, url }
}

async fn proxy_client(cluster: &Cluster) -> Client {
    let token =
        cluster.service.create_token(vec![SystemRole::Proxy], std::time::Duration::from_secs(60)).await.unwrap();
    let key = Key::generate();
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let certs = anonymous
        .register(&RegisterRequest {
            token,
            roles: vec![SystemRole::Proxy],
            hostname: "proxy".into(),
            names: vec![],
            public_key: key.public().to_base64(),
        })
        .await
        .unwrap();
    Client::with_identity(&cluster.url, &Trust::Ca(certs.host_ca_pem), &certs.tls_cert_pem, &key.pkcs8_pem().unwrap())
        .unwrap()
}

fn connector(idp: &Idp) -> OidcConnector {
    OidcConnector {
        metadata: Metadata::new("idp"),
        spec: OidcConnectorSpec {
            issuer: idp.issuer.clone(),
            client_id: "warp-client".into(),
            client_secret: Some("shh".into()),
            redirect_url: "https://console.test/-/warp/sso/callback".into(),
            display: Some("Test IdP".into()),
            claims_to_roles: vec![
                ClaimMapping { claim: "groups".into(), value: "platform".into(), roles: vec!["admin".into()] },
                ClaimMapping { claim: "email".into(), value: "*".into(), roles: vec!["dev".into()] },
            ],
            ..Default::default()
        },
    }
}

/// Follows the authorize redirect the way a browser would and returns the
/// code and state the provider sent back.
async fn sign_in_at_idp(url: &str) -> (String, String) {
    let browser = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let response = browser.get(url).send().await.unwrap();
    assert_eq!(response.status(), 303, "the provider redirects back");
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let query = location.split_once('?').unwrap().1;
    let get = |k: &str| query.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).unwrap().to_owned();
    (get("code"), get("state"))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sso_provisions_users_from_claims_and_issues_certificates() {
    let cluster = start().await;
    let idp = Idp::start().await;
    cluster.service.store().create(&connector(&idp)).await.unwrap();
    let proxy = proxy_client(&cluster).await;

    let listed = proxy.sso_connectors().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].name.as_str(), listed[0].display.as_str()), ("idp", "Test IdP"));
    let stripped = proxy.list_resources(Kind::OidcConnector).await.unwrap();
    assert!(stripped[0]["spec"].get("client_secret").is_none(), "secrets never leave the store");

    idp.set_claims(&serde_json::json!({ "preferred_username": "Alice", "email": "alice@example.com", "groups": ["eng", "platform"] }));
    let key = Key::generate();
    let started = proxy
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 3600,
            client_redirect: None,
            session: None,
        })
        .await
        .unwrap();
    assert!(started.url.starts_with(&format!("{}/authorize?", idp.issuer)), "{}", started.url);
    assert!(started.url.contains("code_challenge_method=S256"));
    let (code, state) = sign_in_at_idp(&started.url).await;
    assert_eq!(state, started.state);

    let done = proxy
        .sso_callback(&SsoCallbackRequest { state: state.clone(), code: Some(code.clone()), saml_response: None })
        .await
        .unwrap();
    assert_eq!(done.certs.identity.username, "alice");
    assert_eq!(done.certs.identity.roles, vec!["admin", "dev"]);
    assert_eq!(done.certs.identity.traits["email"], vec!["alice@example.com"]);
    let user: warp_types::User = cluster.service.store().expect("alice").await.unwrap();
    assert_eq!(user.metadata.labels["warp.dev/sso"], "idp");

    // The certificate works, and the attempt cannot be replayed.
    let alice = Client::with_identity(
        &cluster.url,
        &Trust::Ca(cluster.host_ca.clone()),
        &done.certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(alice.whoami().await.unwrap().identity.username, "alice");
    assert!(proxy.sso_callback(&SsoCallbackRequest { state, code: Some(code), saml_response: None }).await.is_err());
    let sent = idp.inner_token_requests();
    assert_eq!(sent[0]["client_secret"], "shh");

    // Roles follow the claims on the next sign-in; a user without a
    // matching mapping is refused; a locked user stays locked.
    idp.set_claims(
        &serde_json::json!({ "preferred_username": "alice", "email": "alice@example.com", "groups": ["eng"] }),
    );
    let again = proxy
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 60,
            session: None,
            client_redirect: Some("http://127.0.0.1:9/cb".into()),
        })
        .await
        .unwrap();
    let (code, state) = sign_in_at_idp(&again.url).await;
    let done = proxy.sso_callback(&SsoCallbackRequest { state, code: Some(code), saml_response: None }).await.unwrap();
    assert_eq!(done.certs.identity.roles, vec!["dev"]);
    assert_eq!(done.client_redirect.as_deref(), Some("http://127.0.0.1:9/cb"));

    idp.set_claims(&serde_json::json!({ "preferred_username": "nobody" }));
    let none = proxy
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 60,
            client_redirect: None,
            session: None,
        })
        .await
        .unwrap();
    let (code, state) = sign_in_at_idp(&none.url).await;
    let err =
        proxy.sso_callback(&SsoCallbackRequest { state, code: Some(code), saml_response: None }).await.unwrap_err();
    assert!(err.to_string().contains("no role mapping"), "{err}");
    assert!(
        cluster.service.store().get::<warp_types::User>("nobody").await.unwrap().is_none(),
        "no user is created without roles"
    );

    let mut locked: warp_types::User = cluster.service.store().expect("alice").await.unwrap();
    locked.spec.disabled = true;
    cluster.service.store().upsert(&locked).await.unwrap();
    idp.set_claims(&serde_json::json!({ "preferred_username": "alice", "email": "alice@example.com" }));
    let blocked = proxy
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 60,
            client_redirect: None,
            session: None,
        })
        .await
        .unwrap();
    let (code, state) = sign_in_at_idp(&blocked.url).await;
    assert!(proxy.sso_callback(&SsoCallbackRequest { state, code: Some(code), saml_response: None }).await.is_err());

    // People cannot drive the flow themselves.
    let who = alice
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 60,
            client_redirect: None,
            session: None,
        })
        .await;
    assert!(matches!(who, Err(warp_api::ClientError::Api { status, .. }) if status == 403));
}

#[tokio::test]
async fn an_empty_secret_makes_the_connector_a_public_client() {
    let cluster = start().await;
    let idp = Idp::start().await;
    cluster.service.store().create(&connector(&idp)).await.unwrap();
    let proxy = proxy_client(&cluster).await;

    // Omitted: the stored secret stays. Empty: it goes.
    let mut update = connector(&idp);
    update.spec.client_secret = None;
    warp_api::resources::put(cluster.service.store(), Kind::OidcConnector, serde_json::to_value(&update).unwrap())
        .await
        .unwrap();
    let kept: OidcConnector = cluster.service.store().expect("idp").await.unwrap();
    assert_eq!(kept.spec.client_secret.as_deref(), Some("shh"));
    update.spec.client_secret = Some(String::new());
    warp_api::resources::put(cluster.service.store(), Kind::OidcConnector, serde_json::to_value(&update).unwrap())
        .await
        .unwrap();
    let cleared: OidcConnector = cluster.service.store().expect("idp").await.unwrap();
    assert_eq!(cleared.spec.client_secret, None);

    idp.set_claims(&serde_json::json!({ "preferred_username": "bob", "email": "bob@example.com", "groups": [] }));
    let key = Key::generate();
    let started = proxy
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 600,
            client_redirect: None,
            session: None,
        })
        .await
        .unwrap();
    let (code, state) = sign_in_at_idp(&started.url).await;
    proxy.sso_callback(&SsoCallbackRequest { state, code: Some(code), saml_response: None }).await.unwrap();
    let sent = idp.inner_token_requests();
    assert!(sent.last().unwrap().get("client_secret").is_none(), "a public client sends PKCE alone: {sent:?}");
}

/// Signs `username` in through the connector and returns their certificates.
async fn sign_in(proxy: &Client, idp: &Idp, username: &str, key: &Key) -> warp_api::UserCertsResponse {
    idp.set_claims(&serde_json::json!({ "preferred_username": username, "email": format!("{username}@example.com"), "groups": ["platform"] }));
    let started = proxy
        .sso_start(&SsoStartRequest {
            connector: "idp".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 600,
            client_redirect: None,
            session: None,
        })
        .await
        .unwrap();
    let (code, state) = sign_in_at_idp(&started.url).await;
    let done = proxy.sso_callback(&SsoCallbackRequest { state, code: Some(code), saml_response: None }).await.unwrap();
    assert_eq!(done.connector, "idp");
    done.certs
}

fn forbidden(err: &warp_api::ClientError) -> bool {
    matches!(err, warp_api::ClientError::Api { status, message } if *status == 403 && message.contains("signs in through idp"))
}

#[tokio::test]
async fn connector_managed_users_hold_no_local_credentials() {
    let cluster = start().await;
    let idp = Idp::start().await;
    cluster.service.store().create(&connector(&idp)).await.unwrap();
    let proxy = proxy_client(&cluster).await;
    let key = Key::generate();
    let certs = sign_in(&proxy, &idp, "carol", &key).await;
    let carol = Client::with_identity(
        &cluster.url,
        &Trust::Ca(cluster.host_ca.clone()),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();

    // Nothing local can be set up.
    assert!(forbidden(&carol.set_password("carol", "a-long-password").await.unwrap_err()));
    assert!(forbidden(&carol.enrol_mfa("carol").await.unwrap_err()));
    assert!(forbidden(&carol.passkey_start("carol").await.unwrap_err()));

    // Nothing local signs them in, even if a credential had slipped through.
    cluster.service.credentials().set_password("carol", "a-long-password").await.unwrap();
    let attempt = anonymous
        .login(&LoginRequest {
            username: "carol".into(),
            password: "a-long-password".into(),
            mfa_code: None,
            webauthn: None,
            public_key: key.public().to_base64(),
            ttl_secs: 600,
        })
        .await
        .unwrap_err();
    assert!(forbidden(&attempt), "{attempt}");
    assert!(forbidden(&anonymous.login_challenge("carol", "a-long-password").await.unwrap_err()));
    assert!(forbidden(&anonymous.passwordless_challenge("carol").await.unwrap_err()));

    // The rule reads from the label, so a local user is untouched.
    let unknown = anonymous.login_challenge("nobody", "a-long-password").await.unwrap_err();
    assert!(
        matches!(unknown, warp_api::ClientError::Api { status, .. } if status == 401),
        "unknown users are not told apart"
    );
}
