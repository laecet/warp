//! Passkeys as a second factor, exercised with a software authenticator.

use std::sync::Arc;

use warp_api::client::Trust;
use warp_api::{ApiState, Client, LoginRequest, PasskeyFinishRequest, router, tls};
use warp_auth::AuthService;
use warp_backend::memory::Memory;
use warp_ca::Key;
use warp_types::{Role, SystemRole, User};
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

const ORIGIN: &str = "https://console.test";

struct Cluster {
    service: Arc<AuthService>,
    url: String,
    host_ca: String,
}

async fn start() -> Cluster {
    let service =
        Arc::new(AuthService::open(Arc::new(Memory::new()), "pk").await.unwrap().with_web_url(ORIGIN).unwrap());
    service.store().create(&Role::new("dev", warp_types::RoleSpec::default())).await.unwrap();
    service.store().create(&User::new("alice", ["dev"])).await.unwrap();
    service.credentials().set_password("alice", "alice-password-1").await.unwrap();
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

fn request(
    key: &Key,
    mfa_code: Option<&str>,
    webauthn: Option<warp_auth::webauthn::PublicKeyCredential>,
) -> LoginRequest {
    LoginRequest {
        username: "alice".into(),
        password: "alice-password-1".into(),
        mfa_code: mfa_code.map(str::to_owned),
        webauthn,
        public_key: key.public().to_base64(),
        ttl_secs: 600,
    }
}

#[tokio::test]
async fn a_passkey_is_registered_then_required_then_removed() {
    let cluster = start().await;
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let key = Key::generate();
    let certs = anonymous.login(&request(&key, None, None)).await.unwrap();
    let alice = Client::with_identity(
        &cluster.url,
        &Trust::Ca(cluster.host_ca.clone()),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert!(alice.passkeys("alice").await.unwrap().is_empty());

    // Register with a software authenticator standing in for the browser.
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let origin = url::Url::parse(ORIGIN).unwrap();
    let options = alice.passkey_start("alice").await.unwrap();
    let credential = authenticator.do_registration(origin.clone(), options).unwrap();
    let added =
        alice.passkey_finish("alice", &PasskeyFinishRequest { name: "laptop".into(), credential }).await.unwrap();
    assert_eq!(added.name, "laptop");
    assert_eq!(alice.passkeys("alice").await.unwrap().len(), 1);

    // Now a login needs the passkey: the challenge says so, the assertion
    // satisfies it, and a replayed assertion does not.
    let refused = anonymous.login(&request(&key, None, None)).await.unwrap_err();
    assert!(refused.is_mfa_required(), "{refused}");
    let challenge = anonymous.login_challenge("alice", "alice-password-1").await.unwrap();
    assert!(!challenge.totp);
    let options = challenge.webauthn.expect("passkey challenge");
    let assertion = authenticator.do_authentication(origin.clone(), options).unwrap();
    let certs = anonymous.login(&request(&key, None, Some(assertion.clone()))).await.unwrap();
    assert_eq!(certs.identity.username, "alice");
    assert!(
        anonymous.login(&request(&key, None, Some(assertion))).await.is_err(),
        "a used assertion is not accepted again"
    );
    assert!(anonymous.login_challenge("alice", "wrong").await.is_err(), "the challenge needs the password first");
    // The passkey alone signs in: no password, user verification is the
    // second factor. A spent assertion, or one made for a second-factor
    // challenge, does not.
    let options = anonymous.passwordless_challenge("alice").await.unwrap();
    let assertion = authenticator.do_authentication(origin.clone(), options).unwrap();
    let passwordless = |webauthn| LoginRequest { password: String::new(), webauthn, ..request(&key, None, None) };
    let certs = anonymous.login(&passwordless(Some(assertion.clone()))).await.unwrap();
    assert_eq!(certs.identity.username, "alice");
    assert!(anonymous.login(&passwordless(Some(assertion))).await.is_err(), "a used assertion is spent");
    assert!(anonymous.login(&passwordless(None)).await.is_err(), "no password and no passkey is nothing");
    // Someone with no passkey gets a challenge that looks like anyone else's
    // and cannot be answered.
    let decoy = anonymous.passwordless_challenge("nobody").await.unwrap();
    assert_eq!(decoy.public_key.rp_id, "console.test");
    assert_eq!(decoy.public_key.allow_credentials.len(), 1);
    assert!(authenticator.do_authentication(origin.clone(), decoy).is_err(), "the authenticator holds no such key");

    // An authenticator code also satisfies the factor once TOTP is enrolled.
    let uri = alice.enrol_mfa("alice").await.unwrap();
    let secret =
        warp_auth::totp::secret_from_base32(uri.split("secret=").nth(1).unwrap().split('&').next().unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    alice.confirm_mfa("alice", &warp_auth::totp::code_at(&secret, now)).await.unwrap();
    let both = anonymous.login_challenge("alice", "alice-password-1").await.unwrap();
    assert!(both.totp && both.webauthn.is_some());
    let replay = anonymous.login(&request(&key, Some(&warp_auth::totp::code_at(&secret, now)), None)).await;
    assert!(replay.is_err(), "the code that confirmed enrolment is spent");
    anonymous.login(&request(&key, Some(&warp_auth::totp::code_at(&secret, now + 30)), None)).await.unwrap();

    // Remove the passkey and the code becomes the only factor; another
    // user cannot touch alice's passkeys.
    alice.passkey_remove("alice", &added.id).await.unwrap();
    assert!(alice.passkeys("alice").await.unwrap().is_empty());
    let only_totp = anonymous.login_challenge("alice", "alice-password-1").await.unwrap();
    assert!(only_totp.totp && only_totp.webauthn.is_none());
    cluster.service.store().create(&User::new("bob", ["dev"])).await.unwrap();
    cluster.service.credentials().set_password("bob", "bob-password-123").await.unwrap();
    let bob_key = Key::generate();
    let bob_certs = anonymous
        .login(&LoginRequest {
            username: "bob".into(),
            password: "bob-password-123".into(),
            mfa_code: None,
            webauthn: None,
            public_key: bob_key.public().to_base64(),
            ttl_secs: 600,
        })
        .await
        .unwrap();
    let bob = Client::with_identity(
        &cluster.url,
        &Trust::Ca(cluster.host_ca.clone()),
        &bob_certs.tls_cert_pem,
        &bob_key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert!(
        matches!(bob.passkey_start("alice").await, Err(warp_api::ClientError::Api { status, .. }) if status == 403)
    );
    assert!(matches!(bob.passkeys("alice").await, Err(warp_api::ClientError::Api { status, .. }) if status == 403));
}

#[tokio::test]
async fn passkeys_need_a_console_url() {
    let service = Arc::new(AuthService::open(Arc::new(Memory::new()), "nopk").await.unwrap());
    service.store().create(&User::new("alice", Vec::<String>::new())).await.unwrap();
    assert!(service.webauthn().is_err());
}
