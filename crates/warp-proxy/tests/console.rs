//! The web console API: password login into a cookie session, console
//! calls as that person, anti-forgery, and the embedded UI.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{join_token, start_auth};
use warp_api::client::Trust;
use warp_api::tls;
use warp_proxy::{ProxyState, Renewable, ServiceIdentity, WebInfo, web};
use warp_types::SystemRole;

const PORTAL: &str = "portal.test";

async fn start() -> (common::Auth, Arc<ProxyState>, reqwest::Client, String, String) {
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
    let web_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = web_listener.local_addr().unwrap().port();
    let info = WebInfo { url: format!("https://{PORTAL}:{web_port}"), domain: PORTAL.into() };
    let state = Arc::new(
        ProxyState::new(Renewable::new(identity, None).unwrap(), Some(info), "https://127.0.0.1")
            .with_downloads(tempfile::tempdir().unwrap().keep()),
    );
    // The browser resolves the portal name; the terminal test dials the IP.
    let (cert, key) = web::self_signed(&[PORTAL.into(), "127.0.0.1".into()]).unwrap();
    tokio::spawn(tls::serve(
        web_listener,
        web::tls_config(&cert, &key).unwrap(),
        web::router(state.clone()),
        std::future::pending(),
    ));
    let browser = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .resolve(PORTAL, std::net::SocketAddr::from(([127, 0, 0, 1], web_port)))
        .build()
        .unwrap();
    (auth, state, browser, format!("https://{PORTAL}:{web_port}"), cert)
}

#[tokio::test(flavor = "multi_thread")]
async fn password_login_opens_a_console_session() {
    let (auth, state, browser, base, _web_cert) = start().await;
    let api = format!("{base}/-/warp/api");

    let anonymous = browser.get(format!("{api}/me")).send().await.unwrap();
    assert_eq!(anonymous.status(), 401);

    let wrong = browser
        .post(format!("{api}/login"))
        .json(&serde_json::json!({ "username": "alice", "password": "nope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);

    let login = browser
        .post(format!("{api}/login"))
        .json(&serde_json::json!({ "username": "alice", "password": "alice-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200, "{}", login.text().await.unwrap_or_default());
    let me: serde_json::Value = browser.get(format!("{api}/me")).send().await.unwrap().json().await.unwrap();
    assert_eq!(me["username"], "alice");
    assert_eq!(me["console"], true);
    assert_eq!(me["roles"], serde_json::json!(["dev"]));

    // Console calls run as alice: her dev role lists sessions but not roles.
    let sessions = browser.get(format!("{api}/resources/session")).send().await.unwrap();
    assert_eq!(sessions.status(), 200);
    let roles = browser.get(format!("{api}/resources/role")).send().await.unwrap();
    assert_eq!(roles.status(), 403, "status from the auth API passes through");
    let events = browser.get(format!("{api}/events?limit=5")).send().await.unwrap();
    assert_eq!(events.status(), 403);

    // Mutations need the anti-forgery header.
    let forged = browser.delete(format!("{api}/resources/session/nope")).send().await.unwrap();
    assert_eq!(forged.status(), 403);
    let body = forged.text().await.unwrap();
    assert!(body.contains("x-warp-ui"), "{body}");
    let with_header =
        browser.delete(format!("{api}/resources/session/nope")).header("x-warp-ui", "1").send().await.unwrap();
    let body = with_header.text().await.unwrap();
    assert!(body.contains("no role allows Delete"), "past the forgery check, the auth API decides: {body}");

    let apps = browser.get(format!("{api}/apps")).send().await.unwrap();
    assert_eq!(apps.status(), 200);

    for _ in 0..20 {
        let logins = auth
            .service
            .audit()
            .list(&warp_auth::EventFilter { event_type: Some("web.login".into()), ..Default::default() })
            .await
            .unwrap();
        if let Some(event) = logins.first() {
            assert_eq!(event.spec.details["method"], "password");
            assert_eq!(event.spec.service.as_deref(), Some("proxy"));
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Locking alice ends the session.
    let mut alice: warp_types::User = auth.service.store().expect("alice").await.unwrap();
    alice.spec.disabled = true;
    auth.service.store().upsert(&alice).await.unwrap();
    state.users.refresh().await.unwrap();
    assert_eq!(browser.get(format!("{api}/me")).send().await.unwrap().status(), 401);

    let logout = browser.post(format!("{api}/logout")).send().await.unwrap();
    assert_eq!(logout.status(), 204);
}

#[tokio::test(flavor = "multi_thread")]
async fn anyone_downloads_the_checksummed_wsh_builds() {
    let (_auth, state, browser, base, _web_cert) = start().await;
    tokio::fs::write(state.downloads.join("wsh-darwin-arm64"), b"a mac build").await.unwrap();
    tokio::fs::write(state.downloads.join("wsh-windows-amd64.exe"), b"a windows build").await.unwrap();
    tokio::fs::write(state.downloads.join("SHA256SUMS"), "abc123  wsh-darwin-arm64\ndef456  wsh-windows-amd64.exe\n")
        .await
        .unwrap();

    let listing: serde_json::Value =
        browser.get(format!("{base}/-/warp/api/downloads")).send().await.unwrap().json().await.unwrap();
    assert_eq!(listing["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        listing["downloads"],
        serde_json::json!([
            { "name": "wsh-darwin-arm64", "os": "darwin", "arch": "arm64", "size": 11, "sha256": "abc123" },
            { "name": "wsh-windows-amd64.exe", "os": "windows", "arch": "amd64", "size": 15, "sha256": "def456" }
        ])
    );

    let file = browser.get(format!("{base}/-/warp/downloads/wsh-darwin-arm64")).send().await.unwrap();
    assert_eq!(file.status(), 200);
    assert_eq!(file.headers()["content-disposition"], "attachment; filename=\"wsh\"");
    assert_eq!(file.bytes().await.unwrap().as_ref(), b"a mac build");
    let exe = browser.get(format!("{base}/-/warp/downloads/wsh-windows-amd64.exe")).send().await.unwrap();
    assert_eq!(exe.headers()["content-disposition"], "attachment; filename=\"wsh.exe\"");

    for name in ["SHA256SUMS", "wsh-linux-amd64", "..%2FSHA256SUMS"] {
        let response = browser.get(format!("{base}/-/warp/downloads/{name}")).send().await.unwrap();
        assert_eq!(response.status(), 404, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_is_served_and_the_portal_root_leads_to_it() {
    let (_auth, _state, browser, base, _web_cert) = start().await;
    let root = browser.get(&base).send().await.unwrap();
    assert_eq!(root.status(), 200, "the root redirects to the console");
    assert!(root.url().path().starts_with("/-/warp/ui"), "{}", root.url());
    let text = root.text().await.unwrap();
    assert!(text.contains("<title>Warp</title>"), "{text}");

    let deep_link = browser.get(format!("{base}/-/warp/ui/sessions")).send().await.unwrap();
    assert_eq!(deep_link.status(), 200, "unknown paths fall back to the single page");
    assert!(deep_link.text().await.unwrap().contains("<title>Warp</title>"));

    let elsewhere = browser.get(format!("{base}/nothing-here")).send().await.unwrap();
    assert_eq!(elsewhere.status(), 404);
}

async fn login_as(
    browser: &reqwest::Client,
    api: &str,
    user: &str,
    password: &str,
    code: Option<&str>,
) -> reqwest::Response {
    browser
        .post(format!("{api}/login"))
        .json(&serde_json::json!({ "username": user, "password": password, "mfa_code": code }))
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn people_manage_their_own_password_and_second_factor() {
    let (auth, _state, browser, base, _web_cert) = start().await;
    let api = format!("{base}/-/warp/api");
    let h = |b: reqwest::RequestBuilder| b.header("x-warp-ui", "1");
    assert_eq!(login_as(&browser, &api, "alice", "alice-password-1", None).await.status(), 200);

    let wrong = h(browser.put(format!("{api}/me/password")))
        .json(&serde_json::json!({ "current": "not-it", "password": "a-brand-new-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401, "the current password is checked");
    let short = h(browser.put(format!("{api}/me/password")))
        .json(&serde_json::json!({ "current": "alice-password-1", "password": "short" }))
        .send()
        .await
        .unwrap();
    assert_eq!(short.status(), 400);
    let changed = h(browser.put(format!("{api}/me/password")))
        .json(&serde_json::json!({ "current": "alice-password-1", "password": "a-brand-new-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), 200, "{}", changed.text().await.unwrap_or_default());
    assert_eq!(login_as(&browser, &api, "alice", "alice-password-1", None).await.status(), 401);
    assert_eq!(login_as(&browser, &api, "alice", "a-brand-new-password", None).await.status(), 200);

    let status: serde_json::Value = browser.get(format!("{api}/me/mfa")).send().await.unwrap().json().await.unwrap();
    assert_eq!(status["status"], "none");
    let enrol: serde_json::Value = h(browser.post(format!("{api}/me/mfa"))).send().await.unwrap().json().await.unwrap();
    let uri = enrol["uri"].as_str().unwrap().to_owned();
    assert!(uri.starts_with("otpauth://totp/"), "{uri}");
    let secret = uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
    let secret = warp_auth::totp::secret_from_base32(secret).unwrap();
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let bad = h(browser.post(format!("{api}/me/mfa/confirm")))
        .json(&serde_json::json!({ "code": "000000" }))
        .send()
        .await
        .unwrap();
    assert_ne!(bad.status(), 200);
    let ok = h(browser.post(format!("{api}/me/mfa/confirm")))
        .json(&serde_json::json!({ "code": warp_auth::totp::code_at(&secret, now()) }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200, "{}", ok.text().await.unwrap_or_default());
    let status: serde_json::Value = browser.get(format!("{api}/me/mfa")).send().await.unwrap().json().await.unwrap();
    assert_eq!(status["status"], "enabled");

    // From now on a login needs the code, and the UI learns that from the reply.
    let needs = login_as(&browser, &api, "alice", "a-brand-new-password", None).await;
    assert_eq!(needs.status(), 401);
    let body: serde_json::Value = needs.json().await.unwrap();
    assert_eq!(body["mfa_required"], true);
    let code = warp_auth::totp::code_at(&secret, now() + 30);
    assert_eq!(login_as(&browser, &api, "alice", "a-brand-new-password", Some(&code)).await.status(), 200);

    let no_proof = h(browser.post(format!("{api}/me/mfa/reset")))
        .json(&serde_json::json!({ "password": "guess" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_proof.status(), 401, "resetting needs the password");
    let reset = h(browser.post(format!("{api}/me/mfa/reset")))
        .json(&serde_json::json!({ "password": "a-brand-new-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset.status(), 200);
    assert_eq!(login_as(&browser, &api, "alice", "a-brand-new-password", None).await.status(), 200);

    let types: Vec<String> = auth
        .service
        .audit()
        .list(&warp_auth::EventFilter { event_type: Some("user".into()), ..Default::default() })
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.spec.event_type)
        .collect();
    for expected in ["user.password.changed", "user.mfa.enabled", "user.mfa.reset"] {
        assert!(types.contains(&expected.to_string()), "{types:?}");
    }

    // Alice cannot touch otto's credentials; her dev role has no update rule on users.
    let other = h(browser.put(format!("{api}/users/otto/password")))
        .json(&serde_json::json!({ "password": "otto-new-password-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 403);
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn the_browser_terminal_runs_a_shell_through_the_proxy() {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::protocol::Message;

    let (auth, state, browser, base, web_cert) = start().await;
    let api = format!("{base}/-/warp/api");
    let me = nix_user();

    // A user whose login is the account running this test, and an SSH
    // server for that account, announced through an agent's tunnel.
    auth.service
        .store()
        .create(
            &warp_types::User::new("term", ["dev"])
                .with_traits(warp_types::Traits::from([("logins".to_string(), vec![me.clone()])])),
        )
        .await
        .unwrap();
    auth.service.credentials().set_password("term", "term-password-123").await.unwrap();
    let ssh = Arc::new(
        warp_ssh::SshServer::new(warp_ssh::SshServerConfig {
            host_key: warp_ca::Key::generate(),
            user_cas: vec![warp_ca::PublicKey::from_openssh(&auth.service.user_ca_ssh()).unwrap()],
            hostname: "node-1".into(),
            policy: warp_ssh::Policy::Only(me.clone()),
            recordings: None,
            on_recording: None,
        })
        .unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(ssh.listen(listener));
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("https://127.0.0.1:{}", proxy_listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(proxy_listener, state.tls(), warp_proxy::router(state.clone()), std::future::pending()));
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
    let target = warp_proxy::agent::Target::Ssh {
        name: "node-1".into(),
        addr,
        labels: warp_types::Labels::from([("env".into(), "dev".into())]),
    };
    let agent = Arc::new(warp_proxy::agent::Agent::new(node.clone(), vec![target]));
    agent.register(&node.client()).await.unwrap();
    tokio::spawn(async move { agent.run(&proxy_url).await });
    for _ in 0..100 {
        if state.tunnels.get("ssh/node-1").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(state.tunnels.get("ssh/node-1").is_some(), "agent never connected");

    let login = login_as(&browser, &api, "term", "term-password-123", None).await;
    assert_eq!(login.status(), 200);
    let cookie = login
        .headers()
        .get("set-cookie")
        .and_then(|c| c.to_str().ok())
        .and_then(|c| c.split(';').next())
        .map(str::to_owned)
        .expect("login sets the session cookie");
    let me_json: serde_json::Value = login.json().await.unwrap();
    assert_eq!(me_json["terminal"], true);
    assert_eq!(me_json["logins"], serde_json::json!([me]));

    let connector = tokio_tungstenite::Connector::Rustls(Arc::new(
        warp_api::client::tls_config(&warp_api::client::Trust::Ca(web_cert), None, "http/1.1").unwrap(),
    ));
    let origin = base.clone();
    let connect = |url: String| {
        let mut request = url.into_client_request().unwrap();
        request.headers_mut().insert("cookie", cookie.parse().unwrap());
        request.headers_mut().insert("host", "portal.test".parse().unwrap());
        request.headers_mut().insert("origin", origin.parse().unwrap());
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector.clone()))
    };
    let foreign_origin = {
        let mut request =
            direct_url(&base, "/-/warp/api/ssh/node-1?login=root&cols=80&rows=24").into_client_request().unwrap();
        request.headers_mut().insert("cookie", cookie.parse().unwrap());
        request.headers_mut().insert("host", "portal.test".parse().unwrap());
        request.headers_mut().insert("origin", "https://echo.portal.test".parse().unwrap());
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector.clone())).await
    };
    assert!(foreign_origin.is_err(), "a page on an app hostname cannot open the terminal");
    let direct = |path: String| direct_url(&base, &path);

    let denied = connect(direct("/-/warp/api/ssh/node-1?login=root&cols=80&rows=24".to_string())).await;
    assert!(denied.is_err(), "a login the roles do not grant is refused before the socket opens");

    let (mut socket, _) = connect(direct(format!("/-/warp/api/ssh/node-1?login={me}&cols=100&rows=30"))).await.unwrap();
    socket.send(Message::Binary("echo terminal-$WARP_USER-$(tput cols); exit\n".into())).await.unwrap();
    let mut output = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while let Ok(Some(Ok(message))) = tokio::time::timeout_at(deadline, socket.next()).await {
        match message {
            Message::Binary(bytes) => output.push_str(&String::from_utf8_lossy(&bytes)),
            Message::Text(text) => output.push_str(&text),
            Message::Close(_) => break,
            _ => {}
        }
    }
    assert!(output.contains("terminal-term-100"), "the shell ran as the login with the requested width: {output}");
    assert!(output.contains("[exit status 0]"), "{output}");
    for _ in 0..50 {
        if state.active.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(state.active.is_empty(), "the terminal session is cleaned up");
    let mut ended = Vec::new();
    for _ in 0..60 {
        ended = auth
            .service
            .audit()
            .list(&warp_auth::EventFilter {
                event_type: Some("session.end".into()),
                user: Some("term".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        if !ended.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(ended.len(), 1, "a terminal session is audited like wsh ssh");
    assert_eq!(ended[0].spec.details["target"], "node-1");
}

fn direct_url(base: &str, path: &str) -> String {
    format!("wss://127.0.0.1:{}{path}", base.rsplit(':').next().unwrap())
}

fn nix_user() -> String {
    std::process::Command::new("id")
        .arg("-un")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap()
}

/// Signed out while opening an app: the sign-in returns to the app's start.
async fn sso_returns_to_the_app_start(base: &str) {
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
    let returning = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.url().path() == "/-/warp/start" { attempt.stop() } else { attempt.follow() }
        }))
        .resolve(PORTAL, std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .build()
        .unwrap();
    let next = "/-/warp/start?app=echo&next=/applications";
    let back = returning
        .get(format!("{base}/-/warp/sso/idp/start?next={}", next.replace('?', "%3F").replace('&', "%26")))
        .send()
        .await
        .unwrap();
    assert_eq!(back.status(), 303);
    assert_eq!(back.headers()["location"], next);
    let cleared =
        back.headers().get_all("set-cookie").iter().any(|c| c.to_str().unwrap().starts_with("warp_sso_next=;"));
    assert!(cleared, "the return target is used once");
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on_opens_a_console_session_or_hands_certificates_to_wsh() {
    use warp_types::{ClaimMapping, Metadata, OidcConnector, OidcConnectorSpec};
    let (auth, _state, browser, base, _web_cert) = start().await;
    let idp = common::idp::Idp::start().await;
    auth.service
        .store()
        .create(&OidcConnector {
            metadata: Metadata::new("idp"),
            spec: OidcConnectorSpec {
                issuer: idp.issuer.clone(),
                client_id: "warp".into(),
                client_secret: None,
                redirect_url: format!("{base}/-/warp/sso/callback"),
                display: Some("Test IdP".into()),
                claims_to_roles: vec![ClaimMapping {
                    claim: "email".into(),
                    value: "*".into(),
                    roles: vec!["dev".into()],
                }],
                ..Default::default()
            },
        })
        .await
        .unwrap();
    let api = format!("{base}/-/warp/api");
    let providers: serde_json::Value = browser.get(format!("{api}/sso")).send().await.unwrap().json().await.unwrap();
    assert_eq!(providers[0]["display"], "Test IdP");

    // Console: the browser follows start -> provider -> callback and ends up
    // signed in with a cookie, roles from the claims.
    idp.set_claims(&serde_json::json!({ "preferred_username": "carol", "email": "carol@example.com" }));
    let landed = browser.get(format!("{base}/-/warp/sso/idp/start")).send().await.unwrap();
    assert_eq!(landed.status(), 200, "{}", landed.text().await.unwrap_or_default());
    assert!(landed.url().path().starts_with("/-/warp/ui"), "{}", landed.url());
    let me: serde_json::Value = browser.get(format!("{api}/me")).send().await.unwrap().json().await.unwrap();
    assert_eq!(me["username"], "carol");
    assert_eq!(me["roles"], serde_json::json!(["dev"]));
    assert_eq!(me["console"], true);

    sso_returns_to_the_app_start(&base).await;

    // wsh: it brings its own key and a localhost redirect; the certificates
    // come back in the redirect, the proxy keeps nothing.
    let key = warp_ca::Key::generate();
    let encoded_key = key.public().to_base64().replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    let no_follow = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(
            PORTAL,
            std::net::SocketAddr::from(([127, 0, 0, 1], base.rsplit(':').next().unwrap().parse().unwrap())),
        )
        .build()
        .unwrap();
    let start = no_follow
        .get(format!(
            "{base}/-/warp/sso/idp/start?public_key={encoded_key}&ttl=60&redirect=http://127.0.0.1:1/callback"
        ))
        .send()
        .await
        .unwrap();
    let status = start.status();
    assert_eq!(status, 303, "{}", if status == 303 { String::new() } else { start.text().await.unwrap_or_default() });
    let at_idp = no_follow.get(start.headers()["location"].to_str().unwrap()).send().await.unwrap();
    let callback = at_idp.headers()["location"].to_str().unwrap().to_owned();
    let handed = no_follow.get(&callback).send().await.unwrap();
    assert_eq!(handed.status(), 303);
    let location = handed.headers()["location"].to_str().unwrap().to_owned();
    assert!(location.starts_with("http://127.0.0.1:1/callback?response="), "{location}");
    let encoded = location.split("response=").nth(1).unwrap();
    let certs: warp_api::UserCertsResponse = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, encoded).unwrap(),
    )
    .unwrap();
    assert_eq!(certs.identity.username, "carol");
    let as_carol = warp_api::Client::with_identity(
        &auth.url,
        &warp_api::client::Trust::Ca(auth.host_ca.clone()),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(as_carol.whoami().await.unwrap().identity.username, "carol");

    let bad = no_follow
        .get(format!("{base}/-/warp/sso/idp/start?public_key=x&ttl=60&redirect=https://evil.test/"))
        .send()
        .await
        .unwrap();
    assert_ne!(bad.status(), 303, "only loopback redirects are accepted");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_registers_and_requires_passkeys() {
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    let (auth, _state, browser, base, _web_cert) = start().await;
    let api = format!("{base}/-/warp/api");
    let h = |b: reqwest::RequestBuilder| b.header("x-warp-ui", "1");
    assert_eq!(login_as(&browser, &api, "alice", "alice-password-1", None).await.status(), 200);
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let origin = url::Url::parse(&format!("https://{PORTAL}")).unwrap();

    let options: warp_auth::webauthn::CreationChallengeResponse =
        h(browser.post(format!("{api}/me/passkeys"))).send().await.unwrap().json().await.unwrap();
    let credential = authenticator.do_registration(origin.clone(), options).unwrap();
    let added = h(browser.post(format!("{api}/me/passkeys/finish")))
        .json(&serde_json::json!({ "name": "yubikey", "credential": credential }))
        .send()
        .await
        .unwrap();
    assert_eq!(added.status(), 200, "{}", added.text().await.unwrap_or_default());
    let listed: serde_json::Value =
        browser.get(format!("{api}/me/passkeys")).send().await.unwrap().json().await.unwrap();
    assert_eq!(listed[0]["name"], "yubikey");

    // A fresh login gets the passkey challenge in the 401 and succeeds with
    // the assertion; the key for `wsh login --web-login` works the same.
    browser.post(format!("{api}/logout")).send().await.unwrap();
    let needs = login_as(&browser, &api, "alice", "alice-password-1", None).await;
    assert_eq!(needs.status(), 401);
    let body: serde_json::Value = needs.json().await.unwrap();
    assert_eq!(body["mfa_required"], true);
    assert_eq!(body["totp"], false);
    let options: warp_auth::webauthn::RequestChallengeResponse =
        serde_json::from_value(body["webauthn"].clone()).unwrap();
    let assertion = authenticator.do_authentication(origin.clone(), options).unwrap();
    let signed_in = browser
        .post(format!("{api}/login"))
        .json(&serde_json::json!({ "username": "alice", "password": "alice-password-1", "webauthn": assertion }))
        .send()
        .await
        .unwrap();
    assert_eq!(signed_in.status(), 200, "{}", signed_in.text().await.unwrap_or_default());

    let key = warp_ca::Key::generate();
    let needs = h(browser.post(format!("{api}/login/cli")))
        .json(&serde_json::json!({ "username": "alice", "password": "alice-password-1", "public_key": key.public().to_base64(), "ttl_secs": 60 }))
        .send()
        .await
        .unwrap();
    assert_eq!(needs.status(), 401);
    let body: serde_json::Value = needs.json().await.unwrap();
    let options: warp_auth::webauthn::RequestChallengeResponse =
        serde_json::from_value(body["webauthn"].clone()).unwrap();
    let assertion = authenticator.do_authentication(origin, options).unwrap();
    let certs = h(browser.post(format!("{api}/login/cli")))
        .json(&serde_json::json!({ "username": "alice", "password": "alice-password-1", "webauthn": assertion, "public_key": key.public().to_base64(), "ttl_secs": 60 }))
        .send()
        .await
        .unwrap();
    assert_eq!(certs.status(), 200);
    let certs: warp_api::UserCertsResponse = certs.json().await.unwrap();
    let as_alice = warp_api::Client::with_identity(
        &auth.url,
        &warp_api::client::Trust::Ca(auth.host_ca.clone()),
        &certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(as_alice.whoami().await.unwrap().identity.username, "alice");
}

#[tokio::test(flavor = "multi_thread")]
async fn console_routes_exist_only_on_the_console_hostname() {
    let (auth, state, browser, base, _web_cert) = start().await;
    let api = format!("{base}/-/warp/api");
    assert_eq!(login_as(&browser, &api, "alice", "alice-password-1", None).await.status(), 200);
    // Register an app so an app hostname resolves, then ask it for the console.
    auth.service
        .store()
        .create(&warp_types::App {
            metadata: warp_types::Metadata::new("echo"),
            spec: warp_types::AppSpec {
                uri: "http://127.0.0.1:9".into(),
                public_addr: Some("echo.portal.test".into()),
                insecure_skip_verify: false,
            },
        })
        .await
        .unwrap();
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
    let app_host = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .resolve("echo.portal.test", std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .build()
        .unwrap();
    for path in ["/-/warp/api/me", "/-/warp/ui/", "/-/warp/sso/idp/start", "/-/warp/start?app=echo"] {
        let response = app_host.get(format!("https://echo.portal.test:{port}{path}")).send().await.unwrap();
        assert_eq!(response.status(), 404, "{path} must not exist on an app hostname");
    }

    // `next` may not smuggle a host, and a CLI redirect must be loopback.
    let no_follow = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(PORTAL, std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .build()
        .unwrap();
    let code = state
        .sessions
        .create(warp_ca::Identity {
            username: "alice".into(),
            cluster: "test".into(),
            roles: vec!["dev".into()],
            traits: warp_types::Traits::new(),
            expires: chrono::Utc::now() + chrono::Duration::hours(1),
        })
        .await
        .unwrap();
    let hop = no_follow.get(format!("{base}/-/warp/login?code={code}&next=/%5Cevil.test/x")).send().await.unwrap();
    assert_eq!(hop.status(), 303);
    assert_eq!(hop.headers()["location"], "/", "a backslash path is not a path");
    for bad in ["http://127.0.0.1:1@evil.test/", "https://127.0.0.1:1/", "http://127.0.0.1/", "http://evil.test:80/"] {
        let response = no_follow
            .get(format!(
                "{base}/-/warp/sso/idp/start?public_key=x&ttl=60&redirect={}",
                bad.replace('@', "%40").replace('/', "%2F").replace(':', "%3A")
            ))
            .send()
            .await
            .unwrap();
        assert_ne!(response.status(), 303, "{bad} must be refused");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_sign_in_starts_at_the_provider_and_answers_arrive_at_the_acs() {
    use warp_types::{AttributeMapping, Metadata, SamlConnector, SamlConnectorSpec};
    let (auth, _state, browser, base, _web_cert) = start().await;
    let acs = format!("{base}/-/warp/sso/saml/acs");
    auth.service
        .store()
        .create(&SamlConnector {
            metadata: Metadata::new("aws"),
            spec: SamlConnectorSpec {
                idp_metadata: Some(include_str!("../../warp-auth/tests/xml/idp-metadata.xml").into()),
                acs_url: acs.clone(),
                attributes_to_roles: vec![AttributeMapping {
                    name: "email".into(),
                    value: "*".into(),
                    roles: vec!["dev".into()],
                }],
                ..Default::default()
            },
        })
        .await
        .unwrap();

    // The provider is set up from this metadata.
    let metadata = browser.get(format!("{base}/-/warp/sso/aws/metadata")).send().await.unwrap();
    assert_eq!(metadata.status(), 200);
    assert_eq!(metadata.headers()["content-type"], "application/samlmetadata+xml");
    assert!(metadata.text().await.unwrap().contains(&format!("Location=\"{acs}\"")));

    // Start redirects to the provider's sign-in URL with a request, and the
    // nonce cookie is allowed to accompany the provider's cross-site POST.
    let no_follow = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(
            PORTAL,
            std::net::SocketAddr::from(([127, 0, 0, 1], base.rsplit(':').next().unwrap().parse().unwrap())),
        )
        .build()
        .unwrap();
    let start = no_follow.get(format!("{base}/-/warp/sso/aws/start")).send().await.unwrap();
    assert_eq!(start.status(), 303);
    let location = start.headers()["location"].to_str().unwrap();
    assert!(location.starts_with("https://idp.test/sso/redirect?tenant=1&SAMLRequest="), "{location}");
    assert!(location.contains("&RelayState="));
    let cookie = start.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.contains("SameSite=None"), "{cookie}");

    // Answers for no known attempt are refused on the sign-in page.
    let posted = browser.post(&acs).form(&[("SAMLResponse", "AAAA"), ("RelayState", "nope")]).send().await.unwrap();
    assert_eq!(posted.status(), 401);
    assert!(posted.text().await.unwrap().contains("Sign-in failed"));
    let no_state = browser.post(&acs).form(&[("SAMLResponse", "AAAA")]).send().await.unwrap();
    assert_eq!(no_state.status(), 400);
}
