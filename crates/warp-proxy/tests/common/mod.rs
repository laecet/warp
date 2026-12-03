//! Shared scaffolding: an auth service, an echo upstream, user clients.

#![allow(dead_code)]

pub mod idp;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::routing::any;
use warp_api::client::Trust;
use warp_api::{ApiState, Client, LoginRequest, router, tls};
use warp_auth::AuthService;
use warp_backend::memory::Memory;
use warp_ca::Key;
use warp_types::{Kind, LabelSelector, Role, RoleConditions, RoleSpec, Rule, SystemRole, Traits, User, Verb};

pub struct Auth {
    pub service: Arc<AuthService>,
    pub url: String,
    pub host_ca: String,
}

/// Echoes the request as JSON: path, query, method, and headers of interest.
pub fn echo(req: &Request) -> axum::Json<serde_json::Value> {
    let mut headers = serde_json::Map::new();
    for (k, v) in req.headers() {
        let k = k.as_str();
        if k.starts_with("impersonate-")
            || k.starts_with("warp-")
            || k.starts_with("x-forwarded-")
            || matches!(k, "authorization" | "host" | "cookie")
        {
            let v = serde_json::json!(v.to_str().unwrap_or_default());
            match headers.get_mut(k) {
                Some(serde_json::Value::Array(a)) => a.push(v),
                Some(existing) => {
                    let first = existing.take();
                    *existing = serde_json::json!([first, v]);
                }
                None => {
                    headers.insert(k.to_owned(), v);
                }
            }
        }
    }
    axum::Json(
        serde_json::json!({ "path": req.uri().path(), "query": req.uri().query(), "method": req.method().as_str(), "headers": headers }),
    )
}

pub async fn start_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, Router::new().fallback(any(echo_or_upgrade))).into_future());
    addr
}

/// The `Upgrade` value that turns the echo server into a byte echo, as
/// `exec` and `port-forward` turn the API server into a stream.
pub const ECHO_UPGRADE: &str = "warp-test-echo";

async fn echo_or_upgrade(mut req: Request) -> axum::response::Response {
    use axum::response::IntoResponse;
    if req.headers().get("upgrade").and_then(|v| v.to_str().ok()) != Some(ECHO_UPGRADE) {
        return echo(&req).into_response();
    }
    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        if let Ok(upgraded) = on_upgrade.await {
            let mut io = hyper_util::rt::TokioIo::new(upgraded);
            let (mut r, mut w) = tokio::io::split(&mut io);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });
    axum::response::Response::builder()
        .status(axum::http::StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", ECHO_UPGRADE)
        .body(axum::body::Body::empty())
        .unwrap()
}

/// Auth with roles `dev` (kube env=dev, groups developers + teams trait,
/// all apps, servers env=dev as the logins trait) and `ops` (every cluster
/// as ops-bot, no apps, no servers), users alice (dev, login alice) and
/// otto (ops).
pub async fn start_auth() -> Auth {
    start_auth_named("test").await
}

/// Like [`start_auth`], for a cluster called `cluster`; its certificate
/// answers for the trust names a root proxy uses, and its listener accepts
/// the users of roots it comes to trust.
pub async fn start_auth_named(cluster: &str) -> Auth {
    let service = Arc::new(
        AuthService::open(Arc::new(Memory::new()), cluster).await.unwrap().with_web_url("https://portal.test").unwrap(),
    );
    let store = service.store();
    let dev = Role::new(
        "dev",
        RoleSpec {
            allow: RoleConditions {
                kube_labels: LabelSelector::from([("env", vec!["dev"])]),
                kube_groups: vec!["developers".into(), "{{trait.teams}}".into()],
                app_labels: LabelSelector::any(),
                logins: vec!["{{trait.logins}}".into()],
                server_labels: LabelSelector::from([("env", vec!["dev"])]),
                rules: vec![Rule { resources: vec![Kind::Session], verbs: vec![Verb::List, Verb::Read] }],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let ops = Role::new(
        "ops",
        RoleSpec {
            allow: RoleConditions {
                kube_labels: LabelSelector::any(),
                kube_users: vec!["ops-bot".into()],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    store.create(&dev).await.unwrap();
    store.create(&ops).await.unwrap();
    store
        .create(&User::new("alice", ["dev"]).with_traits(Traits::from([
            ("teams".to_string(), vec!["payments".to_string()]),
            ("logins".to_string(), vec!["alice".to_string()]),
        ])))
        .await
        .unwrap();
    store.create(&User::new("otto", ["ops"])).await.unwrap();
    for (u, p) in [("alice", "alice-password-1"), ("otto", "otto-password-12")] {
        service.credentials().set_password(u, p).await.unwrap();
    }

    let names = vec![
        "127.0.0.1".to_string(),
        warp_api::cluster_server_name(cluster),
        warp_api::kube_cluster_server_name(cluster),
    ];
    let remotes = Arc::new(warp_api::trust::RemoteClusters::default());
    let issue = {
        let service = service.clone();
        move |extra: &[String]| {
            let key = Key::generate();
            let certs = service.issue_host_certs(&[SystemRole::Auth], "localhost", &names, key.public()).unwrap();
            let chain = format!("{}{}", warp_ca::tls::pem(&certs.tls_cert_der), service.host_ca_tls_pem());
            let (user_ca, host_ca) = (service.user_ca_tls_pem(), service.host_ca_tls_pem());
            let mut cas: Vec<&str> = vec![&user_ca, &host_ca];
            cas.extend(extra.iter().map(String::as_str));
            tls::server_config(&chain, &key.pkcs8_pem().unwrap(), &cas, warp_api::ALPN_AUTH)
        }
    };
    let config = warp_api::trust::RefreshingTls::new(issue, remotes.clone()).unwrap();
    tokio::spawn(warp_api::trust::watch_remotes(service.clone(), remotes.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let state = ApiState::new(service.clone()).with_remotes(remotes);
    tokio::spawn(tls::serve_with(listener, move || config.current(), router(Arc::new(state)), std::future::pending()));
    Auth { host_ca: service.host_ca_tls_pem(), service, url }
}

pub async fn join_token(auth: &Auth, roles: &[SystemRole]) -> String {
    auth.service.create_token(roles.to_vec(), Duration::from_secs(60)).await.unwrap()
}

/// Logs `user` in and returns a client for `base_url` holding their
/// certificate: the auth service's own API, or the proxy's when `base_url`
/// is anything else.
pub async fn user_client(auth: &Auth, base_url: &str, user: &str, password: &str) -> Client {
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
    let key_pem = key.pkcs8_pem().unwrap();
    let trust = Trust::Ca(auth.host_ca.clone());
    if base_url == auth.url {
        Client::with_identity(base_url, &trust, &certs.tls_cert_pem, &key_pem).unwrap()
    } else {
        Client::proxy(base_url, &trust, &certs.tls_cert_pem, &key_pem).unwrap()
    }
}

/// An unauthenticated HTTP client for the proxy's mutual-TLS API.
pub fn anonymous_proxy_http(auth: &Auth) -> reqwest::Client {
    let config = warp_api::client::tls_config(&Trust::Ca(auth.host_ca.clone()), None, warp_api::ALPN_PROXY).unwrap();
    reqwest::Client::builder().tls_backend_preconfigured(config).http1_only().build().unwrap()
}

pub fn kubeconfig_for(dir: &std::path::Path, upstream: SocketAddr) -> std::path::PathBuf {
    let path = dir.join("kubeconfig");
    std::fs::write(
        &path,
        format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters: [{{name: c, cluster: {{server: http://{upstream}}}}}]\ncontexts: [{{name: c, context: {{cluster: c, user: u}}}}]\nusers: [{{name: u, user: {{token: upstream-secret}}}}]\n"
        ),
    )
    .unwrap();
    path
}

pub async fn get_json(client: &reqwest::Client, url: &str) -> (u16, serde_json::Value) {
    let response = client.get(url).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(serde_json::Value::Null))
}
