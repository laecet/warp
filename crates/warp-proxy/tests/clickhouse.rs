//! ClickHouse end to end, both ways in: the HTTPS interface, where every
//! request is rewritten to the authorised user and recorded, and the
//! native protocol, carried as it is, with ClickHouse's own client.
//!
//! Starts a throwaway server from a local `clickhouse` binary, with TLS
//! and certificate authentication set up by the cluster's own CAs. Runs
//! when `WARP_TEST_CLICKHOUSE` is set; `WARP_TEST_CLICKHOUSE_BIN` names
//! the binary when it is not on the path.

mod common;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use common::{Auth, join_token, start_auth, user_client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use warp_api::client::Trust;
use warp_api::{DB_UPGRADE, DB_USER_HEADER, EventFilter, tls};
use warp_ca::Key;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::db::{DbOptions, DbUpstream};
use warp_proxy::{ProxyState, Renewable, ServiceIdentity};
use warp_types::{
    DatabaseProtocol, Kind, LabelSelector, Labels, Role, RoleConditions, RoleSpec, Rule, SystemRole, User, Verb,
};

fn clickhouse_bin() -> Option<PathBuf> {
    let works = |bin: &PathBuf| {
        Command::new(bin)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    std::env::var_os("WARP_TEST_CLICKHOUSE_BIN")
        .map(PathBuf::from)
        .into_iter()
        .chain(["clickhouse", "/opt/homebrew/bin/clickhouse", "/usr/bin/clickhouse"].map(PathBuf::from))
        .find(works)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A ClickHouse server whose users sign in with certificates from the
/// cluster's database client CA and in no other way.
struct Server {
    child: Child,
    dir: tempfile::TempDir,
    https: u16,
    native: u16,
}

impl Server {
    async fn start(bin: &PathBuf, auth: &Auth) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).display().to_string();
        let key = Key::generate();
        let names = ["127.0.0.1".to_string(), "localhost".to_string()];
        let cert = auth.service.issue_db_server_cert(key.public(), &names, Duration::from_secs(3600)).unwrap();
        std::fs::write(at("server.crt"), warp_ca::tls::pem(&cert)).unwrap();
        std::fs::write(at("server.key"), key.pkcs8_pem().unwrap().as_bytes()).unwrap();
        std::fs::write(at("client-ca.pem"), auth.service.db_client_ca_tls_pem()).unwrap();
        let (https, native) = (free_port(), free_port());
        let user = |name: &str| {
            format!(
                "<{name}><ssl_certificates><common_name>{name}</common_name></ssl_certificates>\
                 <networks><ip>::/0</ip></networks><profile>default</profile><quota>default</quota></{name}>"
            )
        };
        let users = format!(
            "<clickhouse><profiles><default/></profiles><quotas><default/></quotas><users>{}{}</users></clickhouse>",
            user("reader"),
            user("writer")
        );
        std::fs::write(at("users.xml"), users).unwrap();
        let config = format!(
            "<clickhouse>\
             <logger><level>warning</level><log>{log}</log><errorlog>{log}</errorlog></logger>\
             <listen_host>127.0.0.1</listen_host><https_port>{https}</https_port><tcp_port_secure>{native}</tcp_port_secure>\
             <path>{data}/</path><tmp_path>{data}/tmp/</tmp_path><user_files_path>{data}/user_files/</user_files_path>\
             <format_schema_path>{data}/format_schemas/</format_schema_path>\
             <users_config>users.xml</users_config>\
             <openSSL><server><certificateFile>{crt}</certificateFile><privateKeyFile>{key}</privateKeyFile>\
             <caConfig>{ca}</caConfig><loadDefaultCAFile>false</loadDefaultCAFile>\
             <verificationMode>relaxed</verificationMode><cacheSessions>false</cacheSessions></server></openSSL>\
             </clickhouse>",
            log = at("server.log"),
            data = at("data"),
            crt = at("server.crt"),
            key = at("server.key"),
            ca = at("client-ca.pem"),
        );
        std::fs::write(at("config.xml"), config).unwrap();
        let child = Command::new(bin)
            .args(["server", "--config-file"])
            .arg(at("config.xml"))
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self { child, dir, https, native };
        for _ in 0..300 {
            let up = |port| tokio::net::TcpStream::connect(("127.0.0.1", port));
            if up(https).await.is_ok() && up(native).await.is_ok() {
                return server;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("clickhouse never listened: {}", server.log());
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("server.log")).unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn events(auth: &Auth, event_type: &str) -> Vec<warp_types::Event> {
    let filter = EventFilter { event_type: Some(event_type.into()), ..EventFilter::default() };
    auth.service.audit().list(&filter).await.unwrap()
}

/// Events arrive a moment after what they describe.
async fn eventually(auth: &Auth, event_type: &str, found: impl Fn(&warp_types::Event) -> bool) -> warp_types::Event {
    for _ in 0..50 {
        if let Some(event) = events(auth, event_type).await.into_iter().find(|e| found(e)) {
            return event;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no {event_type} event matched; have {:?}", events(auth, event_type).await);
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn people_reach_clickhouse_over_http_and_natively() {
    if std::env::var_os("WARP_TEST_CLICKHOUSE").is_none() {
        eprintln!("skipping: WARP_TEST_CLICKHOUSE is not set");
        return;
    }
    let Some(bin) = clickhouse_bin() else {
        eprintln!("skipping: no clickhouse binary found; set WARP_TEST_CLICKHOUSE_BIN");
        return;
    };
    let auth = start_auth().await;
    let server = Server::start(&bin, &auth).await;
    let store = auth.service.store();
    // No `db_names`: which databases a ClickHouse user reads is the
    // user's own grants.
    let analyst = Role::new(
        "analyst",
        RoleSpec {
            allow: RoleConditions {
                db_labels: LabelSelector::from([("env", vec!["dev"])]),
                db_users: vec!["reader".into()],
                rules: vec![Rule {
                    resources: vec![Kind::Database, Kind::Session],
                    verbs: vec![Verb::List, Verb::Read],
                }],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    store.create(&analyst).await.unwrap();
    store.create(&User::new("dana", ["analyst"])).await.unwrap();
    auth.service.credentials().set_password("dana", "a-long-password-1").await.unwrap();

    let token = join_token(&auth, &[SystemRole::Proxy]).await;
    let trust = Trust::Ca(auth.host_ca.clone());
    let identity =
        ServiceIdentity::join(&auth.url, &trust, &token, vec![SystemRole::Proxy], "proxy", vec!["127.0.0.1".into()])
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

    let token = join_token(&auth, &[SystemRole::Db]).await;
    let joined =
        ServiceIdentity::join(&auth.url, &trust, &token, vec![SystemRole::Db], "db-agent", vec![]).await.unwrap();
    let agent_identity = Renewable::new(joined, None).unwrap();
    let upstream = |name: &str, protocol, port: u16| {
        let labels = Labels::from([("env".into(), "dev".into())]);
        Target::Db(Arc::new(
            DbUpstream::new(name, protocol, &format!("127.0.0.1:{port}"), labels, DbOptions::default()).unwrap(),
        ))
    };
    let targets = vec![
        upstream("events", DatabaseProtocol::Clickhouse, server.native),
        upstream("events-http", DatabaseProtocol::ClickhouseHttp, server.https),
    ];
    let agent = Arc::new(Agent::new(agent_identity.clone(), targets));
    agent.register(&agent_identity.client()).await.unwrap();
    let run_url = proxy_url.clone();
    tokio::spawn(async move { agent.run(&run_url).await });
    for _ in 0..50 {
        if state.tunnels.get("db/events").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(state.tunnels.get("db/events").is_some(), "agent never connected");

    let dana = user_client(&auth, &proxy_url, "dana", "a-long-password-1").await;
    let listed = store.list::<warp_types::Database>().await.unwrap();
    let protocols: Vec<&str> = listed.iter().map(|d| d.spec.protocol.as_str()).collect();
    assert_eq!(protocols, ["clickhouse", "clickhouse-http"]);
    let open = |database: &'static str, db_user: &'static str| {
        dana.http()
            .get(format!("{proxy_url}/db/{database}"))
            .header("upgrade", DB_UPGRADE)
            .header("connection", "upgrade")
            .header(DB_USER_HEADER, db_user)
            .send()
    };

    // HTTP: whoever the request says it is, it runs as the user the roles
    // allow, signed in with a certificate, and the statement is on record.
    let refused = open("events-http", "writer").await.unwrap();
    assert_eq!(refused.status(), 403, "writer is not a user dana's roles list");
    let mut stream = open("events-http", "reader").await.unwrap().upgrade().await.unwrap();
    let ask = "POST /?query=SELECT%20currentUser() HTTP/1.1\r\nHost: anything\r\nAuthorization: Basic d3JpdGVyOg==\r\n\
               X-ClickHouse-User: writer\r\nX-ClickHouse-Key: secret\r\nContent-Length: 0\r\n\r\n\
               POST / HTTP/1.1\r\nHost: anything\r\nContent-Length: 13\r\nConnection: close\r\n\r\nSELECT 40 + 2";
    stream.write_all(ask.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}\n{}", server.log());
    assert!(answer.contains("reader\n") && answer.contains("42\n"), "{answer}");
    eventually(&auth, "db.query", |e| e.spec.details["query"] == "SELECT currentUser()").await;
    let second = eventually(&auth, "db.query", |e| e.spec.details["query"] == "SELECT 40 + 2").await;
    assert_eq!(second.spec.user.as_deref(), Some("dana"));
    assert_eq!(second.spec.details["db_user"], "reader");
    assert_eq!(second.spec.details["protocol"], "clickhouse-http");
    let end = eventually(&auth, "db.session.end", |e| e.spec.details["database"] == "events-http").await;
    assert_eq!(end.spec.details["queries"], 2);

    // Native: ClickHouse's own client through a local port, as `wsh db
    // connect` runs it. The certificate is for `reader` alone, so saying
    // another name gets nowhere.
    let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = local.local_addr().unwrap().port();
    let (client, url) = (dana.clone(), proxy_url.clone());
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = local.accept().await.unwrap();
            let (client, url) = (client.clone(), url.clone());
            tokio::spawn(async move {
                let response = client
                    .http()
                    .get(format!("{url}/db/events"))
                    .header("upgrade", DB_UPGRADE)
                    .header("connection", "upgrade")
                    .header(DB_USER_HEADER, "reader")
                    .send()
                    .await
                    .unwrap();
                let mut upgraded = response.upgrade().await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut upgraded).await;
            });
        }
    });
    let run = |user: &'static str| {
        let (bin, port) = (bin.clone(), port.to_string());
        tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .args(["client", "--host", "127.0.0.1", "--port", &port, "--user", user])
                .args(["--query", "SELECT currentUser() || ' on ' || toString(40 + 2)"])
                .stdin(Stdio::null())
                .output()
                .unwrap()
        })
    };
    let out = run("reader").await.unwrap();
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stderr), server.log());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "reader on 42");
    let other = run("writer").await.unwrap();
    assert!(!other.status.success(), "writer got in with reader's certificate");
    eventually(&auth, "db.session.start", |e| e.spec.details["database"] == "events").await;
    eventually(&auth, "db.session.end", |e| e.spec.details["database"] == "events").await;
    let sessions = events(&auth, "session.start").await;
    assert!(sessions.iter().any(|e| e.spec.details["type"] == "db"), "{sessions:?}");
}
