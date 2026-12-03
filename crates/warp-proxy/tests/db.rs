//! Database access end to end: a person's certificate, the proxy's
//! decision, the agent's sign-in to a real PostgreSQL server with a
//! certificate for the database user, and the audit trail of it all.
//!
//! Needs a PostgreSQL installation to start a throwaway server from, with
//! TLS and certificate authentication set up by the cluster's own CAs. Runs
//! when `WARP_TEST_POSTGRES` is set, as the backend's conformance test
//! does; `WARP_TEST_POSTGRES_BIN` names the directory holding `initdb` when
//! `pg_config` is not on the path.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use common::{Auth, join_token, start_auth, user_client};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use warp_api::client::Trust;
use warp_api::{DB_NAME_HEADER, DB_UPGRADE, DB_USER_HEADER, DbCertRequest, EventFilter, pg, tls};
use warp_ca::Key;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::db::{DbOptions, DbUpstream};
use warp_proxy::{ProxyState, Renewable, ServiceIdentity};
use warp_types::{
    DatabaseProtocol, Kind, LabelSelector, Labels, Role, RoleConditions, RoleSpec, Rule, SystemRole, User, Verb,
};

fn postgres_bin() -> Option<PathBuf> {
    let has_initdb = |dir: &Path| dir.join("initdb").exists();
    if let Ok(dir) = std::env::var("WARP_TEST_POSTGRES_BIN") {
        return Some(PathBuf::from(dir)).filter(|d| has_initdb(d));
    }
    if let Ok(out) = Command::new("pg_config").arg("--bindir").output()
        && out.status.success()
    {
        let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if has_initdb(&dir) {
            return Some(dir);
        }
    }
    let mut candidates: Vec<PathBuf> = ["17", "18", "16"]
        .iter()
        .flat_map(|v| {
            [format!("/opt/homebrew/opt/postgresql@{v}/bin"), format!("/usr/lib/postgresql/{v}/bin")].map(PathBuf::from)
        })
        .collect();
    candidates.push("/usr/local/pgsql/bin".into());
    candidates.into_iter().find(|d| has_initdb(d))
}

/// A PostgreSQL server that accepts only TLS connections authenticated by
/// certificates from the cluster's database client CA.
struct Server {
    bin: PathBuf,
    dir: tempfile::TempDir,
    port: u16,
}

impl Server {
    fn start(bin: PathBuf, auth: &Auth) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let run = |cmd: &mut Command| {
            let out = cmd.stdin(Stdio::null()).output().unwrap();
            assert!(out.status.success(), "{cmd:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        run(Command::new(bin.join("initdb"))
            .args(["-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-sync", "-D"])
            .arg(&data));

        let key = Key::generate();
        let names = ["127.0.0.1".to_string(), "localhost".to_string()];
        let cert = auth.service.issue_db_server_cert(key.public(), &names, Duration::from_secs(3600)).unwrap();
        std::fs::write(data.join("server.crt"), warp_ca::tls::pem(&cert)).unwrap();
        std::fs::write(data.join("client-ca.pem"), auth.service.db_client_ca_tls_pem()).unwrap();
        let key_path = data.join("server.key");
        std::fs::write(&key_path, key.pkcs8_pem().unwrap().as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Roles go in before the server listens: once it does, the only
        // way in is a certificate.
        let bootstrap = "CREATE ROLE reader LOGIN;\n\
            CREATE ROLE \"warp-admin\" LOGIN CREATEROLE;\n\
            GRANT pg_monitor TO \"warp-admin\" WITH ADMIN OPTION;\n\
            CREATE ROLE handmade LOGIN;\n\
            CREATE ROLE extra;\n\
            GRANT extra TO \"warp-admin\" WITH ADMIN OPTION;\n\
            CREATE ROLE builder;\n\
            GRANT CREATE ON SCHEMA public TO builder;\n\
            GRANT builder TO \"warp-admin\" WITH ADMIN OPTION;\n";
        let mut single = Command::new(bin.join("postgres"))
            .args(["--single", "-D"])
            .arg(&data)
            .arg("postgres")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(single.stdin.as_mut().unwrap(), bootstrap.as_bytes()).unwrap();
        let out = single.wait_with_output().unwrap();
        assert!(out.status.success(), "bootstrap: {}", String::from_utf8_lossy(&out.stderr));

        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let conf = format!(
            "port = {port}\nlisten_addresses = '127.0.0.1'\nunix_socket_directories = ''\nssl = on\n\
             ssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'\nssl_ca_file = 'client-ca.pem'\nfsync = off\n"
        );
        std::fs::write(data.join("postgresql.auto.conf"), conf).unwrap();
        std::fs::write(data.join("pg_hba.conf"), "hostssl all all 127.0.0.1/32 cert\n").unwrap();
        run(Command::new(bin.join("pg_ctl"))
            .args(["start", "-w", "-D"])
            .arg(&data)
            .arg("-l")
            .arg(dir.path().join("log")));
        Self { bin, dir, port }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("pg_ctl"))
            .args(["stop", "-m", "immediate", "-D"])
            .arg(self.dir.path().join("data"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> (u8, Vec<u8>) {
    let tag = stream.read_u8().await.unwrap();
    let len = stream.read_u32().await.unwrap() as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.unwrap();
    (tag, body)
}

/// Reads to the server's `ReadyForQuery`: the first column of each row,
/// or the error it sent instead. A fatal error ends the connection, so it
/// is returned as soon as it arrives.
async fn until_ready<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<String>, String> {
    let mut rows = Vec::new();
    let mut failure = None;
    loop {
        let (tag, body) = read_message(stream).await;
        match tag {
            b'Z' => return failure.map_or(Ok(rows), Err),
            b'E' if body.windows(6).any(|w| w == b"SFATAL") => return Err(pg::error_message(&body)),
            b'E' => failure = Some(pg::error_message(&body)),
            b'D' => {
                let len = usize::try_from(i32::from_be_bytes(body[2..6].try_into().unwrap())).unwrap();
                rows.push(String::from_utf8_lossy(&body[6..6 + len]).into_owned());
            }
            _ => {}
        }
    }
}

async fn query<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, sql: &str) -> Result<Vec<String>, String> {
    let mut body = sql.as_bytes().to_vec();
    body.push(0);
    stream.write_all(&pg::message(b'Q', &body)).await.unwrap();
    until_ready(stream).await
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
async fn people_reach_postgres_as_the_users_their_roles_allow() {
    if std::env::var("WARP_TEST_POSTGRES").is_err() {
        eprintln!("skipping: WARP_TEST_POSTGRES not set");
        return;
    }
    let Some(bin) = postgres_bin() else {
        eprintln!("skipping: no PostgreSQL installation found; set WARP_TEST_POSTGRES_BIN");
        return;
    };
    let auth = start_auth().await;
    let server = Server::start(bin, &auth);

    let store = auth.service.store();
    let listing = vec![Rule { resources: vec![Kind::Database, Kind::Session], verbs: vec![Verb::List, Verb::Read] }];
    let analyst = Role::new(
        "analyst",
        RoleSpec {
            allow: RoleConditions {
                db_labels: LabelSelector::from([("env", vec!["dev"])]),
                db_users: vec!["reader".into(), "warp-admin".into()],
                db_names: vec!["postgres".into()],
                rules: listing.clone(),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let mut maker = Role::new(
        "maker",
        RoleSpec {
            allow: RoleConditions {
                db_labels: LabelSelector::any(),
                db_names: vec!["*".into()],
                db_roles: vec!["pg_monitor".into()],
                rules: listing,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    maker.spec.options.create_db_user = true;
    let mut dropper = maker.clone();
    dropper.metadata.name = "dropper".into();
    dropper.spec.options.create_db_user = false;
    dropper.spec.options.create_db_user_mode = Some(warp_types::CreateDbUserMode::BestEffortDrop);
    dropper.spec.allow.db_roles = vec!["builder".into()];
    store.create(&analyst).await.unwrap();
    store.create(&maker).await.unwrap();
    store.create(&dropper).await.unwrap();
    for (user, role) in
        [("dana", "analyst"), ("carl", "maker"), ("handmade", "maker"), ("erin", "dropper"), ("olga", "dropper")]
    {
        store.create(&User::new(user, [role])).await.unwrap();
        auth.service.credentials().set_password(user, "a-long-password-1").await.unwrap();
    }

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
    let upstream = DbUpstream::new(
        "orders",
        DatabaseProtocol::Postgres,
        &format!("127.0.0.1:{}", server.port),
        Labels::from([("env".into(), "dev".into())]),
        DbOptions { admin_user: Some("warp-admin".into()), ..DbOptions::default() },
    )
    .unwrap();
    let targets = vec![Target::Db(Arc::new(upstream))];
    assert_eq!(Agent::roles_for(&targets), [SystemRole::Db]);
    let agent = Arc::new(Agent::new(agent_identity.clone(), targets));
    agent.register(&agent_identity.client()).await.unwrap();
    let run_url = proxy_url.clone();
    tokio::spawn(async move { agent.run(&run_url).await });
    for _ in 0..50 {
        if state.tunnels.get("db/orders").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(state.tunnels.get("db/orders").is_some(), "agent never connected");

    let open = |client: &warp_api::Client, db_user: &str, db_name: &str| {
        client
            .http()
            .get(format!("{proxy_url}/db/orders"))
            .header("upgrade", DB_UPGRADE)
            .header("connection", "upgrade")
            .header(DB_USER_HEADER, db_user)
            .header(DB_NAME_HEADER, db_name)
            .send()
    };

    // An allowed user on an allowed database: the server sees `reader`,
    // signed in with a certificate, and every statement is on record.
    let dana = user_client(&auth, &proxy_url, "dana", "a-long-password-1").await;
    let listed = user_client(&auth, &auth.url, "dana", "a-long-password-1").await;
    let databases = listed.list_resources(Kind::Database).await.unwrap();
    assert_eq!(databases.len(), 1);
    assert_eq!(databases[0]["spec"]["protocol"], "postgres");
    assert_eq!(databases[0]["metadata"]["labels"][warp_api::AGENT_LABEL], "db-agent");

    let response = open(&dana, "reader", "postgres").await.unwrap();
    assert_eq!(response.status(), 101, "{}", response.text().await.unwrap_or_default());
    let mut stream = response.upgrade().await.unwrap();
    // As `psql` does: ask for TLS first, and carry on when told no.
    stream.write_all(&[0, 0, 0, 8]).await.unwrap();
    stream.write_all(&pg::SSL_REQUEST.to_be_bytes()).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'N');
    stream.write_all(&pg::startup("reader", "postgres", "test")).await.unwrap();
    until_ready(&mut stream).await.unwrap();
    let who =
        query(&mut stream, "select current_user || ' over ' || version from pg_stat_ssl where pid = pg_backend_pid()")
            .await
            .unwrap();
    assert_eq!(who, ["reader over TLSv1.3"]);
    assert!(query(&mut stream, "create role intruder").await.unwrap_err().contains("permission denied"));
    assert_eq!(query(&mut stream, "select 40 + 2").await.unwrap(), ["42"], "an error does not end the session");

    let sessions = listed.list_resources(Kind::Session).await.unwrap();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0]["spec"]["type"], "db");
    assert_eq!(sessions[0]["spec"]["login"], "reader");
    assert_eq!(sessions[0]["spec"]["target"], "orders");
    let session_id = sessions[0]["metadata"]["name"].as_str().unwrap().to_owned();

    stream.write_all(&pg::message(b'X', &[])).await.unwrap();
    drop(stream);
    let asked = eventually(&auth, "db.query", |e| e.spec.details["query"] == "select 40 + 2").await;
    assert_eq!(asked.spec.user.as_deref(), Some("dana"));
    assert_eq!(asked.spec.service.as_deref(), Some("db-agent"));
    assert_eq!(asked.spec.details["session"], session_id.as_str());
    assert_eq!(asked.spec.details["database"], "orders");
    assert_eq!(asked.spec.details["db_user"], "reader");
    assert_eq!(asked.spec.details["db_name"], "postgres");
    eventually(&auth, "db.query", |e| e.spec.details["query"] == "create role intruder").await;
    eventually(&auth, "db.session.start", |e| e.spec.details["session"] == session_id.as_str()).await;
    let ended = eventually(&auth, "db.session.end", |e| e.spec.details["session"] == session_id.as_str()).await;
    assert_eq!(ended.spec.details["queries"], 3);
    let started = eventually(&auth, "session.start", |e| e.spec.details["session"] == session_id.as_str()).await;
    assert_eq!(started.spec.details["type"], "db");
    eventually(&auth, "session.end", |e| e.spec.details["session"] == session_id.as_str()).await;
    for _ in 0..50 {
        if listed.list_resources(Kind::Session).await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(listed.list_resources(Kind::Session).await.unwrap().is_empty(), "the session record outlived it");

    // The proxy refuses users and databases the roles do not list.
    let refused = open(&dana, "postgres", "postgres").await.unwrap();
    assert_eq!(refused.status(), 403);
    assert!(refused.text().await.unwrap().contains("database user postgres"));
    assert_eq!(open(&dana, "reader", "template1").await.unwrap().status(), 403);
    let denied = eventually(&auth, "access.denied", |e| e.spec.details["db_user"] == "postgres").await;
    assert_eq!(denied.spec.user.as_deref(), Some("dana"));
    let otto = user_client(&auth, &proxy_url, "otto", "otto-password-12").await;
    assert_eq!(open(&otto, "reader", "postgres").await.unwrap().status(), 403);
    assert_eq!(open(&dana, "reader", "postgres").await.unwrap().status(), 101, "still allowed afterwards");

    // What was authorised is what the client gets: a startup message
    // asking for another user is refused by the agent, not passed on.
    let mut stream = open(&dana, "reader", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("postgres", "postgres", "test")).await.unwrap();
    let why = until_ready(&mut stream).await.unwrap_err();
    assert!(why.contains("this connection is for user \"reader\""), "{why}");
    eventually(&auth, "db.session.failed", |e| e.spec.details["db_user"] == "reader").await;

    // `create_db_user`: carl has no database user until he connects, gets
    // exactly the roles his Warp roles name, and loses the login after.
    let carl = user_client(&auth, &proxy_url, "carl", "a-long-password-1").await;
    assert_eq!(open(&carl, "reader", "postgres").await.unwrap().status(), 403, "only under his own name");
    let mut stream = open(&carl, "carl", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("carl", "postgres", "test")).await.unwrap();
    until_ready(&mut stream).await.unwrap();
    let roles = "select current_user || ':' || pg_has_role('pg_monitor', 'member')::text || ':' || rolcanlogin::text \
                 from pg_roles where rolname = current_user";
    assert_eq!(query(&mut stream, roles).await.unwrap(), ["carl:true:true"]);
    stream.write_all(&pg::message(b'X', &[])).await.unwrap();
    drop(stream);
    eventually(&auth, "db.user.created", |e| e.spec.details["db_user"] == "carl").await;
    eventually(&auth, "db.user.disabled", |e| e.spec.details["db_user"] == "carl").await;

    let mut stream = open(&dana, "reader", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("reader", "postgres", "test")).await.unwrap();
    until_ready(&mut stream).await.unwrap();
    let left = "select rolcanlogin::text || ':' || pg_has_role('carl', 'pg_monitor', 'member')::text \
                from pg_roles where rolname = 'carl'";
    assert_eq!(query(&mut stream, left).await.unwrap(), ["false:false"]);
    drop(stream);

    // A database user somebody made by hand is never taken over.
    let handmade = user_client(&auth, &proxy_url, "handmade", "a-long-password-1").await;
    let mut stream = open(&handmade, "handmade", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("handmade", "postgres", "test")).await.unwrap();
    let why = until_ready(&mut stream).await.unwrap_err();
    assert!(why.contains("was not created by warp"), "{why}");
    drop(stream);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut stream = open(&dana, "reader", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("reader", "postgres", "test")).await.unwrap();
    until_ready(&mut stream).await.unwrap();
    let untouched = query(&mut stream, "select rolcanlogin::text from pg_roles where rolname = 'handmade'").await;
    assert_eq!(untouched.unwrap(), ["true"], "and keeps its login when that connection ends");
    drop(stream);

    // Roles an agent that crashed left on a user are gone the next time
    // the user is enabled.
    let mut admin = open(&dana, "warp-admin", "postgres").await.unwrap().upgrade().await.unwrap();
    admin.write_all(&pg::startup("warp-admin", "postgres", "test")).await.unwrap();
    until_ready(&mut admin).await.unwrap();
    query(&mut admin, "grant extra to carl").await.unwrap();
    let member = "select pg_has_role('extra', 'member')::text || ':' || pg_has_role('pg_monitor', 'member')::text";
    let mut first = open(&carl, "carl", "postgres").await.unwrap().upgrade().await.unwrap();
    first.write_all(&pg::startup("carl", "postgres", "test")).await.unwrap();
    until_ready(&mut first).await.unwrap();
    assert_eq!(query(&mut first, member).await.unwrap(), ["false:true"]);

    // A second connection beside the first is fine while the roles are
    // the same, and refused once they differ: the open one would keep
    // what it has.
    let mut second = open(&carl, "carl", "postgres").await.unwrap().upgrade().await.unwrap();
    second.write_all(&pg::startup("carl", "postgres", "test")).await.unwrap();
    until_ready(&mut second).await.unwrap();
    drop(second);
    maker.spec.allow.db_roles = vec!["pg_monitor".into(), "extra".into()];
    store.update(&maker).await.unwrap();
    // The proxy reads roles again within its cache's ten seconds.
    let mut why = String::new();
    for _ in 0..200 {
        let mut second = open(&carl, "carl", "postgres").await.unwrap().upgrade().await.unwrap();
        second.write_all(&pg::startup("carl", "postgres", "test")).await.unwrap();
        match until_ready(&mut second).await {
            Ok(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(refused) => {
                why = refused;
                break;
            }
        }
    }
    assert!(why.contains("close them all and connect again"), "{why:?}");
    eventually(&auth, "db.user.create.failed", |e| e.spec.details["db_user"] == "carl").await;
    assert_eq!(query(&mut first, member).await.unwrap(), ["false:true"], "the open connection is as it was");
    first.write_all(&pg::message(b'X', &[])).await.unwrap();
    drop(first);
    let mut both = String::new();
    for _ in 0..50 {
        let mut again = open(&carl, "carl", "postgres").await.unwrap().upgrade().await.unwrap();
        again.write_all(&pg::startup("carl", "postgres", "test")).await.unwrap();
        if until_ready(&mut again).await.is_ok() {
            both = query(&mut again, member).await.unwrap().remove(0);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(both, "true:true", "with every connection closed the new roles apply");

    // `best_effort_drop`: the user is gone after the last connection,
    // unless it owns something; then it stays, without login or roles.
    let erin = user_client(&auth, &proxy_url, "erin", "a-long-password-1").await;
    let mut stream = open(&erin, "erin", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("erin", "postgres", "test")).await.unwrap();
    until_ready(&mut stream).await.unwrap();
    stream.write_all(&pg::message(b'X', &[])).await.unwrap();
    drop(stream);
    eventually(&auth, "db.user.deleted", |e| e.spec.details["db_user"] == "erin").await;
    let olga = user_client(&auth, &proxy_url, "olga", "a-long-password-1").await;
    let mut stream = open(&olga, "olga", "postgres").await.unwrap().upgrade().await.unwrap();
    stream.write_all(&pg::startup("olga", "postgres", "test")).await.unwrap();
    until_ready(&mut stream).await.unwrap();
    query(&mut stream, "create table owned_by_olga ()").await.unwrap();
    stream.write_all(&pg::message(b'X', &[])).await.unwrap();
    drop(stream);
    eventually(&auth, "db.user.disabled", |e| e.spec.details["db_user"] == "olga").await;
    let left = "select string_agg(rolname || ':' || rolcanlogin::text || ':' || pg_has_role(rolname, 'builder', 'member')::text, ',' order by rolname) \
                from pg_roles where rolname in ('erin', 'olga')";
    assert_eq!(query(&mut admin, left).await.unwrap(), ["olga:false:false"]);
    drop(admin);

    // Certificates for database users go to the agent that serves the
    // database and to nobody else.
    let ask = |database: &str| DbCertRequest {
        database: database.into(),
        db_user: "postgres".into(),
        public_key: Key::generate().public().to_base64(),
    };
    assert!(agent_identity.client().db_cert(&ask("orders")).await.is_ok());
    assert!(agent_identity.client().db_cert(&ask("missing")).await.is_err());
    assert!(listed.db_cert(&ask("orders")).await.is_err(), "a person gets none");
    let token = join_token(&auth, &[SystemRole::Db]).await;
    let other =
        ServiceIdentity::join(&auth.url, &trust, &token, vec![SystemRole::Db], "other-agent", vec![]).await.unwrap();
    let other = Renewable::new(other, None).unwrap();
    let refused = other.client().db_cert(&ask("orders")).await.unwrap_err();
    assert!(refused.to_string().contains("not registered by other-agent"), "{refused}");
    let token = join_token(&auth, &[SystemRole::App]).await;
    let app =
        ServiceIdentity::join(&auth.url, &trust, &token, vec![SystemRole::App], "app-agent", vec![]).await.unwrap();
    assert!(Renewable::new(app, None).unwrap().client().db_cert(&ask("orders")).await.is_err());
}
