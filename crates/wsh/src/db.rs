//! Databases: `wsh db connect` runs the database's own client against a
//! listener on this machine, and every connection to that listener goes
//! to the proxy with the certificate from `wsh login`. The proxy decides
//! whether the roles allow the database user and the database asked for.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use warp_api::pg::{self, First};
use warp_api::{Client, DB_NAME_HEADER, DB_UPGRADE, DB_USER_HEADER};
use warp_types::{DatabaseProtocol, Kind};

use crate::profile::{Profile, home};

/// What `wsh db login` remembers for a database, so later commands need
/// no flags.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Defaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    db_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    db_name: Option<String>,
}

impl Defaults {
    fn path(database: &str) -> Result<std::path::PathBuf> {
        warp_types::metadata::validate_name(database).with_context(|| format!("database name {database:?}"))?;
        Ok(home()?.join("db").join(format!("{database}.json")))
    }

    fn load(database: &str) -> Result<Self> {
        match std::fs::read_to_string(Self::path(database)?) {
            Ok(text) => Ok(serde_json::from_str(&text).unwrap_or_default()),
            Err(_) => Ok(Self::default()),
        }
    }

    fn save(&self, database: &str) -> Result<()> {
        let path = Self::path(database)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
        std::fs::write(&path, serde_json::to_string_pretty(self)?).with_context(|| format!("write {}", path.display()))
    }
}

/// Where a connection goes: flags first, then what `login` remembered,
/// then the person's own name and the database named after the user.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    db_user: String,
    db_name: String,
}

impl Route {
    fn resolve(defaults: &Defaults, username: &str, db_user: Option<&str>, db_name: Option<&str>) -> Self {
        let db_user =
            db_user.map(str::to_owned).or_else(|| defaults.db_user.clone()).unwrap_or_else(|| username.to_owned());
        let db_name =
            db_name.map(str::to_owned).or_else(|| defaults.db_name.clone()).unwrap_or_else(|| db_user.clone());
        Self { db_user, db_name }
    }
}

async fn find(profile: &Profile, key: &str, cluster: Option<&str>, database: &str) -> Result<serde_json::Value> {
    let databases = profile.client_for(key, cluster).await?.list_resources(Kind::Database).await?;
    databases
        .into_iter()
        .find(|d| d["metadata"]["name"] == database)
        .with_context(|| format!("no database named {database:?}; `wsh db ls` lists them"))
}

pub async fn login(
    proxy: Option<&str>,
    cluster: Option<&str>,
    database: &str,
    db_user: Option<&str>,
    db_name: Option<&str>,
) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    find(&profile, &key, cluster, database).await?;
    let mut defaults = Defaults::load(database)?;
    if let Some(user) = db_user {
        defaults.db_user = Some(user.to_owned());
    }
    if let Some(name) = db_name {
        defaults.db_name = Some(name.to_owned());
    }
    defaults.save(database)?;
    let route = Route::resolve(&defaults, &profile.username, None, None);
    println!("database {database}: user {}, database {}", route.db_user, route.db_name);
    println!("connect with `wsh db connect {database}`, or keep a local port open with `wsh db proxy {database}`");
    Ok(())
}

pub fn logout(database: &str) -> Result<()> {
    let path = Defaults::path(database)?;
    match std::fs::remove_file(&path) {
        Ok(()) => println!("forgot database {database}"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("nothing remembered for database {database}");
        }
        Err(err) => return Err(err).with_context(|| format!("remove {}", path.display())),
    }
    Ok(())
}

/// The protocol a listed database speaks.
fn protocol_of(found: &serde_json::Value) -> Result<DatabaseProtocol> {
    found["spec"]["protocol"].as_str().unwrap_or("postgres").parse().map_err(|e: String| anyhow::anyhow!(e))
}

/// `wsh db connect`: the database's own client against a listener that
/// lives as long as it does.
pub async fn connect(
    proxy: Option<&str>,
    cluster: Option<&str>,
    database: &str,
    db_user: Option<&str>,
    db_name: Option<&str>,
    args: &[String],
) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let found = find(&profile, &key, cluster, database).await?;
    let protocol = protocol_of(&found)?;
    let defaults = Defaults::load(database)?;
    let route = Route::resolve(&defaults, &profile.username, db_user, db_name);
    let mut command = match protocol {
        DatabaseProtocol::Postgres => {
            let mut psql = tokio::process::Command::new("psql");
            psql.arg(format!("--username={}", route.db_user))
                .arg(format!("--dbname={}", route.db_name))
                // The listener is loopback and already inside the proxy's TLS.
                .env("PGSSLMODE", "disable")
                .env("PGGSSENCMODE", "disable");
            psql
        }
        DatabaseProtocol::Clickhouse => {
            let mut clickhouse = tokio::process::Command::new("clickhouse");
            clickhouse.arg("client").arg(format!("--user={}", route.db_user));
            // Only a database that was asked for: the user's default otherwise.
            if let Some(name) = db_name.map(str::to_owned).or(defaults.db_name) {
                clickhouse.arg(format!("--database={name}"));
            }
            clickhouse
        }
        DatabaseProtocol::ClickhouseHttp => {
            bail!(
                "{database} is ClickHouse over HTTP, which has no client to run; `wsh db proxy {database}` opens a port for curl or a driver"
            )
        }
    };
    let client = profile.proxy_client_for(&key, cluster).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await.context("listen on loopback")?;
    let port = listener.local_addr()?.port();
    let local = tokio::spawn(serve(listener, client, database.to_owned(), Some(route.clone()), protocol));
    let program = command.as_std().get_program().to_string_lossy().into_owned();
    let status = command
        .arg("--host=127.0.0.1")
        .arg(format!("--port={port}"))
        .args(args)
        .status()
        .await
        .with_context(|| format!("run {program}; without it, `wsh db proxy` opens a port for any other client"))?;
    local.abort();
    std::process::exit(status.code().unwrap_or(1));
}

/// `wsh db proxy`: a local port for any client, until interrupted.
pub async fn proxy(
    proxy: Option<&str>,
    cluster: Option<&str>,
    database: &str,
    port: u16,
    db_user: Option<&str>,
    db_name: Option<&str>,
) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let protocol = protocol_of(&find(&profile, &key, cluster, database).await?)?;
    let route = Route::resolve(&Defaults::load(database)?, &profile.username, db_user, db_name);
    let client = profile.proxy_client_for(&key, cluster).await?;
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .with_context(|| format!("listen on 127.0.0.1:{port}"))?;
    let port = listener.local_addr()?.port();
    println!(
        "database {database} on 127.0.0.1:{port} until interrupted; connections are yours, as whichever user your roles allow"
    );
    match protocol {
        DatabaseProtocol::Postgres => println!(
            "  psql \"host=127.0.0.1 port={port} user={} dbname={} sslmode=disable\"",
            route.db_user, route.db_name
        ),
        DatabaseProtocol::Clickhouse => {
            println!("  clickhouse client --host 127.0.0.1 --port {port} --user {}", route.db_user);
        }
        DatabaseProtocol::ClickhouseHttp => {
            println!("  curl 'http://127.0.0.1:{port}/' --data-binary 'SELECT currentUser()'   # as {}", route.db_user);
        }
    }
    tokio::select! {
        result = serve(listener, client, database.to_owned(), Some(route), protocol) => result,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

/// Accepts local connections and carries each to the proxy.
async fn serve(
    listener: TcpListener,
    client: Client,
    database: String,
    fallback: Option<Route>,
    protocol: DatabaseProtocol,
) -> Result<()> {
    // A cancel request names no user; it follows the connection before it.
    let last = Arc::new(Mutex::new(fallback));
    loop {
        let (stream, _) = listener.accept().await.context("accept")?;
        let _ = stream.set_nodelay(true);
        let (client, database, last) = (client.clone(), database.clone(), last.clone());
        tokio::spawn(async move {
            let carried = match protocol {
                DatabaseProtocol::Postgres => carry(stream, &client, &database, &last).await,
                DatabaseProtocol::Clickhouse | DatabaseProtocol::ClickhouseHttp => {
                    let route = last.lock().expect("route lock").clone();
                    carry_as(stream, &client, &database, route, protocol).await
                }
            };
            if let Err(err) = carried {
                eprintln!("wsh db: {err:#}");
            }
        });
    }
}

/// One connection of a protocol that is carried as it is, as the user
/// `wsh` was told: what the client itself says about who it is, is not
/// read here. A refusal is an HTTP answer where the client speaks HTTP.
async fn carry_as(
    mut local: TcpStream,
    client: &Client,
    database: &str,
    route: Option<Route>,
    protocol: DatabaseProtocol,
) -> Result<()> {
    let route = route.context("no database user to connect as")?;
    let response = client
        .http()
        .get(format!("{}/db/{database}", client.base_url()))
        .header("upgrade", DB_UPGRADE)
        .header("connection", "upgrade")
        .header(DB_USER_HEADER, &route.db_user)
        .send()
        .await;
    let refusal = match response {
        Ok(response) if response.status() == http::StatusCode::SWITCHING_PROTOCOLS => {
            let mut upgraded = response.upgrade().await.context("upgrade")?;
            return match tokio::io::copy_bidirectional(&mut local, &mut upgraded).await {
                Ok(_) => Ok(()),
                // A killed session is closed without a TLS close_notify.
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
                Err(err) => Err(err.into()),
            };
        }
        Ok(response) => {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            let reason = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_owned))
                .unwrap_or(body);
            (status, reason)
        }
        Err(err) => (http::StatusCode::BAD_GATEWAY, format!("cannot reach the proxy: {err}")),
    };
    let (status, reason) = refusal;
    if protocol == DatabaseProtocol::ClickhouseHttp {
        let body = format!("warp: {reason}\n");
        let head = format!(
            "HTTP/1.1 {} {}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Error"),
            body.len()
        );
        let _ = local.write_all(format!("{head}{body}").as_bytes()).await;
    }
    bail!("proxy refused database {database}: {status} {reason}")
}

/// One connection: read who the client wants to be, ask the proxy for
/// that, then copy bytes both ways.
async fn carry(mut local: TcpStream, client: &Client, database: &str, last: &Mutex<Option<Route>>) -> Result<()> {
    let first = pg::read_first(&mut local).await.context("read the client's startup message")?;
    let (route, raw) = match first {
        First::Startup(startup) => {
            let route = Route { db_user: startup.user, db_name: startup.database };
            *last.lock().expect("route lock") = Some(route.clone());
            (route, startup.raw)
        }
        First::Cancel(raw) => {
            let Some(route) = last.lock().expect("route lock").clone() else { return Ok(()) };
            (route, raw)
        }
    };
    let response = client
        .http()
        .get(format!("{}/db/{database}", client.base_url()))
        .header("upgrade", DB_UPGRADE)
        .header("connection", "upgrade")
        .header(DB_USER_HEADER, &route.db_user)
        .header(DB_NAME_HEADER, &route.db_name)
        .send()
        .await;
    let response = match response {
        Ok(response) if response.status() == http::StatusCode::SWITCHING_PROTOCOLS => response,
        Ok(response) => {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            let reason = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_owned))
                .unwrap_or(body);
            let code = if status == http::StatusCode::FORBIDDEN { pg::AUTH_FAILED } else { pg::CONNECTION_FAILED };
            let _ = local.write_all(&pg::error_response(code, &format!("warp: {reason}"))).await;
            bail!("proxy refused database {database}: {status} {reason}");
        }
        Err(err) => {
            let refusal = pg::error_response(pg::CONNECTION_FAILED, &format!("warp: cannot reach the proxy: {err}"));
            let _ = local.write_all(&refusal).await;
            return Err(err).context("reach the proxy");
        }
    };
    let mut upgraded = response.upgrade().await.context("upgrade")?;
    upgraded.write_all(&raw).await?;
    match tokio::io::copy_bidirectional(&mut local, &mut upgraded).await {
        Ok(_) => Ok(()),
        // A killed session is closed without a TLS close_notify.
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_prefer_flags_then_login_then_the_person() {
        let none = Defaults::default();
        assert_eq!(
            Route::resolve(&none, "alice", None, None),
            Route { db_user: "alice".into(), db_name: "alice".into() }
        );
        let remembered = Defaults { db_user: Some("reader".into()), db_name: Some("orders".into()) };
        assert_eq!(
            Route::resolve(&remembered, "alice", None, None),
            Route { db_user: "reader".into(), db_name: "orders".into() }
        );
        assert_eq!(
            Route::resolve(&remembered, "alice", Some("writer"), None),
            Route { db_user: "writer".into(), db_name: "orders".into() }
        );
        assert_eq!(
            Route::resolve(&none, "alice", Some("writer"), None),
            Route { db_user: "writer".into(), db_name: "writer".into() }
        );
        assert!(Defaults::path("../etc").is_err());
    }
}
