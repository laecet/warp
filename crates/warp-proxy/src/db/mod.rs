//! Databases behind an agent. The proxy has already decided that the
//! person may be this database user on this database; the agent speaks the
//! database's wire protocol to the client, signs in to the real database
//! with a certificate issued for that one user, and reports every
//! statement on the way through.

pub mod clickhouse;
pub mod postgres;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use http::header::{CONNECTION, UPGRADE};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use warp_api::{DB_NAME_HEADER, DB_UPGRADE, DB_USER_HEADER, DbCertRequest};
use warp_types::{CreateDbUserMode, Database, DatabaseProtocol, DatabaseSpec, Event, Labels, Metadata};

use crate::ProxyError;
use crate::apps::USER_HEADER;
use crate::identity::Renewable;

/// The session the proxy opened for the connection, for the audit log.
pub const SESSION_HEADER: &str = "warp-session";
/// Set when the database user is to be created first, with these roles.
pub const DB_CREATE_HEADER: &str = "warp-db-create";
pub const DB_ROLES_HEADER: &str = "warp-db-roles";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Statements longer than this are cut in the audit log, not on the wire.
const MAX_AUDITED_QUERY: usize = 4096;

/// How the agent verifies and signs in to a database.
#[derive(Clone, Debug, Default)]
pub struct DbOptions {
    /// A user allowed to create roles, for `create_db_user`.
    pub admin_user: Option<String>,
    /// The database the admin user connects to; the one the person asked
    /// for when unset.
    pub admin_database: Option<String>,
    /// Extra CA certificates (PEM) the database's certificate may come
    /// from, beside the cluster's own database CA: a cloud provider's.
    pub ca_pem: Option<String>,
    /// Accept any certificate from the database.
    pub insecure: bool,
}

#[derive(Debug)]
pub struct DbUpstream {
    name: String,
    protocol: DatabaseProtocol,
    uri: String,
    host: String,
    port: u16,
    labels: Labels,
    options: DbOptions,
    /// Created users and how many connections each has open here.
    in_use: Mutex<HashMap<String, usize>>,
}

/// What became of a created user once their last connection closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retired {
    /// No login and no roles, until the next connection.
    Disabled,
    Deleted,
    /// Connected from elsewhere still, or not a user Warp created.
    Left,
}

/// What the proxy authorised for one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbSession {
    pub id: String,
    pub user: String,
    pub db_user: String,
    pub db_name: String,
    pub create_user: CreateDbUserMode,
    pub roles: Vec<String>,
}

impl DbUpstream {
    pub fn new(
        name: &str,
        protocol: DatabaseProtocol,
        uri: &str,
        labels: Labels,
        options: DbOptions,
    ) -> Result<Self, ProxyError> {
        warp_types::metadata::validate_name(name).map_err(|e| ProxyError::Config(format!("database {name:?}: {e}")))?;
        let spec = DatabaseSpec { protocol, uri: uri.to_owned(), admin_user: options.admin_user.clone() };
        spec.validate().map_err(|e| ProxyError::Config(format!("database {name}: {e}")))?;
        let (host, port) = spec.host_port().map_err(|e| ProxyError::Config(format!("database {name}: {e}")))?;
        Ok(Self {
            name: name.to_owned(),
            protocol,
            uri: uri.to_owned(),
            host,
            port,
            labels,
            options,
            in_use: Mutex::new(HashMap::new()),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn resource(&self) -> Database {
        Database {
            metadata: Metadata::new(&self.name).with_labels(self.labels.clone()),
            spec: DatabaseSpec {
                protocol: self.protocol,
                uri: self.uri.clone(),
                admin_user: self.options.admin_user.clone(),
            },
        }
    }

    pub(crate) fn admin_database(&self) -> Option<&str> {
        self.options.admin_database.as_deref()
    }

    pub(crate) fn admin_user(&self) -> Option<&str> {
        self.options.admin_user.as_deref()
    }

    /// Opens a TCP connection to the database.
    pub(crate) async fn dial(&self) -> Result<TcpStream, ProxyError> {
        let addr = (self.host.as_str(), self.port);
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(err)) => Err(ProxyError::Upstream(format!("connect to {}: {err}", self.uri))),
            Err(_) => Err(ProxyError::Upstream(format!("connect to {}: timed out", self.uri))),
        }
    }

    /// TLS that proves to the database that the connection is `db_user`:
    /// a fresh key and a certificate from the auth service, good for a few
    /// minutes. The database is verified against the cluster's database CA
    /// and any CA configured beside it.
    pub(crate) async fn tls(
        &self,
        identity: &Renewable,
        db_user: &str,
    ) -> Result<(tokio_rustls::TlsConnector, ServerName<'static>), ProxyError> {
        let key = warp_ca::Key::generate();
        let certs = identity
            .client()
            .db_cert(&DbCertRequest {
                database: self.name.clone(),
                db_user: db_user.to_owned(),
                public_key: key.public().to_base64(),
            })
            .await?;
        let tls_err = |e: &dyn std::fmt::Display| ProxyError::Config(format!("database tls: {e}"));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err(&e))?;
        let builder = if self.options.insecure {
            builder.dangerous().with_custom_certificate_verifier(warp_api::client::accept_any_server(provider))
        } else {
            let mut roots = rustls::RootCertStore::empty();
            let extra = self.options.ca_pem.as_deref().unwrap_or_default();
            for pem in [certs.db_ca_pem.as_str(), extra] {
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    roots.add(cert.map_err(|e| tls_err(&e))?).map_err(|e| tls_err(&e))?;
                }
            }
            builder.with_root_certificates(roots)
        };
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(certs.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| tls_err(&e))?;
        let key_pem = key.pkcs8_pem().map_err(|e| tls_err(&e))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| tls_err(&e))?;
        let config = builder.with_client_auth_cert(chain, key).map_err(|e| tls_err(&e))?;
        let name = ServerName::try_from(self.host.clone()).map_err(|e| tls_err(&e))?;
        Ok((tokio_rustls::TlsConnector::from(Arc::new(config)), name))
    }

    /// Counts a connection of a created user; the last one to close
    /// disables the user again.
    fn hold(&self, db_user: &str) {
        *self.in_use.lock().expect("in-use lock").entry(db_user.to_owned()).or_default() += 1;
    }

    /// Whether that was the user's last connection through this agent.
    fn release(&self, db_user: &str) -> bool {
        let mut in_use = self.in_use.lock().expect("in-use lock");
        match in_use.get_mut(db_user) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            _ => {
                in_use.remove(db_user);
                true
            }
        }
    }

    /// Serves one connection the proxy handed over, start to end.
    async fn serve<S>(self: Arc<Self>, client: S, session: DbSession, identity: Arc<Renewable>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let audit = Auditor::start(&identity, &self, &session);
        let created = session.create_user.creates();
        if created {
            self.hold(&session.db_user);
        }
        let outcome = match self.protocol {
            DatabaseProtocol::Postgres => postgres::serve(&self, client, &session, &identity, &audit).await,
            DatabaseProtocol::Clickhouse => clickhouse::native(&self, client, &session, &identity, &audit).await,
            DatabaseProtocol::ClickhouseHttp => clickhouse::http(&self, client, &session, &identity, &audit).await,
        };
        if let Err(err) = &outcome {
            tracing::info!(database = %self.name, user = %session.user, db_user = %session.db_user, error = %err, "database connection ended");
        }
        if created && self.release(&session.db_user) {
            let retired = match self.protocol {
                DatabaseProtocol::Postgres => postgres::retire(&self, &identity, &session).await,
                DatabaseProtocol::Clickhouse | DatabaseProtocol::ClickhouseHttp => Ok(Retired::Left),
            };
            match retired {
                Ok(Retired::Disabled) => audit.record(Event::new("db.user.disabled")),
                Ok(Retired::Deleted) => audit.record(Event::new("db.user.deleted")),
                Ok(Retired::Left) => {}
                Err(err) => {
                    tracing::warn!(database = %self.name, db_user = %session.db_user, error = %err, "could not retire the database user");
                    audit.record(Event::new("db.user.cleanup.failed").detail("error", err.to_string()));
                }
            }
        }
        audit.finish().await;
    }
}

/// Answers a database upgrade from the proxy: from here on the stream
/// carries the database's protocol, served by [`DbUpstream::serve`].
pub(crate) fn splice(
    db: &Arc<DbUpstream>,
    identity: &Arc<Renewable>,
    req: &mut Request<Incoming>,
) -> Result<Response<Body>, ProxyError> {
    if req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) != Some(DB_UPGRADE) {
        return Err(ProxyError::Upstream(format!("expected Upgrade: {DB_UPGRADE}")));
    }
    let header = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    let session = DbSession {
        id: header(SESSION_HEADER),
        user: header(USER_HEADER.as_str()),
        db_user: header(DB_USER_HEADER),
        db_name: header(DB_NAME_HEADER),
        create_user: match header(DB_CREATE_HEADER).as_str() {
            // `true` is what proxies sent before there were modes.
            "true" | "keep" => CreateDbUserMode::Keep,
            "best_effort_drop" => CreateDbUserMode::BestEffortDrop,
            _ => CreateDbUserMode::Off,
        },
        roles: header(DB_ROLES_HEADER).split(',').filter(|r| !r.is_empty()).map(str::to_owned).collect(),
    };
    if session.db_user.is_empty() || (session.db_name.is_empty() && db.protocol.names_databases()) {
        return Err(ProxyError::Upstream(format!("{DB_USER_HEADER} and {DB_NAME_HEADER} headers are required")));
    }
    let on_upgrade = hyper::upgrade::on(req);
    let (db, identity) = (db.clone(), identity.clone());
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => db.serve(TokioIo::new(upgraded), session, identity).await,
            Err(err) => tracing::warn!(error = %err, "database upgrade failed"),
        }
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, DB_UPGRADE)
        .header(CONNECTION, "upgrade")
        .body(Body::empty())
        .expect("static response"))
}

/// Reports a connection's events in order, without making a statement
/// wait for the audit log unless the log falls far behind.
#[derive(Debug)]
pub(crate) struct Auditor {
    tx: mpsc::Sender<Event>,
    task: tokio::task::JoinHandle<()>,
    user: String,
    base: serde_json::Map<String, serde_json::Value>,
}

impl Auditor {
    fn start(identity: &Arc<Renewable>, db: &DbUpstream, session: &DbSession) -> Self {
        let (tx, mut rx) = mpsc::channel::<Event>(1024);
        let identity = identity.clone();
        let task = tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                if let Err(err) = identity.client().record_event(&event).await {
                    tracing::warn!(error = %err, event = %event.spec.event_type, "could not record audit event");
                }
            }
        });
        let mut base = serde_json::Map::new();
        for (key, value) in [
            ("session", session.id.as_str()),
            ("database", db.name.as_str()),
            ("protocol", db.protocol.as_str()),
            ("db_user", session.db_user.as_str()),
            ("db_name", session.db_name.as_str()),
        ] {
            base.insert(key.to_owned(), value.into());
        }
        Self { tx, task, user: session.user.clone(), base }
    }

    /// Queues `event` with the connection's details added.
    pub(crate) fn record(&self, mut event: Event) {
        event.spec.user = Some(self.user.clone());
        for (key, value) in &self.base {
            event.spec.details.entry(key.clone()).or_insert_with(|| value.clone());
        }
        let tx = self.tx.clone();
        if let Err(mpsc::error::TrySendError::Full(event)) = tx.try_send(event) {
            // Far behind: later events wait their turn behind this one.
            tokio::spawn(async move {
                let _ = tx.send(event).await;
            });
        }
    }

    /// One statement, cut to what an event may carry; `cut` says it was
    /// already longer than what was read of it.
    pub(crate) fn query(&self, query: &str, cut: bool) {
        let mut end = query.len().min(MAX_AUDITED_QUERY);
        while !query.is_char_boundary(end) {
            end -= 1;
        }
        let mut event = Event::new("db.query").detail("query", &query[..end]);
        if cut || end < query.len() {
            event = event.detail("truncated", true);
        }
        self.record(event);
    }

    /// Waits until everything queued has been reported.
    async fn finish(self) {
        drop(self.tx);
        let _ = self.task.await;
    }
}
