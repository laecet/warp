//! The agent: runs next to private targets, joins the cluster, announces
//! what it serves, and keeps a tunnel open to every proxy.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use chrono::Utc;
use http::header::{CONNECTION, UPGRADE};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::sync::Notify;
use warp_api::client::Trust;
use warp_api::types::ANNOUNCE_LIMIT;
use warp_api::{Client, ClientError};
use warp_types::{Kind, Labels, Metadata, Server, ServerSpec, SystemRole};

use crate::ProxyError;
use crate::apps::{AppCaller, AppUpstream, JWT_HEADER, ROLES_HEADER, USER_HEADER};
use crate::db::DbUpstream;
use crate::identity::Renewable;
use crate::kube::KubeUpstream;
use crate::server::SSH_UPGRADE;
use crate::tunnel::{Dialed, TARGET_HEADER};

const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// How often an agent announces its targets again, and how long an
/// announcement outlives the agent that stops renewing it: a target whose
/// agent is gone leaves the listings, and its name is free to serve again.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
pub const HEARTBEAT_TTL: Duration = Duration::from_secs(90);
/// While some proxy has no tunnel yet, how soon the agent dials again.
const MESH_RETRY: Duration = Duration::from_secs(1);
/// How often an agent holding every proxy dials once more, to learn of a
/// proxy that joined since.
pub const MESH_PROBE: Duration = HEARTBEAT_INTERVAL;
/// A lone proxy: dial again only once its tunnel closes.
const LONE_PROXY_WAIT: Duration = Duration::from_hours(24);

/// The proxies an agent holds tunnels to, and every proxy it last heard of.
#[derive(Debug, Default)]
struct Mesh {
    held: HashSet<String>,
    proxies: Vec<String>,
}

impl Mesh {
    fn held(&self) -> Vec<String> {
        let mut held: Vec<String> = self.held.iter().filter(|p| !p.is_empty()).cloned().collect();
        held.sort();
        held
    }

    /// `name` is empty for a proxy without siblings.
    fn attach(&mut self, name: &str, proxies: Vec<String>) {
        self.held.insert(name.to_owned());
        self.proxies = proxies;
    }

    fn detach(&mut self, name: &str) {
        self.held.remove(name);
    }

    fn next_dial(&self) -> Duration {
        if self.held.is_empty() {
            RECONNECT_MIN
        } else if self.held.contains("") {
            LONE_PROXY_WAIT
        } else if self.proxies.iter().any(|p| !self.held.contains(p)) {
            MESH_RETRY
        } else {
            MESH_PROBE
        }
    }
}

#[derive(Debug)]
pub enum Target {
    Kube(KubeUpstream),
    App(AppUpstream),
    Db(Arc<DbUpstream>),
    /// An SSH server listening at `addr`, announced under this agent's own
    /// hostname.
    Ssh {
        name: String,
        addr: String,
        labels: Labels,
    },
}

impl Target {
    pub fn key(&self) -> String {
        match self {
            Target::Kube(k) => format!("kube/{}", k.name()),
            Target::App(a) => format!("app/{}", a.name()),
            Target::Db(d) => format!("db/{}", d.name()),
            Target::Ssh { name, .. } => format!("ssh/{name}"),
        }
    }

    pub fn role(&self) -> SystemRole {
        match self {
            Target::Kube(_) => SystemRole::Kube,
            Target::App(_) => SystemRole::App,
            Target::Db(_) => SystemRole::Db,
            Target::Ssh { .. } => SystemRole::Server,
        }
    }
}

#[derive(Debug)]
pub struct Agent {
    identity: Arc<Renewable>,
    targets: HashMap<String, Arc<Target>>,
}

impl Agent {
    pub fn new(identity: Arc<Renewable>, targets: Vec<Target>) -> Self {
        Self { identity, targets: targets.into_iter().map(|t| (t.key(), Arc::new(t))).collect() }
    }

    /// Roles an agent serving `targets` must join with.
    pub fn roles_for(targets: &[Target]) -> Vec<SystemRole> {
        let mut roles: Vec<SystemRole> = targets.iter().map(Target::role).collect();
        roles.sort();
        roles.dedup();
        roles
    }

    pub fn targets(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.targets.keys().cloned().collect();
        keys.sort();
        keys
    }

    /// Announces every target to the auth service, for `HEARTBEAT_TTL`:
    /// together, a few hundred to a request, so an agent in front of many
    /// databases renews them all well within a beat. What the auth service
    /// refuses does not hold back the rest.
    pub async fn register(&self, client: &Client) -> Result<(), ProxyError> {
        let resources = self.announcements()?;
        let mut refused = Vec::new();
        for batch in resources.chunks(ANNOUNCE_LIMIT) {
            let values: Vec<serde_json::Value> = batch.iter().map(|(_, value)| value.clone()).collect();
            match client.announce(&values).await {
                Ok(reply) => refused.extend(reply.refused),
                // An auth service from before announcements came in one request.
                Err(ClientError::Api { status: StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED, .. }) => {
                    for (kind, value) in batch {
                        client.apply_resource(*kind, value).await?;
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
        match refused.first() {
            None => Ok(()),
            Some(first) => Err(ProxyError::Config(format!(
                "{} of {} targets refused, {}: {}",
                refused.len(),
                resources.len(),
                first.name,
                first.error
            ))),
        }
    }

    fn announcements(&self) -> Result<Vec<(Kind, serde_json::Value)>, ProxyError> {
        let me = self.identity.identity().hostname.clone();
        let expires = Some(Utc::now() + chrono::TimeDelta::from_std(HEARTBEAT_TTL).expect("a short, static ttl"));
        let mut resources = Vec::with_capacity(self.targets.len());
        for target in self.targets.values() {
            let (kind, value) = match target.as_ref() {
                Target::Kube(k) => {
                    let mut resource = k.resource();
                    resource.metadata.labels.insert(crate::server::AGENT_LABEL.into(), me.clone());
                    resource.metadata.expires = expires;
                    (Kind::KubeCluster, serde_json::to_value(resource))
                }
                Target::App(a) => {
                    let mut resource = a.resource();
                    resource.metadata.labels.insert(crate::server::AGENT_LABEL.into(), me.clone());
                    resource.metadata.expires = expires;
                    (Kind::App, serde_json::to_value(resource))
                }
                Target::Db(d) => {
                    let mut resource = d.resource();
                    resource.metadata.labels.insert(crate::server::AGENT_LABEL.into(), me.clone());
                    resource.metadata.expires = expires;
                    (Kind::Database, serde_json::to_value(resource))
                }
                Target::Ssh { name, labels, .. } => {
                    let mut metadata = Metadata::new(name).with_labels(labels.clone());
                    metadata.expires = expires;
                    let server = Server { metadata, spec: ServerSpec { hostname: name.clone(), version: None } };
                    (Kind::Server, serde_json::to_value(server))
                }
            };
            resources.push((kind, value.map_err(|e| ProxyError::Config(e.to_string()))?));
        }
        Ok(resources)
    }

    /// Announces the targets now and again every `HEARTBEAT_INTERVAL`, well
    /// before the previous announcement expires. A refused announcement, such
    /// as a name another agent still renews, is retried at the next beat
    /// instead of stopping the agent: that claim lapses when its agent does.
    pub async fn heartbeat(self: Arc<Self>) {
        let mut announced = false;
        loop {
            match self.register(&self.identity.client()).await {
                Ok(()) if announced => {}
                Ok(()) => {
                    tracing::info!(targets = ?self.targets(), "targets announced");
                    announced = true;
                }
                Err(err) => {
                    announced = false;
                    tracing::warn!(error = %err, retry_in = ?HEARTBEAT_INTERVAL, "announcing targets failed");
                }
            }
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
        }
    }

    /// Keeps a tunnel open to every proxy behind `proxy_url`. Each dial
    /// lands wherever the load balancer sends it; the answer names that
    /// proxy and all of its siblings, so the agent dials again until it
    /// holds one tunnel to each, then once every [`MESH_PROBE`] to notice
    /// new ones. A proxy without siblings names nobody and gets one tunnel.
    pub async fn run(self: Arc<Self>, proxy_url: &str) {
        let mesh = Arc::new(Mutex::new(Mesh::default()));
        let changed = Arc::new(Notify::new());
        let mut backoff = RECONNECT_MIN;
        loop {
            let held = mesh.lock().expect("mesh lock").held();
            let wait = match self.dial(proxy_url, &held).await {
                Ok(Dialed::Tunnel { io, proxy, proxies }) => {
                    backoff = RECONNECT_MIN;
                    let name = proxy.unwrap_or_default();
                    mesh.lock().expect("mesh lock").attach(&name, proxies);
                    tracing::info!(proxy = %name, url = %proxy_url, targets = ?self.targets(), "tunnel established");
                    let (agent, mesh, changed) = (self.clone(), mesh.clone(), changed.clone());
                    tokio::spawn(async move {
                        match agent.serve(io).await {
                            Ok(()) => tracing::info!(proxy = %name, "tunnel closed by the proxy; reconnecting"),
                            Err(err) => tracing::warn!(proxy = %name, error = %err, "tunnel failed"),
                        }
                        mesh.lock().expect("mesh lock").detach(&name);
                        changed.notify_one();
                    });
                    None
                }
                Ok(Dialed::Held { proxies }) => {
                    mesh.lock().expect("mesh lock").proxies = proxies;
                    None
                }
                Err(err) => {
                    tracing::warn!(error = %err, retry_in = ?backoff, "tunnel failed");
                    let wait = backoff;
                    backoff = (backoff * 2).min(RECONNECT_MAX);
                    Some(wait)
                }
            };
            let wait = wait.unwrap_or_else(|| mesh.lock().expect("mesh lock").next_dial());
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = changed.notified() => {}
            }
        }
    }

    async fn dial(&self, proxy_url: &str, held: &[String]) -> Result<Dialed, ProxyError> {
        let identity = self.identity.identity();
        let (host, port) = parse_https(proxy_url)?;
        let tls = warp_api::client::tls_config(
            &Trust::Ca(identity.host_ca_pem.clone()),
            Some((&identity.tls_cert_pem, &identity.key_pem)),
            warp_api::ALPN_PROXY,
        )
        .map_err(|e| ProxyError::Config(e.to_string()))?;
        crate::tunnel::dial(tls, &host, port, &self.targets(), held).await
    }

    async fn serve(self: Arc<Self>, io: hyper::upgrade::Upgraded) -> Result<(), ProxyError> {
        let service = hyper::service::service_fn(move |req: Request<Incoming>| {
            let agent = self.clone();
            async move { Ok::<_, std::convert::Infallible>(agent.handle(req).await) }
        });
        crate::tunnel::serve_agent(TokioIo::new(io), service).await.map_err(|e| ProxyError::Upstream(e.to_string()))
    }

    /// Serves one request the proxy sent through the tunnel. The proxy has
    /// already authenticated and authorised it; the headers it set say who
    /// the request is for.
    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        match self.dispatch(req).await {
            Ok(response) => response,
            Err(err) => err.into_response_body(),
        }
    }

    async fn dispatch(&self, mut req: Request<Incoming>) -> Result<Response<Body>, ProxyError> {
        let key = req.headers().get(TARGET_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        let target = self.targets.get(&key).ok_or_else(|| ProxyError::UnknownCluster(key.clone()))?;
        if let Target::Ssh { addr, .. } = target.as_ref() {
            return splice_ssh(&mut req, addr).await;
        }
        if let Target::Db(db) = target.as_ref() {
            return crate::db::splice(db, &self.identity, &mut req);
        }
        let path = req.uri().path().to_owned();
        let req = req.map(Body::new);
        match target.as_ref() {
            Target::Kube(kube) => {
                let user = header(&req, "impersonate-user").unwrap_or_default();
                let groups: Vec<String> = req
                    .headers()
                    .get_all("impersonate-group")
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(str::to_owned))
                    .collect();
                kube.forward(req, &path, &user, &groups).await
            }
            Target::App(app) => {
                let caller = AppCaller {
                    user: header(&req, USER_HEADER.as_str()).unwrap_or_default(),
                    roles: header(&req, ROLES_HEADER.as_str())
                        .unwrap_or_default()
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    jwt: header(&req, JWT_HEADER.as_str()).unwrap_or_default(),
                };
                let forwarded_host = header(&req, "x-forwarded-host").unwrap_or_default();
                app.forward(req, &path, &caller, &forwarded_host).await
            }
            Target::Db(_) | Target::Ssh { .. } => unreachable!("handled above"),
        }
    }
}

/// Answers an SSH upgrade from the proxy by connecting to the local SSH
/// server and copying bytes both ways.
async fn splice_ssh(req: &mut Request<Incoming>, addr: &str) -> Result<Response<Body>, ProxyError> {
    if req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) != Some(SSH_UPGRADE) {
        return Err(ProxyError::Upstream(format!("expected Upgrade: {SSH_UPGRADE}")));
    }
    let mut local = tokio::net::TcpStream::connect(addr).await?;
    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut proxy_side = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut proxy_side, &mut local).await;
            }
            Err(err) => tracing::warn!(error = %err, "ssh upgrade failed"),
        }
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, SSH_UPGRADE)
        .header(CONNECTION, "upgrade")
        .body(Body::empty())
        .expect("static response"))
}

fn header(req: &Request<Body>, name: &str) -> Option<String> {
    req.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
}

pub(crate) fn parse_https(url: &str) -> Result<(String, u16), ProxyError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| ProxyError::Config(format!("proxy url must be https://, got {url:?}")))?;
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| ProxyError::Config(format!("bad port in {url:?}")))?),
        None => (authority, 443),
    };
    Ok((host.to_owned(), port))
}

impl ProxyError {
    pub fn into_response_body(self) -> Response<Body> {
        use axum::response::IntoResponse;
        self.into_response()
    }
}
