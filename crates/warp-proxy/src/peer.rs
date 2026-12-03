//! Several proxies behind one address. An agent's tunnel lands on one of
//! them; the others learn where from the store and hand that proxy the
//! requests for it, over the same mutual TLS the agents use. Each proxy
//! announces itself as a `proxy` resource with the address its siblings
//! reach it on, and writes a `tunnel` resource for every agent it holds.
//! Both expire unless renewed, so a dead proxy's entries fade with it.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use chrono::Utc;
use http::header::HOST;
use http::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use warp_api::client::Trust;
use warp_types::{Kind, Metadata, Proxy, ProxySpec, Tunnel, TunnelSpec};

use crate::ProxyError;
use crate::agent::{HEARTBEAT_INTERVAL, HEARTBEAT_TTL, parse_https};
use crate::server::ProxyState;
use crate::tunnel::TunnelHandle;

/// Where a sibling proxy accepts forwarded requests.
pub const PEER_PATH: &str = "/v1/peer";

/// How this proxy is known to its siblings.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    /// Unique among the proxies of the cluster: the pod's name, usually.
    pub name: String,
    /// `https://<address>:<port>` the siblings can dial.
    pub url: String,
}

/// A tunnel reached directly or through the proxy that holds it.
#[derive(Debug)]
pub enum Route {
    Local(Arc<TunnelHandle>),
    Peer(Box<PeerHandle>),
}

impl Route {
    pub async fn request(&self, req: Request<Body>) -> Result<Response<Body>, ProxyError> {
        match self {
            Route::Local(tunnel) => tunnel.request(req).await,
            Route::Peer(peer) => peer.request(req).await,
        }
    }
}

/// A sibling proxy, dialled per request with this proxy's host certificate.
#[derive(Debug)]
pub struct PeerHandle {
    pub name: String,
    url: String,
    tls: rustls::ClientConfig,
}

impl PeerHandle {
    /// Sends `req`, already shaped for the agent, to the sibling, which
    /// relays it into the tunnel. A protocol switch comes back upgraded.
    pub async fn request(&self, req: Request<Body>) -> Result<Response<Body>, ProxyError> {
        let (host, port) = parse_https(&self.url)?;
        let tcp = tokio::time::timeout(PEER_TIMEOUT, tokio::net::TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| ProxyError::Upstream(format!("proxy {} did not answer in time", self.name)))??;
        let server_name = ServerName::try_from(host.clone()).map_err(|e| ProxyError::Config(e.to_string()))?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(self.tls.clone())).connect(server_name, tcp).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| ProxyError::Upstream(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(err) = connection.with_upgrades().await {
                tracing::debug!(error = %err, "peer connection ended");
            }
        });
        let (mut parts, body) = req.into_parts();
        let path_and_query = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        parts.uri =
            format!("{PEER_PATH}{path_and_query}").parse().map_err(|e| ProxyError::Upstream(format!("uri: {e}")))?;
        parts.headers.insert(HOST, format!("{host}:{port}").parse().expect("host header"));
        let response = sender
            .send_request(Request::from_parts(parts, body))
            .await
            .map_err(|e| ProxyError::Upstream(e.to_string()))?;
        Ok(response.map(Body::new))
    }
}

fn expires() -> chrono::DateTime<Utc> {
    Utc::now() + chrono::TimeDelta::from_std(HEARTBEAT_TTL).expect("a short, static ttl")
}

impl ProxyState {
    /// How to reach `target`: this proxy's own tunnel, or the sibling whose
    /// tunnel record names it. `None` when nobody holds it.
    pub async fn route(&self, target: &str) -> Result<Option<Route>, ProxyError> {
        if let Some(tunnel) = self.tunnels.get(target) {
            return Ok(Some(Route::Local(tunnel)));
        }
        let now = Utc::now();
        let me = self.peer.as_ref().map(|p| p.name.as_str());
        // Our own record may outlive our tunnel while the agent reconnects;
        // only a sibling's record is a way through.
        let holder = |all: &std::collections::HashMap<String, Tunnel>| {
            all.values()
                .filter(|t| !t.metadata.is_expired_at(now) && Some(t.spec.proxy.as_str()) != me)
                .find(|t| t.spec.targets.iter().any(|x| x == target))
                .map(|t| t.spec.proxy.clone())
        };
        let proxy = match holder(&*self.tunnel_records.all().await?) {
            Some(proxy) => proxy,
            None => match holder(&*self.tunnel_records.refresh().await?) {
                Some(proxy) => proxy,
                None => return Ok(None),
            },
        };
        let Some(sibling) = self.proxies.get(&proxy).await?.filter(|p| !p.metadata.is_expired_at(now)) else {
            return Ok(None);
        };
        let me = self.identity();
        let tls = warp_api::client::tls_config(
            &Trust::Ca(me.host_ca_pem.clone()),
            Some((&me.tls_cert_pem, &me.key_pem)),
            warp_api::ALPN_PROXY,
        )
        .map_err(|e| ProxyError::Config(e.to_string()))?;
        Ok(Some(Route::Peer(Box::new(PeerHandle { name: proxy, url: sibling.spec.peer_url.clone(), tls }))))
    }

    /// Whether another proxy's live tunnel already serves `target` for a
    /// different agent than `agent`. The same agent on other proxies is the
    /// mesh, not a conflict.
    pub async fn served_elsewhere_by(&self, target: &str, agent: &str) -> Result<Option<String>, ProxyError> {
        let now = Utc::now();
        let me = self.peer.as_ref().map(|p| p.name.as_str());
        Ok(self
            .tunnel_records
            .refresh()
            .await?
            .values()
            .filter(|t| !t.metadata.is_expired_at(now) && Some(t.spec.proxy.as_str()) != me)
            .find(|t| t.spec.agent_of(&t.metadata) != agent && t.spec.targets.iter().any(|x| x == target))
            .map(|t| t.spec.agent_of(&t.metadata).to_owned()))
    }

    /// Names of the proxies announced and not expired, this one included.
    pub async fn live_proxies(&self) -> Result<Vec<String>, ProxyError> {
        let Some(me) = &self.peer else { return Ok(Vec::new()) };
        let now = Utc::now();
        let mut names: Vec<String> = self
            .proxies
            .all()
            .await?
            .values()
            .filter(|p| !p.metadata.is_expired_at(now))
            .map(|p| p.metadata.name.clone())
            .collect();
        if !names.contains(&me.name) {
            names.push(me.name.clone());
        }
        names.sort();
        Ok(names)
    }

    /// Writes the record that says this proxy holds a tunnel of `agent`.
    pub async fn record_tunnel(&self, agent: &str, targets: &[String]) -> Result<(), ProxyError> {
        let Some(me) = &self.peer else { return Ok(()) };
        let mut metadata = Metadata::new(tunnel_record_name(agent, &me.name));
        metadata.expires = Some(expires());
        let spec = TunnelSpec { proxy: me.name.clone(), agent: agent.to_owned(), targets: targets.to_vec() };
        let record = Tunnel { metadata, spec };
        let value = serde_json::to_value(&record).map_err(|e| ProxyError::Config(e.to_string()))?;
        self.client().apply_resource(Kind::Tunnel, &value).await?;
        self.tunnel_records.apply(record).await;
        Ok(())
    }

    /// Removes this proxy's record of `agent` once its last tunnel here is
    /// gone.
    pub async fn drop_tunnel(&self, agent: &str) {
        let Some(me) = &self.peer else { return };
        if self.tunnels.snapshot().iter().any(|(held, _)| held == agent) {
            return;
        }
        let name = tunnel_record_name(agent, &me.name);
        self.tunnel_records.forget(&name).await;
        if let Err(err) = self.client().delete_resource(Kind::Tunnel, &name).await {
            tracing::debug!(error = %err, agent, "tunnel record already gone");
        }
    }

    /// Announces this proxy and renews its tunnel records, every
    /// [`HEARTBEAT_INTERVAL`], forever.
    pub async fn announce_forever(self: Arc<Self>) {
        let Some(me) = self.peer.clone() else { return };
        loop {
            let mut metadata = Metadata::new(&me.name);
            metadata.expires = Some(expires());
            let record = Proxy {
                metadata,
                spec: ProxySpec {
                    peer_url: me.url.clone(),
                    hostname: self.identity().hostname.clone(),
                    version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                },
            };
            match serde_json::to_value(&record) {
                Ok(value) => {
                    if let Err(err) = self.client().apply_resource(Kind::Proxy, &value).await {
                        tracing::warn!(error = %err, "announcing this proxy failed");
                    }
                }
                Err(err) => tracing::warn!(error = %err, "proxy record"),
            }
            for (agent, targets) in self.tunnels.snapshot() {
                if let Err(err) = self.record_tunnel(&agent, &targets).await {
                    tracing::warn!(error = %err, agent, "renewing the tunnel record failed");
                }
            }
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
        }
    }
}

/// One record per agent and proxy: with an agent tunnelled to every proxy,
/// each proxy owns its own record.
fn tunnel_record_name(agent: &str, proxy: &str) -> String {
    format!("{agent}.{proxy}")
}

/// How long a sibling has to answer before the request fails.
pub const PEER_TIMEOUT: Duration = Duration::from_secs(15);
