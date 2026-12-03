//! Reverse tunnels: an agent inside a private network dials the proxy and
//! upgrades the connection to a yamux session. The proxy then opens one
//! stream per request and speaks HTTP/1.1 over it, so upgrades such as
//! `kubectl exec` pass through unchanged.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use axum::body::Body;
use futures::future::poll_fn;
use http::{Request, Response};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

use crate::ProxyError;

/// Value of the `Upgrade` header that starts a tunnel.
/// How long the proxy waits for an agent to open a stream.
const STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub const UPGRADE_PROTOCOL: &str = "warp-tunnel";
/// Comma-separated targets an agent serves, sent when it connects.
pub const TARGETS_HEADER: &str = "warp-targets";
/// Which target a request over the tunnel is for, e.g. `kube/dev`.
pub const TARGET_HEADER: &str = "warp-target";
/// `Upgrade` value for a stream that carries raw bytes: a root proxy
/// handing a whole TLS connection to a leaf.
pub const RAW_UPGRADE: &str = "warp-raw";
/// Proxies an agent already holds a tunnel to, sent when it dials again
/// through the load balancer; one of them answers 409 instead of a second
/// tunnel.
pub const HELD_HEADER: &str = "warp-held";
/// The proxy that answered a tunnel request.
pub const PROXY_HEADER: &str = "warp-proxy";
/// Every live proxy of the cluster, so an agent knows how many tunnels to
/// keep.
pub const PROXIES_HEADER: &str = "warp-proxies";

/// What a tunnel request came back with.
#[derive(Debug)]
pub enum Dialed {
    /// A new tunnel to `proxy`, `None` for a proxy without siblings.
    Tunnel { io: hyper::upgrade::Upgraded, proxy: Option<String>, proxies: Vec<String> },
    /// The load balancer picked a proxy the agent already holds.
    Held { proxies: Vec<String> },
}

type StreamRequest = oneshot::Sender<yamux::Result<yamux::Stream>>;

/// The proxy's end of one agent connection.
#[derive(Debug)]
pub struct TunnelHandle {
    pub hostname: String,
    requests: mpsc::Sender<StreamRequest>,
}

impl TunnelHandle {
    /// Sends `req` to the agent and returns its response.
    pub async fn request(&self, req: Request<Body>) -> Result<Response<Body>, ProxyError> {
        let (tx, rx) = oneshot::channel();
        self.requests.send(tx).await.map_err(|_| ProxyError::Upstream("tunnel closed".into()))?;
        // Opening a stream is a round trip to the agent; a dead tunnel must
        // fail the request, not hang it.
        let stream = tokio::time::timeout(STREAM_TIMEOUT, rx)
            .await
            .map_err(|_| ProxyError::Upstream("tunnel did not answer in time".into()))?
            .map_err(|_| ProxyError::Upstream("tunnel closed".into()))?
            .map_err(|e| ProxyError::Upstream(format!("open tunnel stream: {e}")))?;
        let io = TokioIo::new(stream.compat());
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(io).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(err) = connection.with_upgrades().await {
                tracing::debug!(error = %err, "tunnel stream ended");
            }
        });
        let response = sender.send_request(req).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
        Ok(response.map(Body::new))
    }
}

/// Agents currently connected, by target.
#[derive(Debug, Default)]
pub struct Tunnels {
    by_target: RwLock<HashMap<String, Arc<TunnelHandle>>>,
}

impl Tunnels {
    pub fn get(&self, target: &str) -> Option<Arc<TunnelHandle>> {
        self.by_target.read().expect("tunnel lock").get(target).cloned()
    }

    /// The agent currently serving `target`, if any.
    pub fn served_by(&self, target: &str) -> Option<String> {
        self.by_target.read().expect("tunnel lock").get(target).map(|h| h.hostname.clone())
    }

    pub fn targets(&self) -> Vec<String> {
        self.by_target.read().expect("tunnel lock").keys().cloned().collect()
    }

    /// Every connected agent with the targets it serves.
    pub fn snapshot(&self) -> Vec<(String, Vec<String>)> {
        let mut by_agent: HashMap<String, Vec<String>> = HashMap::new();
        for (target, handle) in self.by_target.read().expect("tunnel lock").iter() {
            by_agent.entry(handle.hostname.clone()).or_default().push(target.clone());
        }
        let mut out: Vec<(String, Vec<String>)> = by_agent.into_iter().collect();
        for (_, targets) in &mut out {
            targets.sort();
        }
        out.sort();
        out
    }

    fn insert(&self, targets: &[String], handle: &Arc<TunnelHandle>) {
        let mut map = self.by_target.write().expect("tunnel lock");
        for target in targets {
            map.insert(target.clone(), handle.clone());
        }
    }

    fn remove(&self, handle: &Arc<TunnelHandle>) {
        self.by_target.write().expect("tunnel lock").retain(|_, h| !Arc::ptr_eq(h, handle));
    }

    /// Runs the proxy side of a tunnel over an upgraded connection until the
    /// agent goes away. Registers `targets` while it lasts.
    pub async fn serve<I>(&self, io: I, hostname: String, targets: Vec<String>)
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(64);
        let handle = Arc::new(TunnelHandle { hostname: hostname.clone(), requests: tx });
        self.insert(&targets, &handle);
        tracing::info!(agent = %hostname, ?targets, "tunnel connected");
        let result = drive_client(Connection::new(io.compat(), Config::default(), Mode::Client), rx).await;
        self.remove(&handle);
        match result {
            Ok(()) => tracing::info!(agent = %hostname, "tunnel closed"),
            Err(err) => tracing::warn!(agent = %hostname, error = %err, "tunnel failed"),
        }
    }
}

/// Polls the yamux connection, opening outbound streams on request and
/// discarding anything the agent tries to open towards us.
async fn drive_client<T>(mut conn: Connection<T>, mut requests: mpsc::Receiver<StreamRequest>) -> yamux::Result<()>
where
    T: futures::AsyncRead + futures::AsyncWrite + Unpin,
{
    let mut pending: Option<StreamRequest> = None;
    let mut requests_closed = false;
    poll_fn(|cx: &mut Context<'_>| -> Poll<yamux::Result<()>> {
        loop {
            if pending.is_none() && !requests_closed {
                match requests.poll_recv(cx) {
                    Poll::Ready(Some(reply)) => pending = Some(reply),
                    Poll::Ready(None) => requests_closed = true,
                    Poll::Pending => {}
                }
            }
            if pending.is_some()
                && let Poll::Ready(result) = conn.poll_new_outbound(cx)
            {
                let reply = pending.take().expect("checked");
                let _ = reply.send(result);
                continue;
            }
            return match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    drop(stream);
                    continue;
                }
                Poll::Ready(Some(Err(err))) => Poll::Ready(Err(err)),
                Poll::Ready(None) => Poll::Ready(Ok(())),
                Poll::Pending => Poll::Pending,
            };
        }
    })
    .await
}

/// Opens a tunnel to the proxy at `host:port` over `tls`, announcing
/// `targets`, and returns the upgraded connection for [`serve_agent`].
pub async fn dial(
    tls: rustls::ClientConfig,
    host: &str,
    port: u16,
    targets: &[String],
    held: &[String],
) -> Result<Dialed, ProxyError> {
    use http::header::{CONNECTION, HOST, UPGRADE};
    use rustls_pki_types::ServerName;
    let tcp = tokio::net::TcpStream::connect((host, port)).await?;
    // A tunnel is idle most of the time; keepalives are what notice a NAT
    // or load balancer silently dropping it, so the agent reconnects.
    warp_api::tls::keepalive(&tcp);
    let server_name = ServerName::try_from(host.to_owned()).map_err(|e| ProxyError::Config(e.to_string()))?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(server_name, tcp).await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| ProxyError::Upstream(e.to_string()))?;
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let request = Request::builder()
        .method("GET")
        .uri("/v1/tunnel")
        .header(HOST, format!("{host}:{port}"))
        .header(UPGRADE, UPGRADE_PROTOCOL)
        .header(CONNECTION, "upgrade")
        .header(TARGETS_HEADER, targets.join(","))
        .header(HELD_HEADER, held.join(","))
        .body(Body::empty())
        .map_err(|e| ProxyError::Upstream(e.to_string()))?;
    let response = sender.send_request(request).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
    let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let proxy = header(PROXY_HEADER).filter(|p| !p.is_empty());
    let proxies = split_list(header(PROXIES_HEADER).as_deref().unwrap_or_default());
    if response.status() == http::StatusCode::CONFLICT && proxy.is_some() {
        return Ok(Dialed::Held { proxies });
    }
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        let status = response.status();
        let body = axum::body::to_bytes(Body::new(response.into_body()), 4096).await.unwrap_or_default();
        return Err(ProxyError::Upstream(format!(
            "proxy refused the tunnel: {status} {}",
            String::from_utf8_lossy(&body)
        )));
    }
    let io = hyper::upgrade::on(response).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
    Ok(Dialed::Tunnel { io, proxy, proxies })
}

/// A comma-separated header value as its non-empty items.
pub fn split_list(value: &str) -> Vec<String> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

/// Runs the agent side: accepts streams the proxy opens and serves each as
/// an HTTP/1.1 connection with `service`.
pub async fn serve_agent<I, S>(io: I, service: S) -> yamux::Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut conn = Connection::new(io.compat(), Config::default(), Mode::Server);
    let mut conn = Pin::new(&mut conn);
    while let Some(stream) = poll_fn(|cx| conn.as_mut().poll_next_inbound(cx)).await {
        let stream = stream?;
        let service = service.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream.compat());
            if let Err(err) =
                hyper::server::conn::http1::Builder::new().serve_connection(io, service).with_upgrades().await
            {
                tracing::debug!(error = %err, "tunnel stream ended");
            }
        });
    }
    Ok(())
}
