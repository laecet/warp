//! A leaf's side of a trusted cluster: a tunnel to each root's proxy,
//! announcing this whole cluster. The root hands over raw connections,
//! which land on this proxy's own port as if the client had dialled it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::header::{CONNECTION, UPGRADE};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use warp_api::client::Trust;
use warp_types::{RemoteCluster, RemoteRole};

use crate::ProxyError;
use crate::agent::parse_https;
use crate::server::ProxyState;
use crate::tunnel::RAW_UPGRADE;

const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// How often the set of roots is reread.
const RESCAN: Duration = Duration::from_secs(10);

/// The address this proxy's own port answers on from inside the process.
pub fn loopback_of(listen: SocketAddr) -> SocketAddr {
    let ip = if listen.ip().is_unspecified() {
        if listen.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() }
    } else {
        listen.ip()
    };
    SocketAddr::new(ip, listen.port())
}

/// Keeps a tunnel to every root this cluster trusts, forever.
pub async fn run(state: Arc<ProxyState>, local: SocketAddr) {
    let mut running: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    loop {
        let roots: Vec<RemoteCluster> = match state.remotes.refresh().await {
            Ok(all) => all.values().filter(|c| c.spec.role == RemoteRole::Root).cloned().collect(),
            Err(err) => {
                tracing::warn!(error = %err, "could not list remote clusters");
                Vec::new()
            }
        };
        running.retain(|name, task| {
            let keep = roots.iter().any(|r| r.metadata.name == *name) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });
        for root in roots {
            let name = root.metadata.name.clone();
            running.entry(name).or_insert_with(|| tokio::spawn(connect_loop(state.clone(), root, local)));
        }
        tokio::time::sleep(RESCAN).await;
    }
}

async fn connect_loop(state: Arc<ProxyState>, root: RemoteCluster, local: SocketAddr) {
    let mut backoff = RECONNECT_MIN;
    loop {
        match connect_once(&state, &root, local).await {
            Ok(()) => {
                tracing::info!(root = %root.metadata.name, "root closed the tunnel; reconnecting");
                backoff = RECONNECT_MIN;
            }
            Err(err) => {
                tracing::warn!(root = %root.metadata.name, error = %err, retry_in = ?backoff, "tunnel to root failed");
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(RECONNECT_MAX);
    }
}

async fn connect_once(state: &ProxyState, root: &RemoteCluster, local: SocketAddr) -> Result<(), ProxyError> {
    let identity = state.identity();
    let cluster = identity.cluster();
    if cluster.is_empty() {
        return Err(ProxyError::Config("this proxy's certificate names no cluster".into()));
    }
    let proxy_url = root.spec.proxy_url.as_deref().ok_or_else(|| ProxyError::Config("root has no proxy_url".into()))?;
    let (host, port) = parse_https(proxy_url)?;
    let tls = warp_api::client::tls_config(
        &Trust::Ca(root.spec.host_ca_pem.clone()),
        Some((&identity.tls_cert_pem, &identity.key_pem)),
        warp_api::ALPN_PROXY,
    )
    .map_err(|e| ProxyError::Config(e.to_string()))?;
    let targets = vec![format!("cluster/{cluster}")];
    let crate::tunnel::Dialed::Tunnel { io: upgraded, .. } =
        crate::tunnel::dial(tls, &host, port, &targets, &[]).await?
    else {
        return Err(ProxyError::Upstream("the root refused a tunnel nobody else holds".into()));
    };
    tracing::info!(root = %root.metadata.name, proxy = %proxy_url, "tunnel to root established");
    let service = hyper::service::service_fn(move |req: Request<Incoming>| async move {
        Ok::<_, std::convert::Infallible>(match splice(req, local).await {
            Ok(response) => response,
            Err(err) => err.into_response_body(),
        })
    });
    crate::tunnel::serve_agent(TokioIo::new(upgraded), service).await.map_err(|e| ProxyError::Upstream(e.to_string()))
}

/// Answers the root's raw upgrade by connecting to our own port and
/// copying bytes both ways.
async fn splice(mut req: Request<Incoming>, local: SocketAddr) -> Result<Response<Body>, ProxyError> {
    if req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) != Some(RAW_UPGRADE) {
        return Err(ProxyError::Upstream(format!("expected Upgrade: {RAW_UPGRADE}")));
    }
    let mut port = tokio::net::TcpStream::connect(local).await?;
    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut root_side = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut root_side, &mut port).await;
            }
            Err(err) => tracing::warn!(error = %err, "raw upgrade failed"),
        }
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, RAW_UPGRADE)
        .header(CONNECTION, "upgrade")
        .body(Body::empty())
        .expect("static response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_replaces_the_wildcard_address() {
        assert_eq!(loopback_of("0.0.0.0:3080".parse().unwrap()), "127.0.0.1:3080".parse::<SocketAddr>().unwrap());
        assert_eq!(loopback_of("[::]:3080".parse().unwrap()), "[::1]:3080".parse::<SocketAddr>().unwrap());
        assert_eq!(loopback_of("10.0.0.5:1".parse().unwrap()), "10.0.0.5:1".parse::<SocketAddr>().unwrap());
    }
}
