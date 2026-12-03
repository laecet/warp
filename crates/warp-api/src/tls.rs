//! Mutual-TLS listener that hands every request the peer's certificate.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

/// Certificates the connecting peer presented, if any. Attached to every
/// request as an extension.
#[derive(Clone, Debug, Default)]
pub struct PeerCerts(pub Arc<Vec<CertificateDer<'static>>>);

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("invalid PEM: {0}")]
    Pem(String),
    #[error("tls configuration: {0}")]
    Config(String),
}

/// Selects the crypto provider once per process; later calls are no-ops.
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds a server configuration that presents `chain_pem` and accepts
/// client certificates from any of `client_ca_pems`, while still allowing
/// anonymous connections for the endpoints that permit them. `alpn` is the
/// Warp protocol this listener answers to, next to HTTP/1.1 for clients
/// such as `kubectl` that only speak HTTP.
pub fn server_config(
    chain_pem: &str,
    key_pem: &str,
    client_ca_pems: &[&str],
    alpn: &str,
) -> Result<Arc<ServerConfig>, TlsError> {
    init_crypto();
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain_pem.as_bytes()).collect::<Result<_, _>>().map_err(pem_err)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(pem_err)?;
    let mut roots = RootCertStore::empty();
    for pem in client_ca_pems {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.map_err(pem_err)?).map_err(|e| TlsError::Config(e.to_string()))?;
        }
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .map_err(|e| TlsError::Config(e.to_string()))?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| TlsError::Config(e.to_string()))?;
    config.alpn_protocols = vec![alpn.as_bytes().to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Serves `router` on `listener` with a fixed configuration until
/// `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    serve_with(listener, move || config.clone(), router, shutdown).await
}

/// Like [`serve`], asking `config` for the configuration on every accepted
/// connection, so a renewed certificate takes effect without a restart.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: F,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()>
where
    F: Fn() -> Arc<ServerConfig> + Send + 'static,
{
    tokio::pin!(shutdown);
    loop {
        let (stream, peer_addr) = tokio::select! {
            accepted = listener.accept() => accepted?,
            () = &mut shutdown => return Ok(()),
        };
        keepalive(&stream);
        let config = config();
        let router = router.clone();
        tokio::spawn(serve_connection(config, stream, router, peer_addr));
    }
}

/// Sets the keepalives every Warp listener wants: idle connections through
/// a NAT or load balancer are noticed within a minute.
pub fn keepalive(stream: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

/// Completes the TLS handshake on an accepted connection and serves
/// `router` on it, with the peer's certificates attached to each request.
pub async fn serve_connection<IO>(config: Arc<ServerConfig>, stream: IO, router: Router, peer_addr: SocketAddr)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls = match TlsAcceptor::from(config).accept(stream).await {
        Ok(tls) => tls,
        Err(err) => {
            tracing::debug!(%peer_addr, error = %err, "tls handshake failed");
            return;
        }
    };
    let peer = PeerCerts(Arc::new(tls.get_ref().1.peer_certificates().map_or_default(<[_]>::to_vec)));
    serve_io(tls, router, peer, peer_addr).await;
}

/// Serves `router` over a connection that carries no TLS of its own: a
/// load balancer terminated it. No peer certificate can exist here.
pub async fn serve_plain<IO>(stream: IO, router: Router, peer_addr: SocketAddr)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_io(stream, router, PeerCerts::default(), peer_addr).await;
}

async fn serve_io<IO>(io: IO, router: Router, peer: PeerCerts, peer_addr: SocketAddr)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
        request.extensions_mut().insert(peer.clone());
        router.clone().oneshot(request)
    });
    if let Err(err) =
        auto::Builder::new(TokioExecutor::new()).serve_connection_with_upgrades(TokioIo::new(io), service).await
    {
        tracing::debug!(%peer_addr, error = %err, "connection ended with error");
    }
}

fn pem_err(err: impl std::fmt::Display) -> TlsError {
    TlsError::Pem(err.to_string())
}
