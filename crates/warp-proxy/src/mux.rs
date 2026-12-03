//! One port for everything, sorted by what each connection asks for.
//! The first bytes of each connection decide where it goes:
//!
//! * TLS naming a server under `.cluster.warp.local`: copied byte for byte
//!   to that leaf cluster's proxy, over the tunnel it keeps open to us.
//! * TLS with ALPN [`ALPN_AUTH`]: copied byte for byte to the auth service,
//!   so the client's own certificate is what the auth service sees.
//! * TLS with ALPN [`ALPN_PROXY`], or a server name under `kube.`: the
//!   proxy's mutual-TLS API, for `wsh`, `kubectl` and agents.
//! * Any other TLS: the browser-facing side, with the web certificate.
//! * Not TLS at all: plain HTTP for the web side, when a load balancer in
//!   front terminates TLS; refused otherwise.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use warp_api::tls;
use warp_api::{ALPN_AUTH, ALPN_PROXY, KUBE_SNI_PREFIX, leaf_of_server_name};

use crate::server::ProxyState;
use crate::tunnel::{RAW_UPGRADE, TARGET_HEADER};

/// How long a client has to send its first bytes.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Enough for any `ClientHello` that fits one TLS record.
const MAX_HELLO: usize = 16 * 1024 + 5;

/// Where a connection goes, from its first bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    Auth,
    Proxy,
    Web,
    PlainHttp,
    /// A trusted leaf cluster, by name.
    Cluster(String),
}

/// The listeners behind the one port.
#[allow(missing_debug_implementations)]
pub struct Mux {
    /// TLS for the proxy API, asked for on every connection so a renewed
    /// certificate takes effect.
    pub proxy_tls: Box<dyn Fn() -> Arc<rustls::ServerConfig> + Send + Sync>,
    pub proxy: Router,
    /// The browser-facing side; without it, plain TLS lands on the proxy API.
    pub web: Option<(Arc<rustls::ServerConfig>, Router)>,
    /// Accept connections that are not TLS as HTTP for the web side.
    pub plain_http: bool,
    /// `host:port` of the auth service, for pass-through.
    pub auth_addr: String,
    /// The proxy, for the tunnels from trusted leaf clusters it holds or
    /// knows a sibling to hold; `None` for a listener that is no root.
    pub state: Option<Arc<ProxyState>>,
    /// This cluster's name: a connection a root forwarded to us names it,
    /// and must not be forwarded again.
    pub cluster: String,
}

/// Accepts on `listener` and routes every connection until `shutdown`.
pub async fn serve(listener: TcpListener, mux: Mux, shutdown: impl Future<Output = ()>) -> std::io::Result<()> {
    let mux = Arc::new(mux);
    tokio::pin!(shutdown);
    loop {
        let (stream, peer_addr) = tokio::select! {
            accepted = listener.accept() => accepted?,
            () = &mut shutdown => return Ok(()),
        };
        tls::keepalive(&stream);
        let mux = mux.clone();
        tokio::spawn(async move {
            if let Err(err) = handle(&mux, stream, peer_addr).await {
                tracing::debug!(%peer_addr, error = %err, "connection dropped");
            }
        });
    }
}

async fn handle(mux: &Mux, mut stream: TcpStream, peer_addr: SocketAddr) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(1024);
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut stream, &mut head))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no client hello"))??;
    let route = route(&hello, mux.web.is_some(), &mux.cluster);
    tracing::debug!(%peer_addr, ?route, sni = ?hello.server_name, alpn = ?hello.alpn, "routed");
    let stream = Prefixed::new(head, stream);
    match route {
        Route::Auth => passthrough(stream, &mux.auth_addr).await,
        Route::Proxy => {
            tls::serve_connection((mux.proxy_tls)(), stream, mux.proxy.clone(), peer_addr).await;
            Ok(())
        }
        Route::Web => {
            let (config, router) = mux.web.as_ref().expect("web route only chosen when configured");
            tls::serve_connection(config.clone(), stream, router.clone(), peer_addr).await;
            Ok(())
        }
        Route::PlainHttp => {
            let Some((_, router)) = mux.web.as_ref().filter(|_| mux.plain_http) else {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not tls"));
            };
            tls::serve_plain(stream, router.clone(), peer_addr).await;
            Ok(())
        }
        Route::Cluster(name) => forward_cluster(stream, &name, mux.state.as_deref()).await,
    }
}

/// Hands the whole connection to the leaf's proxy over its tunnel, bytes
/// untouched: the leaf terminates TLS, so the client's certificate reaches
/// it and the leaf's certificate is what the client verifies.
async fn forward_cluster<IO>(mut client: IO, name: &str, state: Option<&ProxyState>) -> std::io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let target = format!("cluster/{name}");
    let route = match state {
        Some(state) => state.route(&target).await.map_err(std::io::Error::other)?,
        None => None,
    };
    let Some(tunnel) = route else {
        return Err(std::io::Error::new(std::io::ErrorKind::NotConnected, format!("no tunnel from cluster {name}")));
    };
    let request = http::Request::builder()
        .method("GET")
        .uri("/v1/cluster")
        .header(http::header::UPGRADE, RAW_UPGRADE)
        .header(http::header::CONNECTION, "upgrade")
        .header(TARGET_HEADER, &target)
        .body(axum::body::Body::empty())
        .expect("static request");
    let response = tunnel.request(request).await.map_err(std::io::Error::other)?;
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(std::io::Error::other(format!("cluster {name} refused the connection: {}", response.status())));
    }
    let upgraded = hyper::upgrade::on(response).await.map_err(std::io::Error::other)?;
    let mut upstream = hyper_util::rt::TokioIo::new(upgraded);
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Which side a connection belongs to.
pub fn route(hello: &Hello, has_web: bool, own_cluster: &str) -> Route {
    if !hello.tls {
        return Route::PlainHttp;
    }
    if let Some(leaf) = hello.server_name.as_deref().and_then(leaf_of_server_name)
        && leaf != own_cluster
    {
        return Route::Cluster(leaf.to_owned());
    }
    let offers = |p: &str| hello.alpn.iter().any(|a| a == p);
    if offers(ALPN_AUTH) {
        return Route::Auth;
    }
    if offers(ALPN_PROXY) || hello.server_name.as_deref().is_some_and(|n| n.starts_with(KUBE_SNI_PREFIX)) || !has_web {
        return Route::Proxy;
    }
    Route::Web
}

/// Copies bytes both ways between the client and the auth service.
async fn passthrough<IO>(mut client: IO, auth_addr: &str) -> std::io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = TcpStream::connect(auth_addr).await?;
    tls::keepalive(&upstream);
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// What the first bytes said.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hello {
    pub tls: bool,
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
}

/// Reads one TLS record into `head` and parses it as a `ClientHello`; a
/// connection that does not start with a TLS handshake is reported as such
/// with whatever was read.
async fn read_hello<IO: AsyncRead + Unpin>(stream: &mut IO, head: &mut Vec<u8>) -> std::io::Result<Hello> {
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&chunk[..n]);
        if head[0] != 0x16 {
            return Ok(Hello::default());
        }
        if head.len() >= 5 {
            let record = 5 + usize::from(u16::from_be_bytes([head[3], head[4]]));
            if head.len() >= record {
                return Ok(parse_client_hello(&head[5..record]));
            }
            if record > MAX_HELLO {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "client hello too large"));
            }
        }
    }
}

/// Server name and ALPN from a `ClientHello` handshake message. Anything
/// malformed yields a hello without them, which routes to the web side.
pub fn parse_client_hello(handshake: &[u8]) -> Hello {
    let mut hello = Hello { tls: true, ..Hello::default() };
    let mut r = Reader(handshake);
    let parsed = (|| {
        if r.u8()? != 1 {
            return None;
        }
        let _len = r.take(3)?;
        let _version = r.take(2)?;
        let _random = r.take(32)?;
        let session = usize::from(r.u8()?);
        r.take(session)?;
        let ciphers = r.u16()?;
        r.take(ciphers)?;
        let compression = usize::from(r.u8()?);
        r.take(compression)?;
        let ext_len = r.u16()?;
        let mut ext = Reader(r.take(ext_len)?);
        while !ext.0.is_empty() {
            let kind = ext.u16()?;
            let len = ext.u16()?;
            let mut body = Reader(ext.take(len)?);
            match kind {
                0 => {
                    let list = body.u16()?;
                    let mut names = Reader(body.take(list)?);
                    while !names.0.is_empty() {
                        let name_type = names.u8()?;
                        let name_len = names.u16()?;
                        let name = names.take(name_len)?;
                        if name_type == 0 && hello.server_name.is_none() {
                            hello.server_name = Some(String::from_utf8_lossy(name).to_ascii_lowercase());
                        }
                    }
                }
                16 => {
                    let list = body.u16()?;
                    let mut protos = Reader(body.take(list)?);
                    while !protos.0.is_empty() {
                        let len = usize::from(protos.u8()?);
                        hello.alpn.push(String::from_utf8_lossy(protos.take(len)?).into_owned());
                    }
                }
                _ => {}
            }
        }
        Some(())
    })();
    if parsed.is_none() {
        tracing::debug!("client hello not fully parsed");
    }
    hello
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2).map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
}

/// A stream whose first bytes were already read: replays them, then reads
/// on from the inner stream.
#[derive(Debug)]
pub struct Prefixed<IO> {
    head: Vec<u8>,
    pos: usize,
    inner: IO,
}

impl<IO> Prefixed<IO> {
    pub fn new(head: Vec<u8>, inner: IO) -> Self {
        Self { head, pos: 0, inner }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.head.len() {
            let n = (self.head.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.head[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos == self.head.len() {
                self.head = Vec::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ClientHello` handshake message with the given server name and ALPN
    /// protocols, laid out as the parser expects.
    #[allow(clippy::cast_possible_truncation)]
    fn client_hello(sni: Option<&str>, alpn: &[&str]) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(name) = sni {
            let mut list = vec![0u8];
            list.extend((name.len() as u16).to_be_bytes());
            list.extend(name.as_bytes());
            let mut body = (list.len() as u16).to_be_bytes().to_vec();
            body.extend(list);
            ext.extend(0u16.to_be_bytes());
            ext.extend((body.len() as u16).to_be_bytes());
            ext.extend(body);
        }
        if !alpn.is_empty() {
            let mut list = Vec::new();
            for p in alpn {
                list.push(p.len() as u8);
                list.extend(p.as_bytes());
            }
            let mut body = (list.len() as u16).to_be_bytes().to_vec();
            body.extend(list);
            ext.extend(16u16.to_be_bytes());
            ext.extend((body.len() as u16).to_be_bytes());
            ext.extend(body);
        }
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend(2u16.to_be_bytes());
        body.extend([0x13, 0x01]);
        body.extend([1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut msg = vec![1];
        msg.extend(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);
        msg
    }

    #[allow(clippy::cast_possible_truncation)]
    fn record(handshake: &[u8]) -> Vec<u8> {
        let mut out = vec![0x16, 3, 1];
        out.extend((handshake.len() as u16).to_be_bytes());
        out.extend(handshake);
        out
    }

    #[test]
    fn parses_server_name_and_alpn() {
        let hello = parse_client_hello(&client_hello(Some("Kube.Warp.Example"), &["h2", "http/1.1"]));
        assert_eq!(hello.server_name.as_deref(), Some("kube.warp.example"));
        assert_eq!(hello.alpn, ["h2", "http/1.1"]);
        let bare = parse_client_hello(&client_hello(None, &[]));
        assert!(bare.tls && bare.server_name.is_none() && bare.alpn.is_empty());
        assert!(parse_client_hello(&[1, 0, 0]).tls, "truncated hellos still count as tls");
    }

    #[test]
    fn routes_by_alpn_then_server_name_then_default() {
        let h = |sni: Option<&str>, alpn: &[&str]| parse_client_hello(&client_hello(sni, alpn));
        assert_eq!(route(&h(Some("warp.example"), &[ALPN_AUTH]), true, "self"), Route::Auth);
        assert_eq!(route(&h(Some("warp.example"), &[ALPN_PROXY]), true, "self"), Route::Proxy);
        assert_eq!(route(&h(Some("kube.warp.example"), &["h2", "http/1.1"]), true, "self"), Route::Proxy);
        assert_eq!(route(&h(Some("warp.example"), &["h2", "http/1.1"]), true, "self"), Route::Web);
        assert_eq!(route(&h(None, &[]), true, "self"), Route::Web);
        // A trusted leaf's name goes to its tunnel, whatever the ALPN; our
        // own name does not, since a root forwarded it to us.
        assert_eq!(
            route(&h(Some("leaf.cluster.warp.local"), &[ALPN_AUTH]), true, "self"),
            Route::Cluster("leaf".into())
        );
        assert_eq!(route(&h(Some("kube.leaf.cluster.warp.local"), &[]), true, "self"), Route::Cluster("leaf".into()));
        assert_eq!(route(&h(Some("self.cluster.warp.local"), &[ALPN_AUTH]), true, "self"), Route::Auth);
        assert_eq!(route(&h(Some("kube.self.cluster.warp.local"), &["http/1.1"]), true, "self"), Route::Proxy);
        assert_eq!(route(&h(None, &[]), false, "self"), Route::Proxy, "no web side: plain tls is the proxy api");
        assert_eq!(route(&Hello::default(), true, "self"), Route::PlainHttp);
    }

    #[tokio::test]
    async fn reads_one_record_and_replays_it() {
        let hello = client_hello(Some("warp.example"), &[ALPN_PROXY]);
        let mut wire = record(&hello);
        wire.extend(b"after the hello");
        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::io::AsyncWriteExt::write_all(&mut client, &wire).await.unwrap();
        let mut head = Vec::new();
        let parsed = read_hello(&mut server, &mut head).await.unwrap();
        assert_eq!(parsed.alpn, [ALPN_PROXY]);
        let mut replay = Prefixed::new(head, server);
        let mut got = vec![0u8; wire.len()];
        tokio::io::AsyncReadExt::read_exact(&mut replay, &mut got).await.unwrap();
        assert_eq!(got, wire);

        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::io::AsyncWriteExt::write_all(&mut client, b"GET /healthz HTTP/1.1\r\n").await.unwrap();
        let mut head = Vec::new();
        assert!(!read_hello(&mut server, &mut head).await.unwrap().tls);
        assert!(head.starts_with(b"GET"));
    }
}
