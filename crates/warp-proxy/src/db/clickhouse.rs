//! ClickHouse, both ways in: the native protocol and the HTTPS interface.
//! The agent signs in to the server over TLS with a certificate whose
//! common name is the database user; the server's user is `IDENTIFIED WITH
//! ssl_certificate CN '<user>'`. Native connections are copied through as
//! they are. HTTP requests are read one by one: the statement goes to the
//! audit log, whatever the client sent to sign in is dropped, and the
//! request is passed on naming the user the proxy authorised.

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use http::{HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use warp_types::Event;

use super::{Auditor, DbSession, DbUpstream, MAX_AUDITED_QUERY};
use crate::ProxyError;
use crate::identity::Renewable;

/// Names the user of a request that signs in with its TLS certificate.
const USER_HEADER: &str = "x-clickhouse-user";
const CERTIFICATE_AUTH_HEADER: &str = "x-clickhouse-ssl-certificate-auth";
/// A password, for the sign-in the certificate replaces.
const KEY_HEADER: &str = "x-clickhouse-key";
/// Requests are read whole, for the audit log; inserts larger than this
/// go over the native protocol.
const MAX_REQUEST: usize = 64 << 20;
/// `NETWORK_ERROR`, for a server the agent could not sign in to.
const NETWORK_ERROR: i32 = 210;

type Body = BoxBody<Bytes, hyper::Error>;

/// The native protocol: bytes both ways, under the agent's TLS.
pub(crate) async fn native<S>(
    db: &DbUpstream,
    mut client: S,
    session: &DbSession,
    identity: &Renewable,
    audit: &Auditor,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut upstream = match connect(db, identity, &session.db_user).await {
        Ok(upstream) => upstream,
        Err(err) => {
            audit.record(Event::new("db.session.failed").detail("reason", err.to_string()));
            let _ = client.write_all(&exception(NETWORK_ERROR, &format!("warp: {err}"))).await;
            let _ = client.shutdown().await;
            return Err(err);
        }
    };
    audit.record(Event::new("db.session.start"));
    let outcome = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    finish(audit, None, outcome.map(drop))
}

/// The HTTPS interface: one request at a time, each one on record.
pub(crate) async fn http<S>(
    db: &DbUpstream,
    mut client: S,
    session: &DbSession,
    identity: &Renewable,
    audit: &Auditor,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let first = match sender(db, identity, &session.db_user).await {
        Ok(first) => first,
        Err(err) => {
            audit.record(Event::new("db.session.failed").detail("reason", err.to_string()));
            let body = format!("warp: {err}\n");
            let head = format!(
                "HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = client.write_all(format!("{head}{body}").as_bytes()).await;
            let _ = client.shutdown().await;
            return Err(err);
        }
    };
    audit.record(Event::new("db.session.start"));
    let upstream = tokio::sync::Mutex::new(first);
    let queries = AtomicU64::new(0);
    let host = HeaderValue::from_str(&db.uri).map_err(|e| ProxyError::Config(e.to_string()))?;
    let user = HeaderValue::from_str(&session.db_user).map_err(|e| ProxyError::Upstream(e.to_string()))?;
    let service = hyper::service::service_fn(|req: Request<Incoming>| {
        let (upstream, queries, host, user) = (&upstream, &queries, &host, &user);
        async move {
            let (mut parts, body) = req.into_parts();
            let Ok(body) = Limited::new(body, MAX_REQUEST).collect().await else {
                let why = format!("warp: requests over HTTP are limited to {} MiB\n", MAX_REQUEST >> 20);
                return Ok::<_, std::convert::Infallible>(plain(StatusCode::PAYLOAD_TOO_LARGE, why));
            };
            let body = body.to_bytes();
            let (statement, cut) = statement(&parts, &body);
            if !statement.is_empty() {
                queries.fetch_add(1, Ordering::Relaxed);
                audit.query(&statement, cut);
            }
            parts.headers.remove(AUTHORIZATION);
            parts.headers.remove(KEY_HEADER);
            parts.headers.remove(TRANSFER_ENCODING);
            parts.headers.insert(USER_HEADER, user.clone());
            parts.headers.insert(CERTIFICATE_AUTH_HEADER, HeaderValue::from_static("on"));
            parts.headers.insert(HOST, host.clone());
            parts.headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
            parts.version = Version::HTTP_11;
            parts.uri = parts.uri.path_and_query().map_or_else(|| Uri::from_static("/"), |p| Uri::from(p.clone()));
            let request = Request::from_parts(parts, Full::new(body));
            let mut upstream = upstream.lock().await;
            if upstream.is_closed() {
                match sender(db, identity, &session.db_user).await {
                    Ok(again) => *upstream = again,
                    Err(err) => return Ok(plain(StatusCode::BAD_GATEWAY, format!("warp: {err}\n"))),
                }
            }
            Ok(match upstream.send_request(request).await {
                Ok(response) => response.map(BodyExt::boxed),
                Err(err) => plain(StatusCode::BAD_GATEWAY, format!("warp: database {}: {err}\n", db.name())),
            })
        }
    });
    let served = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(client), service).await;
    let outcome = served.map_err(|e| std::io::Error::other(e.to_string()));
    finish(audit, Some(queries.load(Ordering::Relaxed)), outcome)
}

fn finish(audit: &Auditor, queries: Option<u64>, outcome: std::io::Result<()>) -> Result<(), ProxyError> {
    let mut end = Event::new("db.session.end");
    if let Some(queries) = queries {
        end = end.detail("queries", queries);
    }
    // A client that just goes away is how most sessions end.
    let outcome = outcome.or_else(|err| match err.kind() {
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe => {
            Ok(())
        }
        _ => Err(err),
    });
    if let Err(err) = &outcome {
        end = end.detail("error", err.to_string());
    }
    audit.record(end);
    outcome.map_err(Into::into)
}

fn plain(status: StatusCode, text: String) -> Response<Body> {
    let body = Full::new(Bytes::from(text)).map_err(|never| match never {}).boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}

/// TLS to the server with a certificate for `db_user`.
async fn connect(db: &DbUpstream, identity: &Renewable, db_user: &str) -> Result<TlsStream<TcpStream>, ProxyError> {
    let (connector, server_name) = db.tls(identity, db_user).await?;
    let tcp = db.dial().await?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ProxyError::Upstream(format!("tls to database {}: {e}", db.name())))
}

/// An HTTP/1.1 connection to the server, signed in as `db_user`.
async fn sender(db: &DbUpstream, identity: &Renewable, db_user: &str) -> Result<SendRequest<Full<Bytes>>, ProxyError> {
    let stream = connect(db, identity, db_user).await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| ProxyError::Upstream(format!("database {}: {e}", db.name())))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// What a request asks the server to run: the `query` parameter, then
/// the body, which continues it or carries the data of an insert. Only
/// as much of the body as an audit event holds is unpacked; the flag says
/// there was more.
fn statement(parts: &http::request::Parts, body: &[u8]) -> (String, bool) {
    let from_url = parts
        .uri
        .query()
        .and_then(|q| url::form_urlencoded::parse(q.as_bytes()).find(|(key, _)| key == "query"))
        .map_or_default(|(_, value)| value.into_owned());
    let header = |name| parts.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let limit = MAX_AUDITED_QUERY as u64 + 1;
    let mut text = Vec::new();
    let unpacked = match header(CONTENT_ENCODING) {
        "" | "none" | "identity" => {
            text.extend_from_slice(&body[..body.len().min(MAX_AUDITED_QUERY + 1)]);
            true
        }
        "gzip" => flate2::read::GzDecoder::new(body).take(limit).read_to_end(&mut text).is_ok(),
        "deflate" => {
            flate2::read::ZlibDecoder::new(body).take(limit).read_to_end(&mut text).is_ok() || {
                text.clear();
                flate2::read::DeflateDecoder::new(body).take(limit).read_to_end(&mut text).is_ok()
            }
        }
        _ => false,
    };
    let cut = text.len() > MAX_AUDITED_QUERY || from_url.len() > MAX_AUDITED_QUERY;
    let from_body = if body.is_empty() {
        String::new()
    } else if !unpacked {
        format!("({} bytes, {})", body.len(), header(CONTENT_ENCODING))
    } else if header(CONTENT_TYPE) == "application/octet-stream" || std::str::from_utf8(&text).is_err() && !cut {
        format!("({} bytes of data)", body.len())
    } else {
        String::from_utf8_lossy(&text).into_owned()
    };
    let joined = match (from_url.is_empty(), from_body.is_empty()) {
        (false, false) => format!("{from_url} {from_body}"),
        (false, true) => from_url,
        (true, _) => from_body,
    };
    (joined, cut)
}

/// An `Exception` packet of the native protocol, which a client shows in
/// place of the server's greeting.
fn exception(code: i32, text: &str) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, value: &str) {
        let mut len = value.len();
        loop {
            let low = u8::try_from(len & 0x7f).expect("seven bits");
            len >>= 7;
            if len == 0 {
                out.push(low);
                break;
            }
            out.push(low | 0x80);
        }
        out.extend_from_slice(value.as_bytes());
    }
    let mut out = vec![2];
    out.extend_from_slice(&code.to_le_bytes());
    string(&mut out, "DB::Exception");
    string(&mut out, text);
    string(&mut out, "");
    out.push(0);
    out
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn parts(uri: &str, headers: &[(&str, &str)]) -> http::request::Parts {
        let mut request = Request::builder().uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(()).unwrap().into_parts().0
    }

    #[test]
    fn statements_come_from_the_url_and_the_body() {
        let url = parts("/?database=shop&query=SELECT%201", &[]);
        assert_eq!(statement(&url, b""), ("SELECT 1".into(), false));
        assert_eq!(statement(&parts("/", &[]), b"select 2"), ("select 2".into(), false));
        let insert = parts("/?query=INSERT+INTO+t+FORMAT+CSV", &[]);
        assert_eq!(statement(&insert, b"1,2\n"), ("INSERT INTO t FORMAT CSV 1,2\n".into(), false));
        assert_eq!(statement(&parts("/ping", &[]), b""), (String::new(), false), "nothing to record");
    }

    #[test]
    fn packed_and_binary_bodies_are_described() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"select 3").unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(statement(&parts("/", &[("content-encoding", "gzip")]), &gz), ("select 3".into(), false));
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib.write_all(b"select 4").unwrap();
        let zlib = zlib.finish().unwrap();
        assert_eq!(statement(&parts("/", &[("content-encoding", "deflate")]), &zlib), ("select 4".into(), false));
        let other = statement(&parts("/?query=q", &[("content-encoding", "zstd")]), b"\x28\xb5\x2f\xfd");
        assert_eq!(other, ("q (4 bytes, zstd)".into(), false));
        let native = statement(&parts("/?query=q", &[("content-type", "application/octet-stream")]), b"\x01\x02");
        assert_eq!(native, ("q (2 bytes of data)".into(), false));
        let long = "x".repeat(MAX_AUDITED_QUERY + 10);
        let (text, cut) = statement(&parts("/", &[]), long.as_bytes());
        assert!(cut && text.len() == MAX_AUDITED_QUERY + 1, "only what an event holds is kept, and marked");
    }

    #[test]
    fn a_refusal_is_a_native_exception() {
        let packet = exception(NETWORK_ERROR, "warp: no");
        assert_eq!(packet[..5], [2, 210, 0, 0, 0]);
        assert_eq!(packet[5], 13, "the name's length");
        assert!(packet.ends_with(b"\x08warp: no\x00\x00"));
        let long = exception(1, &"m".repeat(300));
        assert_eq!(long[19..21], [0xac, 0x02], "300 as a varint");
    }
}
