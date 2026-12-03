//! The opening of a PostgreSQL connection, which both ends of a database
//! session read: `wsh` to learn which user and database the client asks
//! for before the proxy authorises them, the agent to hold the client to
//! exactly that.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const PROTOCOL_3: u32 = 3;
pub const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;
const MAX_STARTUP: usize = 10_000;

/// SQLSTATE codes for the refusals Warp sends itself.
pub const AUTH_FAILED: &str = "28000";
pub const CONNECTION_FAILED: &str = "08006";
const PROTOCOL_VIOLATION: &str = "08P01";

/// What a client opens a connection with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum First {
    Startup(Startup),
    /// A request to cancel a running statement, passed on as it is.
    Cancel(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Startup {
    /// The whole message, length included, as the server gets it.
    pub raw: Vec<u8>,
    pub user: String,
    pub database: String,
}

/// Reads up to the client's startup message. A request for TLS or GSS
/// encryption on the way is declined: the connection is already inside
/// the proxy's TLS, and the client's own side of it is loopback.
pub async fn read_first<S>(client: &mut S) -> std::io::Result<First>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let invalid = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, why.to_owned());
    loop {
        let len = client.read_u32().await? as usize;
        if !(8..=MAX_STARTUP).contains(&len) {
            return Err(invalid("not a PostgreSQL startup message"));
        }
        let mut raw = vec![0u8; len];
        raw[..4].copy_from_slice(&u32::try_from(len).unwrap_or_default().to_be_bytes());
        client.read_exact(&mut raw[4..]).await?;
        let code = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        match code {
            SSL_REQUEST | GSSENC_REQUEST => {
                client.write_all(b"N").await?;
                client.flush().await?;
            }
            CANCEL_REQUEST => return Ok(First::Cancel(raw)),
            _ if code >> 16 == PROTOCOL_3 => {
                return parse_startup(raw).ok_or_else(|| invalid("startup message names no user"));
            }
            _ => {
                let refusal = error_response(PROTOCOL_VIOLATION, "unsupported PostgreSQL protocol version");
                let _ = client.write_all(&refusal).await;
                return Err(invalid("unsupported protocol version"));
            }
        }
    }
}

fn parse_startup(raw: Vec<u8>) -> Option<First> {
    let mut fields = raw.get(8..)?.split(|b| *b == 0).map(|f| String::from_utf8_lossy(f).into_owned());
    let (mut user, mut database) = (None, None);
    while let (Some(key), Some(value)) = (fields.next(), fields.next()) {
        match key.as_str() {
            "" => break,
            "user" => user = Some(value),
            "database" => database = Some(value),
            _ => {}
        }
    }
    let user = user.filter(|u| !u.is_empty())?;
    // The server opens the database named after the user when none is given.
    let database = database.filter(|d| !d.is_empty()).unwrap_or_else(|| user.clone());
    Some(First::Startup(Startup { raw, user, database }))
}

/// A startup message for `user` on `database`.
pub fn startup(user: &str, database: &str, application: &str) -> Vec<u8> {
    let mut body = (PROTOCOL_3 << 16).to_be_bytes().to_vec();
    for field in ["user", user, "database", database, "application_name", application] {
        body.extend_from_slice(field.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut raw = u32::try_from(body.len() + 4).unwrap_or_default().to_be_bytes().to_vec();
    raw.extend(body);
    raw
}

/// One protocol message: its type, its length, its body.
pub fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    out.extend_from_slice(&u32::try_from(body.len() + 4).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A fatal `ErrorResponse`, which clients print as the reason.
pub fn error_response(code: &str, text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [(b'S', "FATAL"), (b'V', "FATAL"), (b'C', code), (b'M', text)] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    message(b'E', &body)
}

/// The human-readable part of an `ErrorResponse` body.
pub fn error_message(body: &[u8]) -> String {
    body.split(|b| *b == 0)
        .find_map(|field| field.strip_prefix(b"M"))
        .map_or_else(|| "unknown error".to_owned(), |m| String::from_utf8_lossy(m).into_owned())
}

/// The SQLSTATE of an `ErrorResponse` body.
pub fn error_code(body: &[u8]) -> String {
    body.split(|b| *b == 0)
        .find_map(|field| field.strip_prefix(b"C"))
        .map_or_else(String::new, |c| String::from_utf8_lossy(c).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn startup_follows_a_declined_tls_request() {
        let (mut client, mut agent) = tokio::io::duplex(4096);
        let raw = startup("alice", "orders", "psql");
        let sent = raw.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&[0, 0, 0, 8]).await.unwrap();
            client.write_all(&SSL_REQUEST.to_be_bytes()).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'N');
            client.write_all(&sent).await.unwrap();
            client
        });
        let first = read_first(&mut agent).await.unwrap();
        assert_eq!(first, First::Startup(Startup { raw, user: "alice".into(), database: "orders".into() }));
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn startup_defaults_the_database_and_needs_a_user() {
        let (mut client, mut agent) = tokio::io::duplex(4096);
        client.write_all(&startup("alice", "", "psql")).await.unwrap();
        let First::Startup(startup) = read_first(&mut agent).await.unwrap() else { panic!("not a startup") };
        assert_eq!((startup.user.as_str(), startup.database.as_str()), ("alice", "alice"));

        client.write_all(&super::startup("", "orders", "psql")).await.unwrap();
        assert!(read_first(&mut agent).await.is_err());

        let (mut client, mut agent) = tokio::io::duplex(4096);
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(read_first(&mut agent).await.is_err(), "not PostgreSQL at all");

        let (mut client, mut agent) = tokio::io::duplex(4096);
        let mut cancel = vec![0, 0, 0, 16];
        cancel.extend_from_slice(&CANCEL_REQUEST.to_be_bytes());
        cancel.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        client.write_all(&cancel).await.unwrap();
        assert_eq!(read_first(&mut agent).await.unwrap(), First::Cancel(cancel));
    }

    #[test]
    fn errors_read_back() {
        let response = error_response(AUTH_FAILED, "no such user");
        assert_eq!(response[0], b'E');
        assert_eq!(u32::from_be_bytes(response[1..5].try_into().unwrap()) as usize, response.len() - 1);
        assert_eq!(error_message(&response[5..]), "no such user");
    }
}
