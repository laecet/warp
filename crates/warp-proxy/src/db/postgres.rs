//! PostgreSQL: the agent answers the client's startup itself, signs in to
//! the server over TLS with a certificate for the database user, hands the
//! server's answer back, and from then on copies messages both ways,
//! reading the statements out of the client's side for the audit log.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use warp_api::pg::{
    AUTH_FAILED, CONNECTION_FAILED, First, SSL_REQUEST, Startup, error_message, error_response, message, read_first,
};
use warp_types::{CreateDbUserMode, Event};

use super::{Auditor, DbSession, DbUpstream, MAX_AUDITED_QUERY, Retired};
use crate::ProxyError;
use crate::identity::Renewable;

/// Authentication and admin replies are small; anything larger is not one.
const MAX_REPLY: usize = 1 << 20;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn serve<S>(
    db: &DbUpstream,
    mut client: S,
    session: &DbSession,
    identity: &Renewable,
    audit: &Auditor,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let first = match tokio::time::timeout(STARTUP_TIMEOUT, read_first(&mut client)).await {
        Ok(first) => first?,
        Err(_) => return Err(ProxyError::Upstream("the client sent no startup message".into())),
    };
    let startup = match first {
        First::Cancel(raw) => {
            let mut upstream = connect(db, identity, &session.db_user).await?;
            upstream.write_all(&raw).await?;
            upstream.shutdown().await?;
            return Ok(());
        }
        First::Startup(startup) => startup,
    };
    match open(db, &mut client, session, identity, &startup, audit).await {
        Ok(upstream) => {
            audit.record(Event::new("db.session.start"));
            let (queries, outcome) = relay(client, upstream, audit).await;
            let mut end = Event::new("db.session.end").detail("queries", queries);
            if let Err(err) = &outcome {
                end = end.detail("error", err.to_string());
            }
            audit.record(end);
            outcome.map_err(Into::into)
        }
        Err(Refusal { code, message }) => {
            audit.record(Event::new("db.session.failed").detail("reason", message.clone()));
            let _ = client.write_all(&error_response(code, &message)).await;
            let _ = client.shutdown().await;
            Err(ProxyError::Upstream(message))
        }
    }
}

/// Why a connection did not start, as the client is told.
#[derive(Debug)]
struct Refusal {
    code: &'static str,
    message: String,
}

impl Refusal {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl From<std::io::Error> for Refusal {
    fn from(err: std::io::Error) -> Self {
        Self::new(CONNECTION_FAILED, format!("database connection failed: {err}"))
    }
}

impl From<ProxyError> for Refusal {
    fn from(err: ProxyError) -> Self {
        Self::new(CONNECTION_FAILED, err.to_string())
    }
}

/// Signs in to the server for the client and relays its answer, up to
/// the point where the server is ready for statements.
async fn open<S>(
    db: &DbUpstream,
    client: &mut S,
    session: &DbSession,
    identity: &Renewable,
    startup: &Startup,
    audit: &Auditor,
) -> Result<TlsStream<TcpStream>, Refusal>
where
    S: AsyncWrite + Unpin,
{
    // The proxy authorised one user on one database; the client's own
    // startup message must ask for exactly that.
    if startup.user != session.db_user || startup.database != session.db_name {
        return Err(Refusal::new(
            AUTH_FAILED,
            format!(
                "this connection is for user {:?} on database {:?}, not user {:?} on database {:?}",
                session.db_user, session.db_name, startup.user, startup.database
            ),
        ));
    }
    if session.create_user.creates() {
        activate(db, identity, session, audit).await?;
    }
    let mut upstream = connect(db, identity, &session.db_user).await?;
    upstream.write_all(&startup.raw).await?;
    upstream.flush().await?;
    loop {
        let (tag, body) = read_message(&mut upstream, MAX_REPLY).await?;
        match tag {
            b'R' if body.get(..4) == Some(&[0, 0, 0, 0]) => {
                client.write_all(&message(tag, &body)).await?;
                client.flush().await?;
                return Ok(upstream);
            }
            b'R' => {
                return Err(Refusal::new(
                    AUTH_FAILED,
                    format!(
                        "database {} asked for a password instead of accepting the certificate for {:?}; its pg_hba.conf needs a `hostssl … cert` rule and ssl_ca_file the cluster's db_client CA",
                        db.name(),
                        session.db_user
                    ),
                ));
            }
            b'E' => {
                let reason = error_message(&body);
                return Err(Refusal::new(AUTH_FAILED, format!("database {} refused: {reason}", db.name())));
            }
            // A protocol version negotiation or a notice: the client's to read.
            _ => client.write_all(&message(tag, &body)).await?,
        }
    }
}

/// Copies both ways until either side is done. Returns how many statements
/// the client sent.
async fn relay<S>(client: S, upstream: TlsStream<TcpStream>, audit: &Auditor) -> (u64, std::io::Result<()>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let queries = AtomicU64::new(0);
    let mut client_read = BufReader::new(client_read);
    let outcome = tokio::select! {
        r = statements(&mut client_read, &mut upstream_write, audit, &queries) => r,
        r = tokio::io::copy(&mut upstream_read, &mut client_write) => r.map(|_| ()),
    };
    let _ = upstream_write.shutdown().await;
    let _ = client_write.shutdown().await;
    let outcome = match outcome {
        // A killed session or a dropped client ends without a goodbye.
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        other => other,
    };
    (queries.load(Ordering::Relaxed), outcome)
}

/// The client's side: every message goes to the server unchanged; simple
/// queries and prepared statements are reported first.
async fn statements<R, W>(
    client: &mut BufReader<R>,
    upstream: &mut W,
    audit: &Auditor,
    queries: &AtomicU64,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let mut head = [0u8; 5];
        match client.read_exact(&mut head).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        }
        let tag = head[0];
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let Some(mut rest) = len.checked_sub(4) else {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message shorter than its length"));
        };
        upstream.write_all(&head).await?;
        if matches!(tag, b'Q' | b'P') {
            // Enough of the message to hold what the audit log keeps of it.
            let mut prefix = vec![0u8; rest.min(MAX_AUDITED_QUERY + 512)];
            client.read_exact(&mut prefix).await?;
            rest -= prefix.len();
            audit.query(&statement_text(tag, &prefix), rest > 0);
            queries.fetch_add(1, Ordering::Relaxed);
            upstream.write_all(&prefix).await?;
        }
        if rest > 0 {
            let mut body = (&mut *client).take(rest as u64);
            tokio::io::copy(&mut body, upstream).await?;
        }
        if client.buffer().is_empty() {
            upstream.flush().await?;
        }
        if tag == b'X' {
            upstream.flush().await?;
            return Ok(());
        }
    }
}

/// The SQL in a `Query` or `Parse` message: `Parse` names the statement
/// first.
fn statement_text(tag: u8, body: &[u8]) -> String {
    let sql =
        if tag == b'P' { body.iter().position(|b| *b == 0).map_or(&[][..], |end| &body[end + 1..]) } else { body };
    let sql = sql.iter().position(|b| *b == 0).map_or(sql, |end| &sql[..end]);
    String::from_utf8_lossy(sql).into_owned()
}

/// Connects to the server and starts TLS as `db_user`.
async fn connect(db: &DbUpstream, identity: &Renewable, db_user: &str) -> Result<TlsStream<TcpStream>, ProxyError> {
    let (connector, server_name) = db.tls(identity, db_user).await?;
    let mut tcp = db.dial().await?;
    tcp.write_all(&[0, 0, 0, 8]).await?;
    tcp.write_all(&SSL_REQUEST.to_be_bytes()).await?;
    match tcp.read_u8().await? {
        b'S' => {}
        _ => return Err(ProxyError::Upstream(format!("database {} does not accept TLS; set ssl = on", db.name()))),
    }
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ProxyError::Upstream(format!("tls to database {}: {e}", db.name())))
}

async fn read_message<R: AsyncRead + Unpin>(from: &mut R, max: usize) -> std::io::Result<(u8, Vec<u8>)> {
    let tag = from.read_u8().await?;
    let len = from.read_u32().await? as usize;
    let Some(len) = len.checked_sub(4).filter(|len| *len <= max) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message of an impossible length"));
    };
    let mut body = vec![0u8; len];
    from.read_exact(&mut body).await?;
    Ok((tag, body))
}

/// What the admin connection defines before it touches a user: the
/// `warp-auto-user` role, whose members are the users Warp created and
/// the only ones it ever changes, and procedures that live in `pg_temp`, so the admin user
/// needs no right on any schema and nothing stays behind. Names reach SQL
/// only through `FORMAT('%I')` inside them; this text is fixed.
const SETUP: &str = r#"
CREATE OR REPLACE PROCEDURE pg_temp.warp_setup()
LANGUAGE plpgsql
AS $$
BEGIN
    BEGIN
        CREATE ROLE "warp-auto-user";
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
        NULL;
    END;
    -- Since PostgreSQL 16 granting a role takes ADMIN on it.
    BEGIN
        EXECUTE FORMAT('GRANT "warp-auto-user" TO %I WITH ADMIN OPTION', current_user);
    EXCEPTION WHEN OTHERS THEN
        RAISE NOTICE 'warp-auto-user not granted to %: %', current_user, SQLERRM;
    END;
END;$$;

CREATE OR REPLACE PROCEDURE pg_temp.warp_deactivate_user(username varchar, INOUT state varchar DEFAULT '')
LANGUAGE plpgsql
AS $$
DECLARE
    role_ varchar;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid = to_regrole('"warp-auto-user"') AND member = to_regrole(QUOTE_IDENT(username))) THEN
        state := 'unmanaged';
    ELSIF EXISTS (SELECT FROM pg_stat_activity WHERE usename = username) THEN
        state := 'active';
    ELSE
        FOR role_ IN
            SELECT r.rolname FROM pg_roles r
            WHERE r.rolname NOT IN (username, 'warp-auto-user')
              AND r.oid IN (SELECT m.roleid FROM pg_auth_members m WHERE m.member = to_regrole(QUOTE_IDENT(username)))
        LOOP
            EXECUTE FORMAT('REVOKE %I FROM %I', role_, username);
        END LOOP;
        EXECUTE FORMAT('ALTER USER %I WITH NOLOGIN', username);
        state := 'disabled';
    END IF;
END;$$;

CREATE OR REPLACE PROCEDURE pg_temp.warp_delete_user(username varchar, INOUT state varchar DEFAULT '')
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid = to_regrole('"warp-auto-user"') AND member = to_regrole(QUOTE_IDENT(username))) THEN
        state := 'unmanaged';
    ELSIF EXISTS (SELECT FROM pg_stat_activity WHERE usename = username) THEN
        state := 'active';
    ELSE
        BEGIN
            EXECUTE FORMAT('DROP USER IF EXISTS %I', username);
            state := 'deleted';
        EXCEPTION WHEN SQLSTATE '2BP01' THEN
            -- It owns something, or something was granted to it: keep it, disabled.
            CALL pg_temp.warp_deactivate_user(username, state);
        END;
    END IF;
END;$$;

CREATE OR REPLACE PROCEDURE pg_temp.warp_activate_user(username varchar, roles varchar[])
LANGUAGE plpgsql
AS $$
DECLARE
    role_ varchar;
    cur_roles varchar[];
    state_ varchar;
BEGIN
    roles := COALESCE(roles, ARRAY[]::varchar[]);
    IF EXISTS (SELECT FROM pg_auth_members WHERE roleid = to_regrole('"warp-auto-user"') AND member = to_regrole(QUOTE_IDENT(username))) THEN
        IF EXISTS (SELECT FROM pg_stat_activity WHERE usename = username) THEN
            -- Connected already: only the roles those connections have.
            SELECT COALESCE(CAST(array_agg(rolname) AS varchar[]), ARRAY[]::varchar[]) INTO cur_roles
            FROM pg_auth_members JOIN pg_roles ON roleid = pg_roles.oid
            WHERE member = to_regrole(QUOTE_IDENT(username)) AND rolname != 'warp-auto-user';
            IF cardinality(roles) = cardinality(cur_roles) AND roles <@ cur_roles THEN
                RETURN;
            END IF;
            RAISE EXCEPTION SQLSTATE 'WP002' USING MESSAGE = 'the user has open connections and its roles have changed';
        END IF;
        -- Roles an agent that crashed never took away go first.
        CALL pg_temp.warp_deactivate_user(username, state_);
        EXECUTE FORMAT('ALTER USER %I WITH LOGIN', username);
    ELSE
        -- Fails for a name that is taken: nobody else's user is taken over.
        EXECUTE FORMAT('CREATE USER %I IN ROLE "warp-auto-user"', username);
    END IF;
    FOREACH role_ IN ARRAY roles
    LOOP
        EXECUTE FORMAT('GRANT %I TO %I', role_, username);
    END LOOP;
END;$$;

CALL pg_temp.warp_setup();
"#;

/// Raised by `warp_activate_user` when the roles of a connected user changed.
const ROLES_CHANGED: &str = "WP002";
const DUPLICATE_OBJECT: &str = "42710";
const VARCHAR: u32 = 1043;
const VARCHAR_ARRAY: u32 = 1015;
/// How often a step is tried again when the server says it clashed with
/// another transaction.
const ATTEMPTS: u32 = 10;

/// Why a statement of the admin connection failed.
#[derive(Debug)]
enum Failure {
    Server { code: String, message: String },
    Connection(std::io::Error),
}

impl Failure {
    fn code(&self) -> &str {
        match self {
            Failure::Server { code, .. } => code,
            Failure::Connection(_) => "",
        }
    }

    /// Serialization failures, deadlocks and two transactions changing the
    /// same role at once pass when tried again.
    fn passes(&self) -> bool {
        match self {
            Failure::Server { code, message } => {
                matches!(code.as_str(), "40001" | "40P01" | "23505" | "23P01")
                    || (code == "XX000" && message.contains("tuple concurrently updated"))
            }
            Failure::Connection(_) => false,
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Server { message, .. } => f.write_str(message),
            Failure::Connection(err) => write!(f, "connection: {err}"),
        }
    }
}

impl From<std::io::Error> for Failure {
    fn from(err: std::io::Error) -> Self {
        Failure::Connection(err)
    }
}

/// A `varchar[]` in the text form parameters travel in.
fn text_array(values: &[String]) -> String {
    let mut out = String::from("{");
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        for c in value.chars() {
            if matches!(c, '"' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
    }
    out.push('}');
    out
}

/// A connection as the database's admin user, with the procedures defined.
struct Admin {
    stream: TlsStream<TcpStream>,
}

impl Admin {
    async fn open(db: &DbUpstream, identity: &Renewable, session: &DbSession) -> Result<Self, ProxyError> {
        let admin = db.admin_user().ok_or_else(|| {
            ProxyError::Config(format!("database {} has no admin user to create users with", db.name()))
        })?;
        let database = db.admin_database().unwrap_or(&session.db_name);
        let refused =
            |why: String| ProxyError::Upstream(format!("admin user {admin:?} on database {}: {why}", db.name()));
        let mut stream = connect(db, identity, admin).await?;
        stream.write_all(&warp_api::pg::startup(admin, database, "warp")).await?;
        stream.flush().await?;
        loop {
            let (tag, body) = read_message(&mut stream, MAX_REPLY).await?;
            match tag {
                b'Z' => break,
                b'E' => return Err(refused(error_message(&body))),
                b'R' if body.get(..4) != Some(&[0, 0, 0, 0]) => {
                    return Err(refused(
                        "the database asked for a password instead of accepting the certificate".into(),
                    ));
                }
                _ => {}
            }
        }
        let mut admin = Self { stream };
        admin
            .retried(|| message(b'Q', &[SETUP.as_bytes(), &[0]].concat()))
            .await
            .map_err(|e| refused(e.to_string()))?;
        Ok(admin)
    }

    /// `CALL pg_temp.<procedure>(…)` with `params` bound, never spliced.
    /// Returns the procedure's `state`, when it has one.
    async fn call(&mut self, sql: &'static str, params: &[(u32, String)]) -> Result<Option<String>, Failure> {
        self.retried(|| bound(sql, params)).await
    }

    /// Sends what `request` builds and reads the answer, again while the
    /// server says the failure was a clash with another transaction.
    async fn retried(&mut self, request: impl Fn() -> Vec<u8>) -> Result<Option<String>, Failure> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            self.stream.write_all(&request()).await?;
            self.stream.flush().await?;
            let (mut state, mut failure) = (None, None);
            loop {
                let (tag, body) = read_message(&mut self.stream, MAX_REPLY).await?;
                match tag {
                    b'Z' => break,
                    b'E' if failure.is_none() => {
                        failure = Some(Failure::Server {
                            code: warp_api::pg::error_code(&body),
                            message: error_message(&body),
                        });
                    }
                    b'D' if state.is_none() => state = first_column(&body),
                    _ => {}
                }
            }
            match failure {
                None => return Ok(state),
                Some(failure) if failure.passes() && attempt < ATTEMPTS => {
                    tracing::debug!(error = %failure, attempt, "database user step clashed, trying again");
                    tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(7)) * 100)).await;
                }
                Some(failure) => return Err(failure),
            }
        }
    }

    async fn close(mut self) {
        let _ = self.stream.write_all(&message(b'X', &[])).await;
        let _ = self.stream.shutdown().await;
    }
}

/// Parse, Bind, Execute and Sync for one statement with text parameters.
fn bound(sql: &str, params: &[(u32, String)]) -> Vec<u8> {
    let count = u16::try_from(params.len()).expect("a handful of parameters").to_be_bytes();
    let mut parse = vec![0];
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&count);
    for (oid, _) in params {
        parse.extend_from_slice(&oid.to_be_bytes());
    }
    // The unnamed portal from the unnamed statement, everything as text.
    let mut bind = vec![0, 0, 0, 0];
    bind.extend_from_slice(&count);
    for (_, value) in params {
        bind.extend_from_slice(&u32::try_from(value.len()).expect("a short parameter").to_be_bytes());
        bind.extend_from_slice(value.as_bytes());
    }
    bind.extend_from_slice(&[0, 0]);
    [message(b'P', &parse), message(b'B', &bind), message(b'E', &[0, 0, 0, 0, 0]), message(b'S', &[])].concat()
}

/// Creates or re-enables the person's database user with exactly the
/// roles their Warp roles grant.
async fn activate(db: &DbUpstream, identity: &Renewable, session: &DbSession, audit: &Auditor) -> Result<(), Refusal> {
    let user = &session.db_user;
    let outcome = async {
        let mut admin = Admin::open(db, identity, session).await.map_err(|e| Refusal::new(AUTH_FAILED, e.to_string()))?;
        let params = [(VARCHAR, user.clone()), (VARCHAR_ARRAY, text_array(&session.roles))];
        let mut called = admin.call("CALL pg_temp.warp_activate_user($1, $2)", &params).await;
        // Two first connections at once: the other one created the user.
        if called.as_ref().is_err_and(|e| e.code() == DUPLICATE_OBJECT) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            called = admin.call("CALL pg_temp.warp_activate_user($1, $2)", &params).await;
        }
        admin.close().await;
        called.map(drop).map_err(|failure| {
            let why = match failure.code() {
                ROLES_CHANGED => format!(
                    "database user {user:?} has open connections with other roles than it gets now; close them all and connect again"
                ),
                DUPLICATE_OBJECT => format!("database user {user:?} exists and was not created by warp"),
                _ => format!("could not prepare database user {user:?}: {failure}"),
            };
            Refusal::new(AUTH_FAILED, why)
        })
    }
    .await;
    match &outcome {
        Ok(()) => audit.record(Event::new("db.user.created").detail("roles", session.roles.clone())),
        Err(refusal) => audit.record(Event::new("db.user.create.failed").detail("error", refusal.message.clone())),
    }
    outcome
}

/// Disables or drops a created user once no connection of theirs is left
/// on the server, as the mode their roles set says.
pub(crate) async fn retire(db: &DbUpstream, identity: &Renewable, session: &DbSession) -> Result<Retired, ProxyError> {
    if db.admin_user().is_none() {
        return Ok(Retired::Left);
    }
    let call = match session.create_user {
        CreateDbUserMode::Off => return Ok(Retired::Left),
        CreateDbUserMode::Keep => "CALL pg_temp.warp_deactivate_user($1, '')",
        CreateDbUserMode::BestEffortDrop => "CALL pg_temp.warp_delete_user($1, '')",
    };
    let failed = |e: Failure| ProxyError::Upstream(format!("database user {:?}: {e}", session.db_user));
    let mut admin = Admin::open(db, identity, session).await?;
    let mut retired = Retired::Left;
    // The connection just closed may take a moment to leave the server.
    for attempt in 0..3 {
        tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
        let state = admin.call(call, &[(VARCHAR, session.db_user.clone())]).await.map_err(failed)?;
        match state.as_deref() {
            Some("active") => continue,
            Some("disabled") => retired = Retired::Disabled,
            Some("deleted") => retired = Retired::Deleted,
            _ => {}
        }
        break;
    }
    admin.close().await;
    Ok(retired)
}

/// The first column of a `DataRow`, when it is not null.
fn first_column(body: &[u8]) -> Option<String> {
    let columns = u16::from_be_bytes([*body.first()?, *body.get(1)?]);
    if columns == 0 {
        return None;
    }
    let len = i32::from_be_bytes(body.get(2..6)?.try_into().ok()?);
    let len = usize::try_from(len).ok()?;
    Some(String::from_utf8_lossy(body.get(6..6 + len)?).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_are_read_out_of_query_and_parse() {
        assert_eq!(statement_text(b'Q', b"select 1\0"), "select 1");
        assert_eq!(statement_text(b'P', b"stmt1\0select $1\0\0\x01\0\0\0\x17"), "select $1");
        assert_eq!(statement_text(b'P', b"\0select 2\0\0\0"), "select 2");
        assert_eq!(statement_text(b'Q', b"select 'cut"), "select 'cut", "a statement cut short has no end");
    }

    #[test]
    fn rows_read_back() {
        assert_eq!(first_column(&[0, 1, 0, 0, 0, 5, b'f', b'a', b'l', b's', b'e']).as_deref(), Some("false"));
        assert_eq!(first_column(&[0, 1, 0xff, 0xff, 0xff, 0xff]), None, "a null");
    }

    #[test]
    fn names_travel_as_parameters() {
        assert_eq!(text_array(&[]), "{}");
        assert_eq!(text_array(&["readonly".into(), "a\"b\\c".into()]), r#"{"readonly","a\"b\\c"}"#);
        let sent = bound("CALL pg_temp.warp_activate_user($1, $2)", &[(VARCHAR, "o'brien\"; drop".into())]);
        assert_eq!(sent[0], b'P');
        let text = String::from_utf8_lossy(&sent);
        assert!(text.contains("CALL pg_temp.warp_activate_user($1, $2)\0"), "the statement is as written");
        assert!(text.contains("o'brien\"; drop"), "and the name goes beside it, untouched");
        assert!(!SETUP.contains('{'), "nothing is formatted into the procedures");
    }

    #[test]
    fn only_clashes_are_tried_again() {
        let server = |code: &str, message: &str| Failure::Server { code: code.into(), message: message.into() };
        assert!(server("40001", "could not serialize access").passes());
        assert!(server("XX000", "tuple concurrently updated").passes());
        assert!(!server("XX000", "something else").passes());
        assert!(!server(ROLES_CHANGED, "roles have changed").passes());
        assert!(!server(DUPLICATE_OBJECT, "role exists").passes());
    }
}
