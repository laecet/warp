//! SSH in the browser: a WebSocket carrying terminal bytes, bridged by the
//! proxy to the server's SSH port with the certificate the session holds.
//! The session is recorded, listed and killable like one from `wsh ssh`.

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use russh::ChannelMsg;
use serde::Deserialize;

use crate::ui::{Browser, early_response, terminal_session};
use crate::{ProxyError, ProxyState};

#[derive(Debug, Deserialize)]
pub struct TerminalQuery {
    pub login: String,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}

fn default_cols() -> u16 {
    80
}
fn default_rows() -> u16 {
    24
}

/// A resize message from the page; everything else on the socket is bytes.
#[derive(Debug, Deserialize)]
struct Control {
    resize: Option<Size>,
}

#[derive(Debug, Deserialize)]
struct Size {
    cols: u16,
    rows: u16,
}

pub async fn connect(
    State(state): State<Arc<ProxyState>>,
    Path(server): Path<String>,
    Query(query): Query<TerminalQuery>,
    browser: Browser,
    headers: axum::http::HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    // A WebSocket handshake carries no custom header, so the cookie alone
    // would let any same-site page open a shell; the Origin must be ours.
    let origin = headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !state.web.as_ref().is_some_and(|web| same_origin(origin, &web.url)) {
        return early_response(StatusCode::FORBIDDEN, "the terminal opens only from the console");
    }
    let session = match terminal_session(&state, &browser).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let target = match state.servers.get(&server).await {
        Ok(Some(target)) => target,
        Ok(None) => return early_response(StatusCode::NOT_FOUND, format!("no server {server:?}")),
        Err(err) => return early_response(err.status(), err.to_string()),
    };
    let checker = match state.roles.checker(&session.identity).await {
        Ok(checker) => checker,
        Err(err) => return early_response(err.status(), err.to_string()),
    };
    if let Err(err) = checker.check_server(&target, &query.login) {
        state.audit(
            warp_types::Event::new("access.denied")
                .user(&session.identity.username)
                .detail("kind", "server")
                .detail("target", server.clone())
                .detail("login", query.login.clone())
                .detail("reason", err.to_string()),
        );
        return early_response(StatusCode::FORBIDDEN, err.to_string());
    }
    let Some(creds) = session.ssh.as_ref() else {
        return early_response(StatusCode::FORBIDDEN, "no ssh credentials");
    };
    let key = match russh::keys::PrivateKey::from_openssh(creds.key.as_bytes()) {
        Ok(key) => Arc::new(key),
        Err(err) => return early_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };
    let cert = match creds.cert.as_deref().map(russh::keys::Certificate::from_openssh) {
        Some(Ok(cert)) => cert,
        Some(Err(err)) => return early_response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        None => return early_response(StatusCode::FORBIDDEN, "your roles grant no Unix logins"),
    };
    let user = session.identity.username.clone();
    let login = query.login.clone();
    upgrade.on_upgrade(move |socket| async move {
        let record = match state.begin_session(warp_types::SessionKind::Ssh, &user, &login, &server).await {
            Ok(record) => record,
            Err(err) => {
                tracing::warn!(error = %err, "could not start terminal session");
                return;
            }
        };
        let id = record.metadata.name.clone();
        tracing::info!(%user, %server, %login, session = %id, "terminal session opened");
        let run_state = state.clone();
        let run_target = target.clone();
        let task = tokio::spawn(async move {
            if let Err(err) = run(&run_state, socket, &run_target, &login, key, cert, query.cols, query.rows).await {
                tracing::info!(error = %err, "terminal session ended with error");
            }
        });
        state.active.insert(record.clone(), task.abort_handle());
        let _ = task.await;
        if state.active.remove(&id).is_some() {
            tracing::info!(%user, %server, session = %id, "terminal session closed");
            state.end_session(&record, "closed").await;
        }
    })
}

/// Whether two URLs name the same origin (scheme, host and port).
fn same_origin(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin() && a.origin().is_tuple(),
        _ => false,
    }
}

/// Accepts whatever host key the server presents: the bytes arrive over
/// the proxy's mutually authenticated tunnel, which is the host identity.
struct TrustTunnel;

impl russh::client::Handler for TrustTunnel {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        std::future::ready(Ok(true))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run(
    state: &ProxyState,
    mut socket: WebSocket,
    target: &warp_types::Server,
    login: &str,
    key: Arc<russh::keys::PrivateKey>,
    cert: russh::keys::Certificate,
    cols: u16,
    rows: u16,
) -> Result<(), ProxyError> {
    let stream = state.open_ssh(target).await?;
    let config = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect_stream(config, stream, TrustTunnel).await.map_err(|e| ssh_err(&e))?;
    let auth = handle.authenticate_openssh_cert(login, key, cert).await.map_err(|e| ssh_err(&e))?;
    if !auth.success() {
        let _ = socket.send(Message::Text("\r\nthe server rejected the certificate\r\n".into())).await;
        return Err(ProxyError::Unauthenticated("ssh certificate rejected by the server".into()));
    }
    let mut channel = handle.channel_open_session().await.map_err(|e| ssh_err(&e))?;
    channel
        .request_pty(true, "xterm-256color", u32::from(cols), u32::from(rows), 0, 0, &[])
        .await
        .map_err(|e| ssh_err(&e))?;
    channel.request_shell(true).await.map_err(|e| ssh_err(&e))?;

    loop {
        tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Binary(bytes))) => channel.data(&bytes[..]).await.map_err(|e| ssh_err(&e))?,
                Some(Ok(Message::Text(text))) => {
                    if let Ok(Control { resize: Some(size) }) = serde_json::from_str::<Control>(&text) {
                        channel.window_change(u32::from(size.cols), u32::from(size.rows), 0, 0).await.map_err(|e| ssh_err(&e))?;
                    }
                }
                None | Some(Ok(Message::Close(_)) | Err(_)) => {
                    let _ = channel.eof().await;
                    return Ok(());
                }
                Some(Ok(_)) => {}
            },
            msg = channel.wait() => match msg {
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                    if socket.send(Message::Binary(bytes::Bytes::copy_from_slice(&data))).await.is_err() {
                        let _ = channel.eof().await;
                        return Ok(());
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    let _ = socket.send(Message::Text(format!("\r\n[exit status {exit_status}]\r\n").into())).await;
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    let _ = socket.send(Message::Close(None)).await;
                    return Ok(());
                }
                Some(_) => {}
            },
        }
    }
}

fn ssh_err(err: &russh::Error) -> ProxyError {
    ProxyError::Upstream(format!("ssh: {err}"))
}
