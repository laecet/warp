use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use russh::server::{Auth, Handle, Handler, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use warp_ca::{Identity, Key, PublicKey};

use crate::auth::{Policy, authorize};
use crate::recording::Recorder;
use crate::{Error, Result};

pub struct SshServerConfig {
    /// Signs the server's host key.
    pub host_key: Key,
    /// User CAs whose certificates are accepted.
    pub user_cas: Vec<PublicKey>,
    pub hostname: String,
    pub policy: Policy,
    /// Directory for session recordings; none to skip recording.
    pub recordings: Option<PathBuf>,
    /// Called with each finished recording, e.g. to upload it.
    pub on_recording: Option<crate::recording::RecordingHook>,
}

impl std::fmt::Debug for SshServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshServerConfig")
            .field("hostname", &self.hostname)
            .field("policy", &self.policy)
            .field("recordings", &self.recordings)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct SshServer {
    config: Arc<SshServerConfig>,
    russh: Arc<russh::server::Config>,
}

impl SshServer {
    pub fn new(config: SshServerConfig) -> Result<Self> {
        let russh = russh::server::Config {
            keys: vec![host_key(&config.host_key)?],
            auth_rejection_time: std::time::Duration::from_secs(1),
            inactivity_timeout: Some(std::time::Duration::from_secs(3600)),
            ..Default::default()
        };
        Ok(Self { config: Arc::new(config), russh: Arc::new(russh) })
    }

    pub fn config(&self) -> &SshServerConfig {
        &self.config
    }

    /// Serves one connection, whatever transport delivered it.
    pub async fn serve_stream<S>(&self, stream: S, peer: String) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let handler = Connection {
            config: self.config.clone(),
            peer,
            login: None,
            identity: None,
            port_forwarding: false,
            agent_forwarding: false,
            remote_forwards: HashMap::new(),
            agent: None,
            channels: HashMap::new(),
        };
        let session = russh::server::run_stream(self.russh.clone(), stream, handler)
            .await
            .map_err(|e| Error::Session(e.to_string()))?;
        session.await.map_err(|e| Error::Session(e.to_string()))
    }

    /// Accepts TCP connections on `listener` forever.
    pub async fn listen(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        loop {
            // Running out of descriptors or an aborted handshake is not a
            // reason to stop listening.
            let (stream, addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(err) => {
                    tracing::warn!(error = %err, "ssh accept failed; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(err) = server.serve_stream(stream, addr.to_string()).await {
                    tracing::debug!(peer = %addr, error = %err, "ssh connection ended");
                }
            });
        }
    }
}

struct Connection {
    config: Arc<SshServerConfig>,
    peer: String,
    login: Option<String>,
    identity: Option<Identity>,
    /// Whether the certificate carries `permit-port-forwarding`.
    port_forwarding: bool,
    /// Whether the certificate carries `permit-agent-forwarding`.
    agent_forwarding: bool,
    /// `ssh -R` listeners, by (address, port), ended with the connection.
    remote_forwards: HashMap<(String, u32), tokio::task::AbortHandle>,
    /// The agent socket offered to sessions, removed with the connection.
    agent: Option<AgentSocket>,
    channels: HashMap<ChannelId, ChannelState>,
}

#[derive(Default)]
struct ChannelState {
    term: Option<String>,
    size: (u16, u16),
    env: Vec<(String, String)>,
    pty: Option<pty_process::Pty>,
    pts: Option<pty_process::Pts>,
    input: Option<Arc<Mutex<Input>>>,
    /// The process behind the channel, to hang up on when the channel or
    /// the connection goes away before it exits.
    pid: Option<i32>,
}

/// Tells a session's process the terminal is gone, as sshd does.
fn hang_up(pid: i32) {
    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGHUP);
}

enum Input {
    Pty(pty_process::OwnedWritePty, Option<Recorder>),
    /// `None` once the client sent EOF: dropping the handle is what closes
    /// the pipe, since `shutdown` on a child's stdin is a no-op.
    Pipe(Option<tokio::process::ChildStdin>),
}

#[allow(clippy::unused_async_trait_impl)]
impl Handler for Connection {
    type Error = Error;

    async fn auth_openssh_certificate(&mut self, user: &str, certificate: &russh::keys::Certificate) -> Result<Auth> {
        let certificate = match convert_certificate(certificate) {
            Ok(cert) => cert,
            Err(err) => {
                tracing::warn!(peer = %self.peer, login = user, error = %err, "unreadable certificate");
                return Ok(Auth::reject());
            }
        };
        match authorize(&certificate, &self.config.user_cas, user, &self.config.policy, Utc::now()) {
            Ok(identity) => {
                tracing::info!(peer = %self.peer, user = %identity.username, login = user, "ssh login");
                self.login = Some(user.to_owned());
                self.identity = Some(identity);
                self.port_forwarding = certificate.extensions().contains_key("permit-port-forwarding");
                self.agent_forwarding = certificate.extensions().contains_key("permit-agent-forwarding");
                Ok(Auth::Accept)
            }
            Err(err) => {
                tracing::warn!(peer = %self.peer, login = user, error = %err, "ssh login rejected");
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_publickey(&mut self, _user: &str, _key: &russh::keys::PublicKey) -> Result<Auth> {
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        self.channels.insert(channel.id(), ChannelState::default());
        reply.accept().await;
        Ok(())
    }

    /// `ssh -R`: listen here and hand each connection to the client.
    async fn tcpip_forward(&mut self, address: &str, port: &mut u32, session: &mut Session) -> Result<bool> {
        let user = self.identity.as_ref().map_or_default(|i| i.username.clone());
        if !self.port_forwarding {
            tracing::info!(peer = %self.peer, %user, address, port = *port, "remote forwarding not permitted by certificate");
            return Ok(false);
        }
        let bind = if address.is_empty() || address == "localhost" { "127.0.0.1" } else { address };
        let listener = match tokio::net::TcpListener::bind((bind, u16::try_from(*port).unwrap_or_default())).await {
            Ok(listener) => listener,
            Err(err) => {
                tracing::info!(peer = %self.peer, %user, address, port = *port, error = %err, "remote forward bind failed");
                return Ok(false);
            }
        };
        *port = u32::from(listener.local_addr().map_or_default(|a| a.port()));
        tracing::info!(peer = %self.peer, %user, address, port = *port, "remote forward opened");
        let handle = session.handle();
        let (connected, connected_port) = (address.to_owned(), *port);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, from)) = listener.accept().await else { break };
                let Ok(channel) = handle
                    .channel_open_forwarded_tcpip(
                        connected.clone(),
                        connected_port,
                        from.ip().to_string(),
                        u32::from(from.port()),
                    )
                    .await
                else {
                    break;
                };
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                });
            }
        });
        if let Some(old) = self.remote_forwards.insert((address.to_owned(), *port), task.abort_handle()) {
            old.abort();
        }
        Ok(true)
    }

    async fn cancel_tcpip_forward(&mut self, address: &str, port: u32, _session: &mut Session) -> Result<bool> {
        match self.remote_forwards.remove(&(address.to_owned(), port)) {
            Some(task) => {
                task.abort();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// `ssh -A`: a Unix socket in a private directory that relays agent
    /// requests to the client.
    async fn agent_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<bool> {
        let user = self.identity.as_ref().map_or_default(|i| i.username.clone());
        if !self.agent_forwarding {
            tracing::info!(peer = %self.peer, %user, "agent forwarding not permitted by certificate");
            return Ok(false);
        }
        if self.agent.is_none() {
            let login = self.login.clone().unwrap_or_default();
            match AgentSocket::open(&login, session.handle()) {
                Ok(socket) => {
                    tracing::info!(peer = %self.peer, %user, path = %socket.path.display(), "agent forwarding opened");
                    self.agent = Some(socket);
                }
                Err(err) => {
                    tracing::warn!(peer = %self.peer, %user, error = %err, "agent forwarding failed");
                    return Ok(false);
                }
            }
        }
        let path = self.agent.as_ref().map_or_default(|a| a.path.to_string_lossy().into_owned());
        self.channels.entry(channel).or_default().env.push(("SSH_AUTH_SOCK".into(), path));
        Ok(true)
    }

    /// `sftp`: OpenSSH's `sftp-server` as the login user, over pipes.
    async fn subsystem_request(&mut self, channel: ChannelId, name: &str, session: &mut Session) -> Result<()> {
        if name != "sftp" {
            return session.channel_failure(channel).map_err(|e| Error::Session(e.to_string()));
        }
        let Some(program) = sftp_server() else {
            tracing::warn!(peer = %self.peer, "sftp requested but no sftp-server binary found");
            return session.channel_failure(channel).map_err(|e| Error::Session(e.to_string()));
        };
        let launch = self.launch(channel, program, vec![])?;
        let (input, pid) = spawn_piped(&launch, session.handle(), channel)?;
        let state = self.channels.get_mut(&channel).ok_or_else(|| Error::Session("unknown channel".into()))?;
        state.input = Some(input);
        state.pid = pid;
        session.channel_success(channel).map_err(|e| Error::Session(e.to_string()))
    }

    /// `ssh -L`: a TCP connection from this host, when the certificate
    /// permits forwarding.
    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        let user = self.identity.as_ref().map_or_default(|i| i.username.clone());
        if !self.port_forwarding {
            tracing::info!(peer = %self.peer, %user, host = host_to_connect, port = port_to_connect, "port forwarding not permitted by certificate");
            reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await;
            return Ok(());
        }
        let port = u16::try_from(port_to_connect).unwrap_or_default();
        let (peer, host) = (self.peer.clone(), host_to_connect.to_owned());
        // Connecting may take a while (or time out); do it off the session
        // loop so other channels keep flowing.
        tokio::spawn(async move {
            let connect = tokio::net::TcpStream::connect((host.as_str(), port));
            match tokio::time::timeout(std::time::Duration::from_secs(20), connect).await {
                Ok(Ok(mut tcp)) => {
                    tracing::info!(%peer, %user, %host, port, "port forward opened");
                    reply.accept().await;
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                }
                Ok(Err(err)) => {
                    tracing::info!(%peer, %user, %host, port, error = %err, "port forward failed");
                    reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                }
                Err(_) => {
                    tracing::info!(%peer, %user, %host, port, "port forward timed out");
                    reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<()> {
        let state = self.channels.entry(channel).or_default();
        let (pty, pts) = pty_process::open().map_err(|e| Error::Session(e.to_string()))?;
        let size = (dimension(col_width, 80), dimension(row_height, 24));
        pty.resize(pty_process::Size::new(size.1, size.0)).map_err(|e| Error::Session(e.to_string()))?;
        state.term = Some(term.to_owned());
        state.size = size;
        state.pty = Some(pty);
        state.pts = Some(pts);
        session.channel_success(channel).map_err(|e| Error::Session(e.to_string()))
    }

    async fn env_request(&mut self, channel: ChannelId, name: &str, value: &str, session: &mut Session) -> Result<()> {
        // Like sshd's AcceptEnv: locale and time zone only. Anything that
        // decides what runs or who the session is comes from the server.
        if let Some(state) = self.channels.get_mut(&channel)
            && (name == "LANG" || name == "LANGUAGE" || name == "TZ" || name == "COLORTERM" || name.starts_with("LC_"))
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            state.env.push((name.to_owned(), value.to_owned()));
        }
        session.channel_success(channel).map_err(|e| Error::Session(e.to_string()))
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
        self.start(channel, None, session)
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<()> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.start(channel, Some(command), session)
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<()> {
        let (cols, rows) = (dimension(col_width, 80), dimension(row_height, 24));
        if let Some(state) = self.channels.get(&channel) {
            if let Some(pty) = &state.pty {
                let _ = pty.resize(pty_process::Size::new(rows, cols));
            }
            if let Some(input) = &state.input
                && let Input::Pty(writer, recorder) = &mut *input.lock().await
            {
                let _ = writer.resize(pty_process::Size::new(rows, cols));
                if let Some(recorder) = recorder {
                    recorder.resize(cols, rows);
                }
            }
        }
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], _session: &mut Session) -> Result<()> {
        if let Some(input) = self.channels.get(&channel).and_then(|s| s.input.clone()) {
            let mut guard = input.lock().await;
            match &mut *guard {
                Input::Pty(writer, _) => {
                    let _ = writer.write_all(data).await;
                }
                Input::Pipe(Some(stdin)) => {
                    let _ = stdin.write_all(data).await;
                }
                Input::Pipe(None) => {}
            }
        }
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, _session: &mut Session) -> Result<()> {
        if let Some(input) = self.channels.get(&channel).and_then(|s| s.input.clone())
            && let Input::Pipe(stdin) = &mut *input.lock().await
        {
            drop(stdin.take());
        }
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _session: &mut Session) -> Result<()> {
        if let Some(state) = self.channels.remove(&channel)
            && let Some(pid) = state.pid
        {
            hang_up(pid);
        }
        Ok(())
    }
}

/// Everything a session needs to launch the user's shell.
struct Launch {
    shell: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    dir: std::path::PathBuf,
    switch_to: Option<(u32, u32)>,
    login: String,
}

/// Switching uid alone drops every supplementary group (`sudo`, `docker`,
/// …); `initgroups` in the child, before exec, restores the login's groups
/// like a real login would. This is the one place the crate needs `unsafe`:
/// a pre-exec hook runs between fork and exec, and the hook only calls
/// `initgroups` with a C string it owns.
fn with_groups(login: &str, gid: u32) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
    let login = std::ffi::CString::new(login).unwrap_or_default();
    move || {
        // SAFETY: `login` is a valid NUL-terminated string owned by the
        // closure; `initgroups` reads it and the gid and touches nothing else.
        // `gid_t` is an int on macOS and unsigned on Linux; the value fits both.
        #[allow(unsafe_code, clippy::cast_possible_wrap)]
        let rc = unsafe { libc::initgroups(login.as_ptr(), gid as _) };
        if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }
}

impl Connection {
    /// Starts the user's shell, or `command` through it, in the PTY when
    /// one was requested and over pipes otherwise.
    fn start(&mut self, channel: ChannelId, command: Option<String>, session: &mut Session) -> Result<()> {
        let args = match command {
            Some(c) => vec!["-c".to_owned(), c],
            None => vec!["-l".to_owned()],
        };
        let shell = self.login_user()?.shell;
        let launch = self.launch(channel, shell, args)?;
        let identity = self.identity.clone().ok_or_else(|| Error::Session("not authenticated".into()))?;
        let login = self.login.clone().unwrap_or_default();
        let state = self.channels.get_mut(&channel).ok_or_else(|| Error::Session("unknown channel".into()))?;
        let handle = session.handle();

        let input = match (state.pty.take(), state.pts.take()) {
            (Some(pty), Some(pts)) => {
                let term = state.term.clone().unwrap_or_else(|| "xterm".into());
                let recorder = self.config.recordings.as_ref().and_then(|dir| {
                    match Recorder::start(
                        dir,
                        &identity.username,
                        &login,
                        &self.config.hostname,
                        state.size.0,
                        state.size.1,
                        &term,
                        self.config.on_recording.clone(),
                    ) {
                        Ok(rec) => {
                            tracing::info!(path = %rec.path().display(), "recording session");
                            Some(rec)
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "could not start recording");
                            None
                        }
                    }
                });
                spawn_pty(&launch, &term, pty, pts, recorder, handle, channel)?
            }
            _ => spawn_piped(&launch, handle, channel)?,
        };
        let state = self.channels.get_mut(&channel).ok_or_else(|| Error::Session("unknown channel".into()))?;
        state.input = Some(input.0);
        state.pid = input.1;
        session.channel_success(channel).map_err(|e| Error::Session(e.to_string()))
    }

    /// The Unix account sessions on this connection run as: the login's
    /// passwd entry, or this process under `Policy::Process`.
    fn login_user(&self) -> Result<Account> {
        let login = self.login.clone().ok_or_else(|| Error::Session("not authenticated".into()))?;
        if matches!(self.config.policy, Policy::Process) {
            return Account::process();
        }
        let user = nix::unistd::User::from_name(&login)
            .map_err(|e| Error::Session(e.to_string()))?
            .ok_or_else(|| Error::LoginNotAllowed(login.clone()))?;
        Ok(Account {
            uid: user.uid,
            gid: user.gid,
            home: user.dir.clone(),
            dir: user.dir,
            shell: shell_or_sh(&user.shell),
        })
    }

    /// Everything needed to run `program` for this channel as the login.
    fn launch(&mut self, channel: ChannelId, program: String, args: Vec<String>) -> Result<Launch> {
        let account = self.login_user()?;
        let login = self.login.clone().unwrap_or_default();
        let identity = self.identity.clone().ok_or_else(|| Error::Session("not authenticated".into()))?;
        let state = self.channels.get_mut(&channel).ok_or_else(|| Error::Session("unknown channel".into()))?;
        let euid = nix::unistd::geteuid();
        let switch_to = (euid.is_root() && account.uid != euid).then(|| (account.uid.as_raw(), account.gid.as_raw()));
        // Client variables first: a later `env` call wins, so nothing the
        // client sends can override what identifies the session.
        let mut env: Vec<(String, String)> = std::mem::take(&mut state.env);
        env.extend([
            ("HOME".to_owned(), account.home.to_string_lossy().into_owned()),
            ("USER".to_owned(), login.clone()),
            ("LOGNAME".to_owned(), login.clone()),
            ("SHELL".to_owned(), account.shell),
            ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".to_owned()),
            ("WARP_USER".to_owned(), identity.username),
        ]);
        Ok(Launch { shell: program, args, env, dir: account.dir, switch_to, login })
    }
}

/// The Unix account a session runs as, and where it starts.
struct Account {
    uid: nix::unistd::Uid,
    gid: nix::unistd::Gid,
    home: PathBuf,
    dir: PathBuf,
    shell: String,
}

impl Account {
    /// This process: a container may run as a uid without a passwd entry,
    /// so nothing here needs one. Sessions start in the working directory,
    /// which is the project when the container was set up for it.
    fn process() -> Result<Self> {
        let uid = nix::unistd::getuid();
        let entry = nix::unistd::User::from_uid(uid).map_err(|e| Error::Session(e.to_string()))?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(|| entry.as_ref().map(|u| u.dir.clone()))
            .unwrap_or_else(|| PathBuf::from("/"));
        let dir = std::env::current_dir().unwrap_or_else(|_| home.clone());
        let shell = entry.as_ref().map_or_else(|| "/bin/sh".to_owned(), |u| shell_or_sh(&u.shell));
        Ok(Self { uid, gid: nix::unistd::getgid(), home, dir, shell })
    }
}

fn shell_or_sh(shell: &std::path::Path) -> String {
    let shell = shell.to_string_lossy().into_owned();
    if shell.is_empty() { "/bin/sh".to_owned() } else { shell }
}

impl Drop for Connection {
    fn drop(&mut self) {
        for task in self.remote_forwards.values() {
            task.abort();
        }
        for state in self.channels.values() {
            if let Some(pid) = state.pid {
                hang_up(pid);
            }
        }
    }
}

/// Candidate locations of OpenSSH's `sftp-server`.
fn sftp_server() -> Option<String> {
    if let Ok(path) = std::env::var("WARP_SFTP_SERVER") {
        return Some(path);
    }
    [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists())
    .map(str::to_owned)
}

/// A Unix socket relaying agent requests to the client, in a directory
/// only the login user can enter.
struct AgentSocket {
    path: std::path::PathBuf,
    dir: std::path::PathBuf,
    task: tokio::task::AbortHandle,
}

impl AgentSocket {
    fn open(login: &str, handle: Handle) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("warp-agent-{}-{:08x}", std::process::id(), rand_u32()));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let path = dir.join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&path)?;
        if nix::unistd::geteuid().is_root()
            && let Ok(Some(user)) = nix::unistd::User::from_name(login)
        {
            for p in [&dir, &path] {
                nix::unistd::chown(p, Some(user.uid), Some(user.gid)).map_err(std::io::Error::other)?;
            }
        }
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut unix, _)) = listener.accept().await else { break };
                let Ok(channel) = handle.channel_open_agent().await else { break };
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut unix).await;
                });
            }
        });
        Ok(Self { path, dir, task: task.abort_handle() })
    }
}

impl Drop for AgentSocket {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn rand_u32() -> u32 {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    nanos.rotate_left(7) ^ std::process::id()
}

fn spawn_pty(
    launch: &Launch,
    term: &str,
    pty: pty_process::Pty,
    pts: pty_process::Pts,
    recorder: Option<Recorder>,
    handle: Handle,
    channel: ChannelId,
) -> Result<(Arc<Mutex<Input>>, Option<i32>)> {
    let mut cmd = pty_process::Command::new(&launch.shell).args(&launch.args).env_clear().current_dir(&launch.dir);
    for (k, v) in &launch.env {
        cmd = cmd.env(k, v);
    }
    cmd = cmd.env("TERM", term);
    if let Some((uid, gid)) = launch.switch_to {
        cmd = cmd.uid(uid).gid(gid);
        // SAFETY: the hook is async-signal-safe (see `with_groups`).
        #[allow(unsafe_code)]
        {
            cmd = unsafe { cmd.pre_exec(with_groups(&launch.login, gid)) };
        }
    }
    let mut child = cmd.spawn(pts).map_err(|e| Error::Session(format!("spawn {}: {e}", launch.shell)))?;
    let pid = child.id().and_then(|p| i32::try_from(p).ok());
    let (mut reader, writer) = pty.into_split();
    let input = Arc::new(Mutex::new(Input::Pty(writer, recorder)));
    let shared = input.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Input::Pty(_, Some(recorder)) = &mut *shared.lock().await {
                        recorder.output(&buf[..n]);
                    }
                    if handle.data(channel, bytes::Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        // The client is gone: hang up rather than leave a
                        // shell running against a terminal nobody reads.
                        if let Some(pid) = child.id() {
                            hang_up(i32::try_from(pid).unwrap_or_default());
                        }
                        break;
                    }
                }
            }
        }
        finish(&handle, channel, child.wait().await.ok().and_then(|s| s.code())).await;
    });
    Ok((input, pid))
}

fn spawn_piped(launch: &Launch, handle: Handle, channel: ChannelId) -> Result<(Arc<Mutex<Input>>, Option<i32>)> {
    let mut cmd = tokio::process::Command::new(&launch.shell);
    cmd.args(&launch.args)
        .env_clear()
        .envs(launch.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .current_dir(&launch.dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some((uid, gid)) = launch.switch_to {
        cmd.uid(uid).gid(gid);
        // SAFETY: the hook is async-signal-safe (see `with_groups`).
        #[allow(unsafe_code)]
        {
            unsafe { cmd.pre_exec(with_groups(&launch.login, gid)) };
        }
    }
    let mut child = cmd.spawn().map_err(|e| Error::Session(format!("spawn {}: {e}", launch.shell)))?;
    let pid = child.id().and_then(|p| i32::try_from(p).ok());
    let stdin = child.stdin.take().ok_or_else(|| Error::Session("no stdin".into()))?;
    let mut stdout = child.stdout.take().ok_or_else(|| Error::Session("no stdout".into()))?;
    let mut stderr = child.stderr.take().ok_or_else(|| Error::Session("no stderr".into()))?;
    let err_handle = handle.clone();
    let stderr_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 || err_handle.extended_data(channel, 1, bytes::Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok(n) = stdout.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if handle.data(channel, bytes::Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                let _ = child.start_kill();
                break;
            }
        }
        let status = child.wait().await.ok().and_then(|s| s.code());
        // stderr's last chunk must land before the exit status closes the channel.
        let _ = stderr_task.await;
        finish(&handle, channel, status).await;
    });
    Ok((Arc::new(Mutex::new(Input::Pipe(Some(stdin)))), pid))
}

/// Clients without a terminal send 0x0; the shell still needs a size.
fn dimension(value: u32, default: u16) -> u16 {
    match u16::try_from(value) {
        Ok(0) | Err(_) => default,
        Ok(v) => v,
    }
}

/// russh and warp-ca pin different `ssh-key` releases; the OpenSSH text
/// encoding is the same in both, so types cross through it.
fn convert_certificate(cert: &russh::keys::Certificate) -> Result<ssh_key::Certificate> {
    let text = cert.to_openssh().map_err(|e| Error::Certificate(e.to_string()))?;
    ssh_key::Certificate::from_openssh(&text).map_err(|e| Error::Certificate(e.to_string()))
}

fn host_key(key: &Key) -> Result<russh::keys::PrivateKey> {
    let text = key.to_openssh_private().map_err(|e| Error::Session(e.to_string()))?;
    russh::keys::PrivateKey::from_openssh(text.as_bytes()).map_err(|e| Error::Session(e.to_string()))
}

async fn finish(handle: &Handle, channel: ChannelId, code: Option<i32>) {
    let status = u32::try_from(code.unwrap_or(255)).unwrap_or(255);
    let _ = handle.exit_status_request(channel, status).await;
    let _ = handle.eof(channel).await;
    let _ = handle.close(channel).await;
}
