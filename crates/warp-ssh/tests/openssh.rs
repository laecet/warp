//! Drives the real OpenSSH client against the server, as `wsh ssh` does.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use warp_ca::ssh::{SshCa, UserCertOptions};
use warp_ca::{Identity, Key};
use warp_ssh::{Policy, SshServer, SshServerConfig};

struct Fixture {
    port: u16,
    dir: tempfile::TempDir,
    uploaded: Arc<std::sync::Mutex<Vec<warp_ssh::RecordingDone>>>,
}

impl Fixture {
    fn key_path(&self) -> std::path::PathBuf {
        self.dir.path().join("id")
    }
    fn cert_path(&self) -> std::path::PathBuf {
        self.dir.path().join("id-cert.pub")
    }
    fn recordings(&self) -> std::path::PathBuf {
        self.dir.path().join("recordings")
    }
}

fn have_ssh() -> bool {
    std::process::Command::new("ssh").arg("-V").stderr(Stdio::null()).stdout(Stdio::null()).status().is_ok()
}

fn current_user() -> String {
    nix::unistd::User::from_uid(nix::unistd::getuid()).unwrap().unwrap().name
}

/// Starts a server trusting `ca` and writes a client key signed by `issuer`
/// with `logins`; the two differ in the rejection test.
async fn start(ca: &SshCa, issuer: &SshCa, logins: &[String]) -> Fixture {
    start_with(ca, issuer, logins, &UserCertOptions::default()).await
}

async fn start_with(ca: &SshCa, issuer: &SshCa, logins: &[String], options: &UserCertOptions) -> Fixture {
    start_as(ca, issuer, logins, options, Policy::Only(current_user())).await
}

async fn start_as(ca: &SshCa, issuer: &SshCa, logins: &[String], options: &UserCertOptions, policy: Policy) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let uploaded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hook: warp_ssh::RecordingHook = {
        let uploaded = uploaded.clone();
        Arc::new(move |done| uploaded.lock().unwrap().push(done))
    };
    let server = Arc::new(
        SshServer::new(SshServerConfig {
            host_key: Key::generate(),
            user_cas: vec![ca.public_key()],
            hostname: "node1".into(),
            policy,
            recordings: Some(dir.path().join("recordings")),
            on_recording: Some(hook),
        })
        .unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(server.listen(listener));

    let key = Key::generate();
    let identity = Identity {
        username: "alice".into(),
        cluster: "c".into(),
        roles: vec!["dev".into()],
        traits: std::collections::BTreeMap::default(),
        expires: Utc::now() + chrono::Duration::hours(1),
    };
    let cert = issuer.issue_user(key.public(), &identity, logins, options).unwrap();
    let fixture = Fixture { port, dir, uploaded };
    write_private(&fixture.key_path(), &key.to_openssh_private().unwrap());
    std::fs::write(fixture.cert_path(), format!("{}\n", cert.to_openssh().unwrap())).unwrap();
    fixture
}

fn write_private(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn ssh(fixture: &Fixture, login: &str, extra: &[&str], command: &str) -> std::process::Output {
    std::process::Command::new("ssh")
        .args(["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"])
        .args(["-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no", "-o", "ConnectTimeout=5"])
        .arg("-i")
        .arg(fixture.key_path())
        .arg("-o")
        .arg(format!("CertificateFile={}", fixture.cert_path().display()))
        .args(["-p", &fixture.port.to_string()])
        .args(extra)
        .arg(format!("{login}@127.0.0.1"))
        .arg(command)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_runs_as_the_login_and_reports_the_exit_status() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let fixture = start(&ca, &ca, std::slice::from_ref(&me)).await;

    let out = ssh(&fixture, &me, &[], "echo hello-$USER-$WARP_USER; echo oops >&2; exit 3");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("hello-{me}-alice\n"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "oops");
    assert_eq!(out.status.code(), Some(3));
    assert!(!fixture.recordings().exists(), "sessions without a pty are not recorded");
}

#[tokio::test(flavor = "multi_thread")]
async fn pty_sessions_are_recorded() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let fixture = start(&ca, &ca, std::slice::from_ref(&me)).await;

    let out = ssh(&fixture, &me, &["-tt"], "tty >/dev/null && echo on-a-tty; exit 0");
    assert!(String::from_utf8_lossy(&out.stdout).contains("on-a-tty"), "{out:?}");
    assert!(out.status.success(), "{out:?}");
    let recording = std::fs::read_dir(fixture.recordings()).unwrap().next().unwrap().unwrap().path();
    let text = std::fs::read_to_string(&recording).unwrap();
    let header: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(header["version"], 2, "{text}");
    assert_eq!(header["width"], 80, "ssh without a terminal reports 0x0, which falls back to 80x24");
    assert!(text.contains("on-a-tty"), "{text}");
    for _ in 0..50 {
        if !fixture.uploaded.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let done = fixture.uploaded.lock().unwrap().first().cloned().expect("the hook saw the finished recording");
    assert_eq!(done.path, recording);
    assert_eq!((done.user.as_str(), done.login.as_str(), done.host.as_str()), ("alice", me.as_str(), "node1"));
    assert!(done.ended >= done.started);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_ca_login_or_principal_is_rejected() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let other = SshCa::new(Key::generate());
    let me = current_user();

    let foreign = start(&ca, &other, std::slice::from_ref(&me)).await;
    assert_eq!(ssh(&foreign, &me, &[], "true").status.code(), Some(255), "certificate from another CA");

    let ours = start(&ca, &ca, &[me.clone(), "root".into()]).await;
    assert_eq!(ssh(&ours, "root", &[], "true").status.code(), Some(255), "login outside the policy");
    assert_eq!(ssh(&ours, "nobody-here", &[], "true").status.code(), Some(255), "login not in the certificate");
    assert!(ssh(&ours, &me, &[], "true").status.success());
}

/// The container policy: any login the certificate names, run as this
/// process in its working directory, with no passwd lookup.
#[tokio::test(flavor = "multi_thread")]
async fn process_policy_takes_any_named_login() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let fixture = start_as(&ca, &ca, &["dev-anyone".into()], &UserCertOptions::default(), Policy::Process).await;
    // Some login shells reset USER from passwd, so the Warp name is checked instead.
    let out = ssh(&fixture, "dev-anyone", &[], "echo $WARP_USER; pwd; id -u");
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().collect();
    let here = std::env::current_dir().unwrap();
    assert_eq!(lines[0], "alice", "{out:?}");
    assert_eq!(std::path::Path::new(lines[1]).canonicalize().unwrap(), here.canonicalize().unwrap());
    assert_eq!(lines[2], nix::unistd::getuid().to_string());
    assert_eq!(ssh(&fixture, "someone-else", &[], "true").status.code(), Some(255), "still only certificate logins");
}

async fn echo_tcp() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// `ssh -W` opens a direct-tcpip channel, as `-L` does for each connection.
fn forward(fixture: &Fixture, login: &str, port: u16, payload: &[u8]) -> std::process::Output {
    use std::io::Write;
    let mut child = std::process::Command::new("ssh")
        .args(["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"])
        .args(["-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no", "-o", "ExitOnForwardFailure=yes"])
        .arg("-i")
        .arg(fixture.key_path())
        .arg("-o")
        .arg(format!("CertificateFile={}", fixture.cert_path().display()))
        .args(["-p", &fixture.port.to_string(), "-W", &format!("127.0.0.1:{port}")])
        .arg(format!("{login}@127.0.0.1"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    child.wait_with_output().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn port_forwarding_follows_the_certificate() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let port = echo_tcp().await;

    let allowed = start_with(
        &ca,
        &ca,
        std::slice::from_ref(&me),
        &UserCertOptions { port_forwarding: true, forward_agent: false },
    )
    .await;
    let out = forward(&allowed, &me, port, b"through the tunnel");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "through the tunnel", "{out:?}");

    let denied = start_with(
        &ca,
        &ca,
        std::slice::from_ref(&me),
        &UserCertOptions { port_forwarding: false, forward_agent: false },
    )
    .await;
    let out = forward(&denied, &me, port, b"nope");
    assert!(!out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("forwarding failed"), "{out:?}");
}

fn base_args(fixture: &Fixture) -> Vec<String> {
    let mut args: Vec<String> =
        ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
            .iter()
            .map(ToString::to_string)
            .collect();
    args.extend(["-o", "IdentitiesOnly=yes", "-o", "PasswordAuthentication=no"].iter().map(ToString::to_string));
    args.push("-i".into());
    args.push(fixture.key_path().to_string_lossy().into_owned());
    args.push("-o".into());
    args.push(format!("CertificateFile={}", fixture.cert_path().display()));
    args
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_forwarding_listens_on_the_server() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let echo = echo_tcp().await;
    let fixture = start_with(
        &ca,
        &ca,
        std::slice::from_ref(&me),
        &UserCertOptions { port_forwarding: true, forward_agent: false },
    )
    .await;
    let rport = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut child = std::process::Command::new("ssh")
        .args(base_args(&fixture))
        .args(["-o", "ExitOnForwardFailure=yes", "-p", &fixture.port.to_string()])
        .args(["-R", &format!("127.0.0.1:{rport}:127.0.0.1:{echo}")])
        .arg(format!("{me}@127.0.0.1"))
        .arg("echo ready; sleep 5")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    assert_eq!(line.trim(), "ready");

    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", rport)).await.expect("the server listens on -R port");
    tcp.write_all(b"back through the client").await.unwrap();
    let mut buf = [0u8; 23];
    tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf, b"back through the client");
    drop(tcp);
    let _ = child.kill();
    let _ = child.wait();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", rport)).await.is_err(),
        "the listener goes away with the connection"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_forwarding_relays_to_the_clients_agent() {
    if !have_ssh() || std::process::Command::new("ssh-agent").arg("-h").output().is_err() {
        eprintln!("skipping: no ssh client or agent");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let allowed = start_with(
        &ca,
        &ca,
        std::slice::from_ref(&me),
        &UserCertOptions { port_forwarding: false, forward_agent: true },
    )
    .await;
    let sock = allowed.dir.path().join("agent");
    let mut agent = std::process::Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let added =
        std::process::Command::new("ssh-add").env("SSH_AUTH_SOCK", &sock).arg(allowed.key_path()).output().unwrap();
    assert!(added.status.success(), "{added:?}");

    let run = |fixture: &Fixture| {
        std::process::Command::new("ssh")
            .env("SSH_AUTH_SOCK", &sock)
            .args(base_args(fixture))
            .args(["-A", "-p", &fixture.port.to_string()])
            .arg(format!("{me}@127.0.0.1"))
            .arg("ssh-add -l")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let out = run(&allowed);
    assert!(String::from_utf8_lossy(&out.stdout).contains("ED25519"), "{out:?}");

    let denied = start_with(
        &ca,
        &ca,
        std::slice::from_ref(&me),
        &UserCertOptions { port_forwarding: false, forward_agent: false },
    )
    .await;
    let out = run(&denied);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("ED25519"), "{out:?}");
    let _ = agent.kill();
    let _ = agent.wait();
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_uploads_and_lists_as_the_login() {
    let has_server = std::env::var("WARP_SFTP_SERVER").is_ok()
        || ["/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server"].iter().any(|p| Path::new(p).exists());
    if !have_ssh() || !has_server || std::process::Command::new("sftp").arg("-h").output().is_err() {
        eprintln!("skipping: no sftp client or server");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let fixture = start(&ca, &ca, std::slice::from_ref(&me)).await;
    let local = fixture.dir.path().join("upload.txt");
    std::fs::write(&local, "sftp payload").unwrap();
    let remote_dir = fixture.dir.path().join("remote");
    std::fs::create_dir(&remote_dir).unwrap();
    let batch = format!("put {} {}/\nls -1 {}\n", local.display(), remote_dir.display(), remote_dir.display());
    let out = {
        use std::io::Write;
        let mut child = std::process::Command::new("sftp")
            .args(base_args(&fixture))
            .args(["-P", &fixture.port.to_string(), "-b", "-"])
            .arg(format!("{me}@127.0.0.1"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(batch.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    };
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read_to_string(remote_dir.join("upload.txt")).unwrap(), "sftp payload");
    assert!(String::from_utf8_lossy(&out.stdout).contains("upload.txt"), "{out:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_env_cannot_override_the_session_identity() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let fixture = start(&ca, &ca, std::slice::from_ref(&me)).await;
    let out = std::process::Command::new("ssh")
        .env("WARP_USER", "admin")
        .env("HOME", "/nowhere")
        .env("LANG", "fr_FR.UTF-8")
        .args(base_args(&fixture))
        .args(["-o", "SendEnv=WARP_USER HOME LANG", "-p", &fixture.port.to_string()])
        .arg(format!("{me}@127.0.0.1"))
        .arg("echo $WARP_USER:$LANG:$HOME")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let home = nix::unistd::User::from_name(&me).unwrap().unwrap().dir.to_string_lossy().into_owned();
    assert_eq!(line, format!("alice:fr_FR.UTF-8:{home}"), "identity and home are the server's; locale is the client's");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vanished_client_takes_its_shell_with_it() {
    if !have_ssh() {
        eprintln!("skipping: no ssh client");
        return;
    }
    let ca = SshCa::new(Key::generate());
    let me = current_user();
    let fixture = start(&ca, &ca, std::slice::from_ref(&me)).await;
    let marker = format!("warp-orphan-{}", std::process::id());
    let mut child = std::process::Command::new("ssh")
        .args(base_args(&fixture))
        .args(["-tt", "-p", &fixture.port.to_string()])
        .arg(format!("{me}@127.0.0.1"))
        .arg(format!("echo started; exec sleep 300 # {marker}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    assert!(line.contains("started"), "{line}");
    let running =
        || std::process::Command::new("pgrep").args(["-f", &marker]).output().is_ok_and(|o| !o.stdout.is_empty());
    assert!(running(), "the session's process is alive while the client is");
    child.kill().unwrap();
    let _ = child.wait();
    let mut gone = false;
    for _ in 0..50 {
        if !running() {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(gone, "the shell is hung up on when the client disappears");
}
