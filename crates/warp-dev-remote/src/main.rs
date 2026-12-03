//! The pod side of `wsh kube up`: an SSH server trusting the cluster's
//! user CA, and syncthing. Both listen on loopback; the person reaches
//! them by port-forward through the proxy, which is why no host key is
//! kept and any login the certificate names is accepted, running as the
//! container's user. A binary of its own, linked statically, so the init
//! container can drop it into any image.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use warp_ca::Key;
use warp_ssh::{Policy, SshServer, SshServerConfig};

#[derive(Parser)]
#[command(name = "warp-dev-remote", version, about = "Inside a dev container started by `wsh kube up`")]
struct Cli {
    /// The SSH user CA to trust, as an OpenSSH public key line.
    #[arg(long, env = "WARP_DEV_USER_CA")]
    user_ca: String,
    /// Syncthing's API key, which `wsh` uses through a port-forward.
    #[arg(long, env = "WARP_DEV_SYNC_KEY")]
    sync_key: String,
    /// Where the init container put the binaries; state lives beside them.
    #[arg(long, env = "WARP_DEV_DIR", default_value = warp_dev::TOOLS_DIR)]
    dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).init();
    let args = Cli::parse();
    let user_cas = vec![warp_ca::PublicKey::from_openssh(&args.user_ca).context("parse the user CA")?];
    let hostname = nix::unistd::gethostname()?.to_string_lossy().into_owned();
    let ssh = Arc::new(SshServer::new(SshServerConfig {
        host_key: Key::generate(),
        user_cas,
        hostname,
        policy: Policy::Process,
        recordings: None,
        on_recording: None,
    })?);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", warp_dev::SSH_PORT)).await?;
    tokio::spawn(ssh.listen(listener));
    let mut sync = warp_dev::syncthing::Instance::start(
        &args.dir.join("bin").join("syncthing"),
        &args.dir.join("syncthing"),
        &args.sync_key,
        warp_dev::SYNC_API_PORT,
        &format!("tcp://127.0.0.1:{}", warp_dev::SYNC_PORT),
    )
    .await?;
    tracing::info!(ssh = warp_dev::SSH_PORT, sync_api = warp_dev::SYNC_API_PORT, "dev container ready");
    loop {
        tokio::select! {
            () = shutdown() => return Ok(()),
            () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                if !sync.alive() {
                    bail!("syncthing exited; see {}", sync.home.join("syncthing.log").display());
                }
            }
        }
    }
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
