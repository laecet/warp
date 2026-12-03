//! `wsh kube up`, `down` and `status`: developing inside a pod, as
//! described by `.warp.yaml`. Nothing here needs Warp in the cluster: the
//! kubeconfig context does the reaching, and the SSH server in the pod
//! trusts a certificate authority minted on this machine for the entry.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use warp_ca::ssh::{SshCa, UserCertOptions};
use warp_ca::{Identity, Key};
use warp_dev::syncthing::{self, Folder};
use warp_dev::workload::Change;
use warp_dev::{Dev, Manifest, kube, sshconfig, workload};

use crate::profile::{home, write_private};

/// Login the session uses unless the manifest names one; the server in the
/// pod runs it as the container's own user whatever the name.
const DEFAULT_LOGIN: &str = "dev";
const CREDENTIAL_DAYS: i64 = 365;

/// What `dev-proxy` and `down` need without the manifest, under
/// `~/.warp/dev/<name>.json`.
#[derive(Debug, Serialize, Deserialize)]
struct State {
    context: String,
    namespace: String,
    selector: String,
    login: String,
}

fn dev_dir() -> Result<PathBuf> {
    Ok(home()?.join("dev"))
}

fn state_path(name: &str) -> Result<PathBuf> {
    Ok(dev_dir()?.join(format!("{name}.json")))
}

/// The manifest at `path`, or `.warp.yaml` in the working directory.
pub fn load(path: Option<&Path>) -> Result<Dev> {
    let path = path.map_or_else(|| PathBuf::from(Manifest::FILE), Path::to_path_buf);
    let manifest = Manifest::load(&path)?;
    let base = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => std::env::current_dir()?,
    };
    manifest.resolve(&base)
}

/// Key and certificate OpenSSH presents to the pod, and the CA line the
/// pod trusts; under `~/.warp/dev/<name>/`.
struct Credentials {
    key: PathBuf,
    cert: PathBuf,
    user_ca: String,
}

impl Credentials {
    fn paths(name: &str) -> Result<Self> {
        let dir = dev_dir()?.join(name);
        Ok(Self { key: dir.join("id_ed25519"), cert: dir.join("id_ed25519-cert.pub"), user_ca: String::new() })
    }

    fn ca_path(&self) -> PathBuf {
        self.key.with_file_name("ca.pub")
    }

    /// The entry's credentials from the last `up` when they were made for
    /// `login`, so the pod need not roll; fresh ones otherwise.
    fn load_or_mint(name: &str, login: &str) -> Result<Self> {
        let mut this = Self::paths(name)?;
        let same_login = std::fs::read_to_string(state_path(name)?)
            .ok()
            .and_then(|text| serde_json::from_str::<State>(&text).ok())
            .is_some_and(|state| state.login == login);
        if same_login
            && this.key.is_file()
            && this.cert.is_file()
            && let Ok(ca) = std::fs::read_to_string(this.ca_path())
        {
            ca.trim().clone_into(&mut this.user_ca);
            return Ok(this);
        }
        Self::mint(name, login)
    }

    /// A fresh CA and a user certificate it signed for `login`: the pod
    /// trusts that CA alone, so only this machine can log in.
    fn mint(name: &str, login: &str) -> Result<Self> {
        let mut this = Self::paths(name)?;
        std::fs::create_dir_all(this.key.parent().context("credential directory")?)?;
        let ca = SshCa::new(Key::generate());
        let user = Key::generate();
        let identity = Identity {
            username: login.to_owned(),
            cluster: name.to_owned(),
            roles: vec![],
            traits: warp_types::Traits::default(),
            expires: Utc::now() + ChronoDuration::days(CREDENTIAL_DAYS),
        };
        let options = UserCertOptions { forward_agent: false, port_forwarding: true };
        let cert = ca
            .issue_user(user.public(), &identity, &[login.to_owned()], &options)
            .context("sign the dev certificate")?;
        write_private(&this.key, &user.to_openssh_private().context("encode the dev key")?)?;
        std::fs::write(&this.cert, cert.to_openssh().context("encode the dev certificate")?)
            .with_context(|| format!("write {}", this.cert.display()))?;
        this.user_ca = ca.to_openssh();
        std::fs::write(this.ca_path(), format!("{}\n", this.user_ca))
            .with_context(|| format!("write {}", this.ca_path().display()))?;
        Ok(this)
    }
}

pub async fn up(manifest: Option<&Path>) -> Result<()> {
    let dev = load(manifest)?;
    let (context, client) = kube::client(dev.context.as_deref()).await?;
    let login = dev.login.clone().unwrap_or_else(|| DEFAULT_LOGIN.to_owned());
    let credentials = Credentials::load_or_mint(&dev.name, &login)?;

    let target = kube::Workload::new(client.clone(), &dev.namespace, dev.kind, &dev.workload);
    let mut object = target.get().await?;
    workload::check_kind(&object)?;
    let selector = workload::selector(&object)?;
    match workload::to_dev(&mut object, &dev, &credentials.user_ca, &syncthing::random_key())? {
        Change::Switched => {
            target.replace(object).await?;
            println!(
                "{}/{} switched to development: image {}, one replica",
                dev.kind,
                dev.workload,
                dev.image.as_deref().unwrap_or("unchanged")
            );
        }
        Change::Rolled => {
            target.replace(object).await?;
            println!("{}/{} was in development mode for other credentials; rolling its pod", dev.kind, dev.workload);
        }
        Change::Unchanged => println!("{}/{} is already in development mode; attaching", dev.kind, dev.workload),
    }
    let pod = kube::wait_for_dev_pod(&client, &dev.namespace, &selector, &dev.name, &credentials.user_ca, |line| {
        println!("  {line}");
    })
    .await?;
    let sync_key = workload::pod_env(&kube::pod(&client, &dev.namespace, &pod).await?, warp_dev::SYNC_KEY_ENV)
        .context("the dev pod carries no sync key")?;
    println!("pod {pod} is running");

    // The SSH entry goes in before the sync, so an editor can connect
    // while files are still flowing.
    let state = State { context, namespace: dev.namespace.clone(), selector: selector.clone(), login: login.clone() };
    std::fs::create_dir_all(dev_dir()?)?;
    std::fs::write(state_path(&dev.name)?, serde_json::to_string_pretty(&state)?)?;
    let proxy_command = proxy_command(&dev.name)?;
    let entry = sshconfig::entry(&dev.name, &login, &proxy_command, &credentials.key, &credentials.cert);
    sshconfig::install(&dev.name, &entry)?;
    println!("ssh {}@{} reaches the pod; editors can use that host too", login, sshconfig::host_alias(&dev.name));

    let mut sync = None;
    if !dev.sync.is_empty() {
        let binary = syncthing::ensure_binary(&home()?.join("bin")).await?;
        let api_forward =
            kube::listen(client.clone(), dev.namespace.clone(), pod.clone(), warp_dev::SYNC_API_PORT).await?;
        let data_forward =
            kube::listen(client.clone(), dev.namespace.clone(), pod.clone(), warp_dev::SYNC_PORT).await?;
        let remote = syncthing::Api::new(&format!("http://127.0.0.1:{}", api_forward.port), &sync_key);
        remote.wait_ready(Duration::from_secs(60)).await.context("reach syncthing in the pod")?;
        // A fresh identity each time: the pod's side is new each time too.
        let local_home = dev_dir()?.join(&dev.name).join("syncthing");
        let _ = std::fs::remove_dir_all(&local_home);
        let port = syncthing::free_port().await?;
        let local =
            syncthing::Instance::start(&binary, &local_home, &syncthing::random_key(), port, "tcp://127.0.0.1:0")
                .await?;
        let folders = dev
            .sync
            .iter()
            .map(|s| {
                Ok(Folder {
                    id: &s.id,
                    local_path: s.local.to_str().context("sync path is not valid unicode")?,
                    remote_path: &s.remote,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let pair = syncthing::pair(
            &local.api,
            &remote,
            &format!("tcp://127.0.0.1:{}", data_forward.port),
            &folders,
            &dev.ignore,
        )
        .await?;
        println!("syncing {} folder(s) …", folders.len());
        syncthing::wait_synced(&local.api, &remote, &pair, &folders, |line| println!("  {line}")).await?;
        println!("files in sync; changes keep flowing both ways while the session lasts");
        sync = Some((local, api_forward, data_forward));
    }

    // `ssh -tt` puts the terminal in raw mode and carries Ctrl-C to the
    // pod; nothing here should die on it.
    tokio::spawn(async {
        loop {
            let _ = tokio::signal::ctrl_c().await;
        }
    });
    let status = ssh_command(&credentials, &dev, &login, &proxy_command).status().await.context("run ssh")?;
    if let Some((local, _, _)) = sync {
        local.stop().await;
    }
    println!("session ended; {}/{} stays in development mode until `wsh kube down`", dev.kind, dev.workload);
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

/// What OpenSSH runs to reach the pod: this binary, as `ProxyCommand`.
fn proxy_command(name: &str) -> Result<String> {
    let me = std::env::current_exe().context("locate wsh")?;
    Ok(format!("{} kube dev-proxy {name}", crate::ssh::shell_quote(&me.to_string_lossy())))
}

fn ssh_command(files: &Credentials, dev: &Dev, login: &str, proxy_command: &str) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.arg("-o")
        .arg(format!("ProxyCommand={proxy_command}"))
        .args(["-o", "IdentitiesOnly=yes"])
        .arg("-i")
        .arg(&files.key)
        .arg("-o")
        .arg(format!("CertificateFile={}", files.cert.display()))
        .args(["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-tt"]);
    for spec in &dev.forward {
        cmd.arg("-L").arg(spec);
    }
    for spec in &dev.reverse {
        cmd.arg("-R").arg(spec);
    }
    cmd.arg(format!("{login}@{}", sshconfig::host_alias(&dev.name)));
    // OpenSSH joins arguments with spaces for the remote shell, so each
    // one is quoted to arrive as typed.
    if !dev.command.is_empty() {
        cmd.arg(dev.command.iter().map(|a| crate::ssh::shell_quote(a)).collect::<Vec<_>>().join(" "));
    }
    cmd
}

/// The `ProxyCommand`: a port-forward to the SSH server in the dev pod,
/// piped to stdin and stdout.
pub async fn dev_proxy(name: &str) -> Result<()> {
    let path = state_path(name)?;
    let state: State = serde_json::from_str(
        &std::fs::read_to_string(&path).with_context(|| format!("no dev entry {name:?}; run `wsh kube up` first"))?,
    )?;
    let (_, client) = kube::client(Some(&state.context)).await?;
    let pod = kube::dev_pod(&client, &state.namespace, &state.selector, name)
        .await?
        .filter(|p| p.ready)
        .with_context(|| format!("no running dev pod for {name:?}; run `wsh kube up`"))?;
    kube::pipe_stdio(&client, &state.namespace, &pod.name, warp_dev::SSH_PORT).await
}

pub async fn down(manifest: Option<&Path>) -> Result<()> {
    let dev = load(manifest)?;
    let (_, client) = kube::client(dev.context.as_deref()).await?;
    let target = kube::Workload::new(client, &dev.namespace, dev.kind, &dev.workload);
    let mut object = target.get().await?;
    if workload::to_original(&mut object)? {
        target.replace(object).await?;
        println!("{}/{} restored to its original image and replicas", dev.kind, dev.workload);
    } else {
        println!("{}/{} is not in development mode", dev.kind, dev.workload);
    }
    sshconfig::uninstall(&dev.name)?;
    let _ = std::fs::remove_file(state_path(&dev.name)?);
    let _ = std::fs::remove_dir_all(dev_dir()?.join(&dev.name));
    Ok(())
}

pub async fn status(manifest: Option<&Path>) -> Result<()> {
    let dev = load(manifest)?;
    let (_, client) = kube::client(dev.context.as_deref()).await?;
    let target = kube::Workload::new(client.clone(), &dev.namespace, dev.kind, &dev.workload);
    let object = target.get().await?;
    let Some(original) = workload::original(&object)? else {
        println!("{}/{} is not in development mode", dev.kind, dev.workload);
        return Ok(());
    };
    println!(
        "{}/{} is in development mode (originally {} replica(s))",
        dev.kind,
        dev.workload,
        original.replicas.map_or_else(|| "default".to_owned(), |r| r.to_string())
    );
    match kube::dev_pod(&client, &dev.namespace, &workload::selector(&object)?, &dev.name).await? {
        Some(pod) => println!("pod: {} ({}{})", pod.name, pod.summary, if pod.ready { ", ready" } else { "" }),
        None => println!("pod: none yet"),
    }
    println!("ssh host: {}", sshconfig::host_alias(&dev.name));
    Ok(())
}
