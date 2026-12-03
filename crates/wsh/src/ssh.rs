use std::fmt::Write as _;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::profile::{Profile, home};

/// Runs OpenSSH's `ssh` to `host` as `login`, through the proxy. The
/// connection is tunnelled by `wsh proxy-ssh`; the certificate from
/// `wsh login` authenticates the user.
pub struct SshOptions<'a> {
    pub command: &'a [String],
    pub tty: bool,
    pub local_forwards: &'a [String],
    pub remote_forwards: &'a [String],
    pub forward_agent: bool,
}

pub fn ssh(proxy: Option<&str>, cluster: Option<&str>, target: &str, options: &SshOptions<'_>) -> Result<()> {
    let SshOptions { command, tty, local_forwards, remote_forwards, forward_agent } = *options;
    let (mut cmd, destination) = openssh_command("ssh", proxy, cluster, target)?;
    if tty {
        cmd.arg("-tt");
    }
    for spec in local_forwards {
        cmd.arg("-L").arg(spec);
    }
    for spec in remote_forwards {
        cmd.arg("-R").arg(spec);
    }
    if forward_agent {
        cmd.arg("-A");
    }
    cmd.arg(destination).args(command);
    let status = cmd.status().context("run ssh")?;
    std::process::exit(status.code().unwrap_or(1));
}

/// `wsh sftp [login@]host`: OpenSSH's `sftp` through the proxy.
pub fn sftp(proxy: Option<&str>, cluster: Option<&str>, target: &str, args: &[String]) -> Result<()> {
    let (mut cmd, destination) = openssh_command("sftp", proxy, cluster, target)?;
    cmd.args(args).arg(destination);
    let status = cmd.status().context("run sftp")?;
    std::process::exit(status.code().unwrap_or(1));
}

/// An OpenSSH client command (`ssh`, `sftp`) set up to reach `target`
/// through `wsh proxy-ssh` with the profile's certificate, and the
/// `login@host` destination to add after any further options. Only `-o`
/// options are used, since `sftp` lacks some of `ssh`'s flags.
fn openssh_command(
    program: &str,
    proxy: Option<&str>,
    cluster: Option<&str>,
    target: &str,
) -> Result<(std::process::Command, String)> {
    let (profile, _) = Profile::load(proxy)?;
    let (login, host) = match target.split_once('@') {
        Some((l, h)) => (l.to_owned(), h.to_owned()),
        None => (std::env::var("USER").unwrap_or_else(|_| profile.username.clone()), target.to_owned()),
    };
    let files = profile.ssh_files()?;
    if profile.ssh_cert.is_none() {
        bail!("your roles grant no Unix logins, so login issued no SSH certificate");
    }
    let me = std::env::current_exe().context("locate wsh")?;
    let mut proxy_cmd = format!("{} proxy-ssh --host %h --login %r", shell_quote(&me.to_string_lossy()));
    if let Some(proxy) = proxy {
        let _ = write!(proxy_cmd, " --proxy {}", shell_quote(proxy));
    }
    if let Some(cluster) = cluster {
        let _ = write!(proxy_cmd, " --cluster {}", shell_quote(cluster));
    }
    let known_hosts = home()?.join("known_hosts");
    let mut cmd = std::process::Command::new(program);
    cmd.arg("-o")
        .arg(format!("ProxyCommand={proxy_cmd}"))
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-i")
        .arg(&files.key)
        .arg("-o")
        .arg(format!("CertificateFile={}", files.cert.display()))
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .arg("-o")
        .arg("LogLevel=ERROR");
    Ok((cmd, format!("{login}@{host}")))
}

/// The `ProxyCommand`: connects to the proxy with the user's certificate,
/// upgrades to an SSH stream for `host`, and pipes it to stdin/stdout.
pub async fn proxy_ssh(proxy: Option<&str>, cluster: Option<&str>, host: &str, login: &str) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let client = profile.proxy_client_for(&key, cluster).await?;
    let proxy = client.base_url().to_owned();
    let response = client
        .http()
        .get(format!("{proxy}/ssh/{host}"))
        .header("upgrade", warp_api::SSH_UPGRADE)
        .header("connection", "upgrade")
        .header(warp_api::SSH_LOGIN_HEADER, login)
        .send()
        .await
        .context("reach the proxy")?;
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        bail!("proxy refused ssh to {host}: {status} {body}");
    }
    let mut upgraded = response.upgrade().await.context("upgrade")?;
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let (mut from_proxy, mut to_proxy) = tokio::io::split(&mut upgraded);
    let up = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stdin.read(&mut buf).await?;
            if n == 0 {
                to_proxy.shutdown().await?;
                return Ok::<_, std::io::Error>(());
            }
            to_proxy.write_all(&buf[..n]).await?;
        }
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match from_proxy.read(&mut buf).await {
                Ok(n) => n,
                // A killed session is closed without a TLS close_notify.
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => 0,
                Err(err) => return Err(err),
            };
            if n == 0 {
                return Ok::<_, std::io::Error>(());
            }
            stdout.write_all(&buf[..n]).await?;
            stdout.flush().await?;
        }
    };
    let result = tokio::select! {
        r = up => r,
        r = down => r,
    };
    // The stdin reader blocks a runtime thread; returning normally would
    // wait for it, and `ssh` would wait for us. Leave now.
    match result {
        Ok(()) => std::process::exit(0),
        Err(err) => {
            eprintln!("wsh proxy-ssh: {err}");
            std::process::exit(1)
        }
    }
}

pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn quoting() {
        assert_eq!(super::shell_quote("/a b/wsh"), "'/a b/wsh'");
        assert_eq!(super::shell_quote("it's"), "'it'\\''s'");
    }
}
