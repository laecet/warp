use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use warp_ca::Key;

use crate::admin::{Admin, require_local};
use crate::commands::parse_ttl;

#[derive(Args)]
pub struct Sign {
    /// User to issue certificates for.
    #[arg(long)]
    user: String,
    #[arg(long, default_value = "8h")]
    ttl: String,
    /// Directory to write the key and certificates into.
    #[arg(long, short)]
    out: PathBuf,
}

impl Sign {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        let service = require_local(admin)?;
        let ttl = parse_ttl(&self.ttl)?;
        let key = Key::generate();
        let certs = service.issue_user_certs(&self.user, key.public(), ttl).await?;
        std::fs::create_dir_all(&self.out).with_context(|| format!("create {}", self.out.display()))?;

        write_private(&self.out.join("key.pem"), &key.pkcs8_pem()?)?;
        write(&self.out.join("key.pub"), &format!("{}\n", key.public().to_openssh()))?;
        if let Some(cert) = &certs.ssh_cert {
            write(&self.out.join("ssh-cert.pub"), &format!("{cert}\n"))?;
        }
        write(&self.out.join("tls-cert.pem"), &warp_ca::tls::pem(&certs.tls_cert_der))?;
        write(&self.out.join("user-ca.pem"), &certs.tls_ca_pem)?;
        write(&self.out.join("host-ca.pem"), &service.host_ca_tls_pem())?;
        write(&self.out.join("known_hosts"), &format!("@cert-authority * {}\n", certs.ssh_host_ca))?;

        println!(
            "certificates for {} valid until {} written to {}",
            certs.identity.username,
            certs.identity.expires.to_rfc3339(),
            self.out.display()
        );
        Ok(())
    }
}

fn write(path: &PathBuf, contents: &str) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("write {}", path.display()))
}

#[cfg(unix)]
fn write_private(path: &PathBuf, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("write {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &PathBuf, contents: &str) -> Result<()> {
    write(path, contents)
}
