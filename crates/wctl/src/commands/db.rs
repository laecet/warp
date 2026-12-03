use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use warp_ca::Key;
use warp_types::Kind;

use crate::admin::{Admin, require_local};
use crate::commands::parse_ttl;
use crate::output;

#[derive(Subcommand)]
pub enum Db {
    /// List the databases agents announce.
    Ls,
    /// Issue what a PostgreSQL server needs to be reached through Warp: a
    /// key and certificate to present, and the CA to accept client
    /// certificates from.
    Sign {
        /// Names agents reach the server under: DNS names or IPs, comma-separated.
        #[arg(long, value_delimiter = ',', required = true)]
        host: Vec<String>,
        /// Certificate lifetime; issue again before it runs out.
        #[arg(long, default_value = "90d")]
        ttl: String,
        /// Directory to write `server.key`, `server.crt` and `client-ca.pem` into.
        #[arg(long, short)]
        out: PathBuf,
    },
}

impl Db {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Db::Ls => {
                let rows = admin.list(Kind::Database).await?.into_iter().map(|item| {
                    let (m, spec) = (&item["metadata"], &item["spec"]);
                    let field = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
                    let mut labels = m["labels"].clone();
                    let agent = labels
                        .as_object_mut()
                        .and_then(|l| l.remove(warp_api::AGENT_LABEL))
                        .map_or_default(|a| field(&a));
                    [
                        field(&m["name"]),
                        field(&spec["protocol"]),
                        field(&spec["uri"]),
                        field(&spec["admin_user"]),
                        agent,
                        output::labels_json(&labels),
                    ]
                });
                println!("{}", output::table(["name", "protocol", "uri", "creates users as", "agent", "labels"], rows));
            }
            Db::Sign { host, ttl, out } => {
                let service = require_local(admin)?;
                let ttl = parse_ttl(&ttl)?;
                if host.iter().any(String::is_empty) {
                    bail!("--host needs at least one name");
                }
                let key = Key::generate();
                let cert = service.issue_db_server_cert(key.public(), &host, ttl)?;
                std::fs::create_dir_all(&out).with_context(|| format!("create {}", out.display()))?;
                write(&out.join("server.key"), &key.pkcs8_pem()?, true)?;
                write(&out.join("server.crt"), &warp_ca::tls::pem(&cert), false)?;
                write(&out.join("client-ca.pem"), &service.db_client_ca_tls_pem(), false)?;
                println!("certificate for {} written to {}", host.join(", "), out.display());
                println!("\npostgresql.conf:");
                println!("  ssl = on");
                println!("  ssl_cert_file = '{}'", out.join("server.crt").display());
                println!("  ssl_key_file = '{}'", out.join("server.key").display());
                println!("  ssl_ca_file = '{}'", out.join("client-ca.pem").display());
                println!("\npg_hba.conf, above any other rule for these connections:");
                println!("  hostssl all all <agent address>/32 cert");
                println!("\nClickHouse, under <openSSL><server> in config.xml:");
                println!("  <certificateFile>{}</certificateFile>", out.join("server.crt").display());
                println!("  <privateKeyFile>{}</privateKeyFile>", out.join("server.key").display());
                println!("  <caConfig>{}</caConfig>", out.join("client-ca.pem").display());
                println!("  <verificationMode>relaxed</verificationMode>");
                println!("and each user: CREATE USER <name> IDENTIFIED WITH ssl_certificate CN '<name>'");
            }
        }
        Ok(())
    }
}

fn write(path: &Path, contents: &str, private: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path).with_context(|| format!("write {}", path.display()))?;
    std::io::Write::write_all(&mut file, contents.as_bytes()).with_context(|| format!("write {}", path.display()))
}
