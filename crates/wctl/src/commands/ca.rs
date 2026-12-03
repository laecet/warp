use anyhow::{Result, bail};
use clap::Subcommand;

use crate::admin::Admin;

#[derive(Subcommand)]
pub enum Ca {
    /// Print the host CA's pin, `sha256:…`, for the first login or join to this cluster.
    Pin,
    /// Print a CA public key: `user` signs people, `host` signs services,
    /// `db` signs database servers, and `db-client` signs the certificates
    /// agents sign in to databases with (a database's `ssl_ca_file`).
    Export {
        #[arg(value_enum)]
        kind: CaKindArg,
        /// `ssh` prints a `cert-authority` line; `tls` prints a PEM certificate.
        /// The database CAs are TLS only.
        #[arg(long, value_enum)]
        format: Option<Format>,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum CaKindArg {
    User,
    Host,
    Db,
    DbClient,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Format {
    Ssh,
    Tls,
}

impl Ca {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        let ca = admin.ca().await?;
        let text = match self {
            Ca::Pin => format!("{}\n", warp_api::client::ca_pin(&ca.host_tls_pem)?),
            Ca::Export { kind, format } => match (kind, format) {
                (CaKindArg::User, None | Some(Format::Ssh)) => format!("cert-authority {}\n", ca.user_ssh),
                (CaKindArg::Host, None | Some(Format::Ssh)) => format!("@cert-authority * {}\n", ca.host_ssh),
                (CaKindArg::User, Some(Format::Tls)) => ca.user_tls_pem,
                (CaKindArg::Host, Some(Format::Tls)) => ca.host_tls_pem,
                (CaKindArg::Db | CaKindArg::DbClient, Some(Format::Ssh)) => bail!("the database CAs sign TLS only"),
                (CaKindArg::Db, _) => non_empty(ca.db_tls_pem)?,
                (CaKindArg::DbClient, _) => non_empty(ca.db_client_tls_pem)?,
            },
        };
        print!("{text}");
        Ok(())
    }
}

/// An auth service from before database access has no database CAs.
fn non_empty(pem: String) -> Result<String> {
    if pem.is_empty() {
        bail!("this cluster's auth service has no database CAs; upgrade it");
    }
    Ok(pem)
}
