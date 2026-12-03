use anyhow::Result;
use clap::Subcommand;
use warp_types::{Kind, SystemRole};

use crate::admin::Admin;
use crate::commands::parse_ttl;
use crate::output;

#[derive(Subcommand)]
pub enum Tokens {
    /// Create a join token and print it once.
    Add {
        /// Services the token may join as: proxy, server, kube, app, db, trusted-cluster.
        #[arg(long, value_delimiter = ',', required = true)]
        roles: Vec<SystemRoleArg>,
        #[arg(long, default_value = "1h")]
        ttl: String,
    },
    /// List unexpired tokens.
    List,
    /// Revoke a token.
    Delete { token: String },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum SystemRoleArg {
    Proxy,
    Server,
    Kube,
    App,
    /// A database agent.
    Db,
    /// A leaf cluster establishing trust with this root.
    TrustedCluster,
}

impl From<SystemRoleArg> for SystemRole {
    fn from(arg: SystemRoleArg) -> Self {
        match arg {
            SystemRoleArg::Proxy => SystemRole::Proxy,
            SystemRoleArg::Server => SystemRole::Server,
            SystemRoleArg::Kube => SystemRole::Kube,
            SystemRoleArg::App => SystemRole::App,
            SystemRoleArg::Db => SystemRole::Db,
            SystemRoleArg::TrustedCluster => SystemRole::TrustedCluster,
        }
    }
}

impl Tokens {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Tokens::Add { roles, ttl } => {
                let ttl = parse_ttl(&ttl)?;
                println!("{}", admin.create_token(roles.into_iter().map(Into::into).collect(), ttl).await?);
            }
            Tokens::List => {
                let rows = admin.list(Kind::Token).await?.into_iter().map(|t| {
                    let roles = t["spec"]["roles"]
                        .as_array()
                        .map_or_default(|r| r.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "));
                    [
                        redact(t["metadata"]["name"].as_str().unwrap_or_default()),
                        roles,
                        t["metadata"]["expires"].as_str().unwrap_or("-").to_owned(),
                    ]
                });
                println!("{}", output::table(["token", "roles", "expires"], rows));
            }
            Tokens::Delete { token } => {
                admin.delete(Kind::Token, &token).await?;
                println!("token revoked");
            }
        }
        Ok(())
    }
}

fn redact(secret: &str) -> String {
    let shown: String = secret.chars().take(6).collect();
    format!("{shown}…")
}
