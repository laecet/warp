use anyhow::Result;
use clap::Subcommand;
use warp_types::{Kind, Session};

use crate::admin::Admin;
use crate::output;

#[derive(Subcommand)]
pub enum Sessions {
    /// List live sessions across all proxies.
    List,
    /// End a session; the proxy carrying it closes the connection within seconds.
    Kill { id: String },
}

impl Sessions {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Sessions::List => {
                let mut rows = Vec::new();
                for value in admin.list(Kind::Session).await? {
                    let s: Session = serde_json::from_value(value)?;
                    rows.push([
                        s.metadata.name,
                        serde_json::to_value(s.spec.session_type)?.as_str().unwrap_or_default().to_owned(),
                        s.spec.user,
                        s.spec.login.unwrap_or_default(),
                        s.spec.target,
                        s.spec.proxy,
                        s.spec.started.format("%Y-%m-%d %H:%M:%S").to_string(),
                    ]);
                }
                println!(
                    "{}",
                    output::table(["id", "type", "user", "login", "target", "proxy", "started (utc)"], rows)
                );
            }
            Sessions::Kill { id } => {
                admin.delete(Kind::Session, &id).await?;
                println!("session {id} will be ended by its proxy");
            }
        }
        Ok(())
    }
}
