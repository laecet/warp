use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use warp_types::{Kind, Recording};

use crate::admin::Admin;
use crate::output;

#[derive(Subcommand)]
pub enum Recordings {
    /// List session recordings kept by the auth service.
    List,
    /// Download a recording as an asciicast; play it with `asciinema play`.
    Get {
        id: String,
        /// Where to write it; `<id>.cast` by default.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

impl Recordings {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Recordings::List => {
                let mut rows = Vec::new();
                for value in admin.list(Kind::Recording).await? {
                    let r: Recording = serde_json::from_value(value)?;
                    let secs = (r.spec.ended - r.spec.started).num_seconds();
                    rows.push([
                        r.metadata.name,
                        r.spec.user,
                        r.spec.login,
                        r.spec.server,
                        r.spec.started.format("%Y-%m-%d %H:%M:%S").to_string(),
                        format!("{secs}s"),
                        format!("{}", r.spec.bytes),
                    ]);
                }
                println!(
                    "{}",
                    output::table(["id", "user", "login", "server", "started (utc)", "length", "bytes"], rows)
                );
            }
            Recordings::Get { id, out } => {
                let cast = admin.recording(&id).await?;
                let path = out.unwrap_or_else(|| PathBuf::from(format!("{id}.cast")));
                std::fs::write(&path, cast)?;
                println!("wrote {}", path.display());
            }
        }
        Ok(())
    }
}
