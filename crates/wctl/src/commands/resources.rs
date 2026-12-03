use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Subcommand;
use serde_json::Value;
use warp_types::Kind;

use crate::admin::Admin;
use crate::commands::read_file;
use crate::output;

#[derive(Subcommand)]
pub enum Resources {
    /// Create or replace resources from a file holding one or more YAML documents.
    Apply {
        /// YAML file, or `-` for standard input.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Print resources of a kind as YAML, or one by name.
    Get { kind: Kind, name: Option<String> },
    /// List resources of a kind.
    List { kind: Kind },
    /// Delete a resource.
    Delete { kind: Kind, name: String },
}

impl Resources {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Resources::Apply { file } => {
                let text = read_file(&file)?;
                for (i, doc) in text.split("\n---").enumerate() {
                    if doc.trim().is_empty() {
                        continue;
                    }
                    let value: Value = serde_yaml_ng::from_str(doc).with_context(|| format!("document {}", i + 1))?;
                    let kind = warp_api::resources::kind_of(&value)?;
                    let name = admin.apply(kind, value).await?;
                    println!("{kind} {name} applied");
                }
            }
            Resources::Get { kind, name } => {
                let items = match name {
                    Some(n) => vec![admin.get(kind, &n).await?],
                    None => admin.list(kind).await?,
                };
                let docs = items.iter().map(serde_yaml_ng::to_string).collect::<Result<Vec<_>, _>>()?;
                print!("{}", docs.join("---\n"));
            }
            Resources::List { kind } => {
                let rows = admin.list(kind).await?.into_iter().map(|item| {
                    let m = &item["metadata"];
                    [
                        m["name"].as_str().unwrap_or_default().to_owned(),
                        output::labels_json(&m["labels"]),
                        m["expires"].as_str().unwrap_or("-").to_owned(),
                    ]
                });
                println!("{}", output::table(["name", "labels", "expires"], rows));
            }
            Resources::Delete { kind, name } => {
                admin.delete(kind, &name).await?;
                println!("{kind} {name} deleted");
            }
        }
        Ok(())
    }
}
