use anyhow::Result;
use chrono::Utc;
use clap::Subcommand;
use warp_api::EventFilter;

use crate::admin::Admin;
use crate::commands::parse_ttl;
use crate::output;

#[derive(Subcommand)]
pub enum Events {
    /// Show the audit log, oldest first.
    List {
        /// How far back to look, e.g. `1h`, `7d`.
        #[arg(long, default_value = "24h")]
        since: String,
        /// Only events about this user.
        #[arg(long)]
        user: Option<String>,
        /// Only this event type, or types under it (`session` matches `session.start`).
        #[arg(long = "type")]
        event_type: Option<String>,
        /// At most this many, the newest.
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
}

impl Events {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Events::List { since, user, event_type, limit } => {
                let since = Utc::now() - chrono::Duration::from_std(parse_ttl(&since)?)?;
                let filter = EventFilter { since: Some(since), user, event_type, limit: Some(limit) };
                let rows: Vec<[String; 5]> = admin
                    .events(&filter)
                    .await?
                    .into_iter()
                    .map(|e| {
                        [
                            e.spec.time.format("%Y-%m-%d %H:%M:%S").to_string(),
                            e.spec.event_type,
                            e.spec.user.unwrap_or_default(),
                            e.spec.service.unwrap_or_default(),
                            e.spec
                                .details
                                .iter()
                                .map(|(k, v)| {
                                    format!("{k}={}", v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                                })
                                .collect::<Vec<_>>()
                                .join(" "),
                        ]
                    })
                    .collect();
                println!("{}", output::table(["time (utc)", "type", "user", "service", "details"], rows));
            }
        }
        Ok(())
    }
}
