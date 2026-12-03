//! Cluster administration, against the auth data directory or over the API.

mod admin;
mod commands;
mod output;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::admin::{Admin, Local, Remote};

#[derive(Parser)]
#[command(name = "wctl", version, about = "Administer a Warp cluster")]
struct Cli {
    /// The cluster's proxy, e.g. `https://warp.example`. When set, commands
    /// run over the API with the certificates from `wsh login`; otherwise
    /// they use the data directory.
    #[arg(long, env = "WARP_PROXY", global = true)]
    proxy: Option<String>,

    /// Directory holding the auth service's database.
    #[arg(long, env = "WARP_DATA_DIR", default_value = "/var/lib/warp", global = true)]
    data_dir: PathBuf,

    /// Cluster name; created on first use of the data directory.
    #[arg(long, env = "WARP_CLUSTER", default_value = "warp", global = true)]
    cluster: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the data directory and certificate authorities.
    Init,
    /// Manage users.
    #[command(subcommand)]
    Users(commands::users::Users),
    /// Manage any resource from a YAML or JSON file.
    #[command(subcommand)]
    Resources(commands::resources::Resources),
    /// Manage join tokens for services.
    #[command(subcommand)]
    Tokens(commands::tokens::Tokens),
    /// Export certificate authority public keys.
    #[command(subcommand)]
    Ca(commands::ca::Ca),
    /// Databases: list them, and issue a server's certificate.
    #[command(subcommand)]
    Db(commands::db::Db),
    /// Live sessions: list and kill.
    #[command(subcommand)]
    Sessions(commands::sessions::Sessions),
    /// The audit log.
    #[command(subcommand)]
    Events(commands::events::Events),
    /// Session recordings.
    #[command(subcommand)]
    Recordings(commands::recordings::Recordings),
    /// Issue user certificates without logging in; for testing and break-glass.
    Sign(commands::sign::Sign),
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let admin: Box<dyn Admin> = match &cli.proxy {
        Some(url) => Box::new(Remote::from_profile(url)?),
        None => Box::new(Local::open(&cli.data_dir, &cli.cluster, matches!(cli.command, Command::Init)).await?),
    };
    match cli.command {
        Command::Init => {
            admin::require_local(admin.as_ref())?;
            println!("cluster {:?} ready in {}", admin.cluster().await?, cli.data_dir.display());
            Ok(())
        }
        Command::Users(cmd) => cmd.run(admin.as_ref()).await,
        Command::Resources(cmd) => cmd.run(admin.as_ref()).await,
        Command::Tokens(cmd) => cmd.run(admin.as_ref()).await,
        Command::Ca(cmd) => cmd.run(admin.as_ref()).await,
        Command::Db(cmd) => cmd.run(admin.as_ref()).await,
        Command::Sessions(cmd) => cmd.run(admin.as_ref()).await,
        Command::Events(cmd) => cmd.run(admin.as_ref()).await,
        Command::Recordings(cmd) => cmd.run(admin.as_ref()).await,
        Command::Sign(cmd) => cmd.run(admin.as_ref()).await,
    }
}
