use std::io::{IsTerminal, Read};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use warp_types::{Kind, Traits, User};

use crate::admin::Admin;
use crate::output;

#[derive(Subcommand)]
pub enum Users {
    /// List users and their roles.
    List,
    /// Create a user.
    Add {
        name: String,
        /// Roles to grant, comma-separated.
        #[arg(long, value_delimiter = ',', required = true)]
        roles: Vec<String>,
        /// Unix logins the user may use, comma-separated; becomes the `logins` trait.
        #[arg(long, value_delimiter = ',')]
        logins: Vec<String>,
    },
    /// Set a user's password: prompted on a terminal, otherwise read from standard input.
    SetPassword { name: String },
    /// Start second-factor enrolment and print the provisioning URI.
    EnrolMfa { name: String },
    /// Confirm second-factor enrolment with a code from the authenticator.
    ConfirmMfa { name: String, code: String },
    /// Remove a user's second factor.
    ResetMfa { name: String },
    /// Lock a user: no new logins, and proxies end their sessions within seconds.
    Lock { name: String },
    /// Unlock a user.
    Unlock { name: String },
    /// Delete a user and all their credentials.
    Delete { name: String },
}

impl Users {
    pub async fn run(self, admin: &dyn Admin) -> Result<()> {
        match self {
            Users::List => {
                let mut rows = Vec::new();
                for user in admin.list(Kind::User).await? {
                    let user: User = serde_json::from_value(user)?;
                    rows.push([
                        user.metadata.name.clone(),
                        output::join(&user.spec.roles),
                        if user.spec.disabled { "disabled" } else { "active" }.to_owned(),
                        admin.mfa_status(&user.metadata.name).await?,
                    ]);
                }
                println!("{}", output::table(["name", "roles", "status", "mfa"], rows));
            }
            Users::Add { name, roles, logins } => {
                let mut user = User::new(&name, roles);
                if !logins.is_empty() {
                    user = user.with_traits(Traits::from([("logins".to_string(), logins)]));
                }
                if admin.get(Kind::User, &name).await.is_ok() {
                    bail!("user {name} already exists");
                }
                admin.apply(Kind::User, serde_json::to_value(&user)?).await?;
                println!("user {name} created; set a password with: wctl users set-password {name}");
            }
            Users::SetPassword { name } => {
                let password = if std::io::stdin().is_terminal() {
                    let first = rpassword::prompt_password("New password: ").context("read password")?;
                    if rpassword::prompt_password("Repeat password: ").context("read password")? != first {
                        bail!("passwords do not match");
                    }
                    first
                } else {
                    let mut password = String::new();
                    std::io::stdin().read_to_string(&mut password).context("read password from stdin")?;
                    password
                };
                let password = password.trim_end_matches(['\r', '\n']);
                admin.set_password(&name, password).await?;
                println!("password set for {name}");
            }
            Users::Lock { name } => set_lock(admin, &name, true).await?,
            Users::Unlock { name } => set_lock(admin, &name, false).await?,
            Users::EnrolMfa { name } => {
                println!("{}", admin.enrol_mfa(&name).await?);
                println!("confirm with: wctl users confirm-mfa {name} <code>");
            }
            Users::ConfirmMfa { name, code } => {
                admin.confirm_mfa(&name, &code).await?;
                println!("second factor enabled for {name}");
            }
            Users::ResetMfa { name } => {
                admin.reset_mfa(&name).await?;
                println!("second factor removed for {name}");
            }
            Users::Delete { name } => {
                admin.delete(Kind::User, &name).await?;
                println!("user {name} deleted");
            }
        }
        Ok(())
    }
}

async fn set_lock(admin: &dyn Admin, name: &str, lock: bool) -> Result<()> {
    let mut user: User = serde_json::from_value(admin.get(Kind::User, name).await?)?;
    user.spec.disabled = lock;
    admin.apply(Kind::User, serde_json::to_value(&user)?).await?;
    println!("user {name} {}", if lock { "locked" } else { "unlocked" });
    Ok(())
}
