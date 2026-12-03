//! The operations `wctl` performs, backed either by the local data directory
//! or by the auth service's API.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde_json::Value;
use warp_api::client::Trust;
use warp_api::{CaResponse, Client, EventFilter};
use warp_auth::{AuthService, MfaStatus};
use warp_backend::sqlite::Sqlite;
use warp_types::{Event, Kind, SystemRole};

#[async_trait]
pub trait Admin: Send + Sync {
    async fn cluster(&self) -> Result<String>;
    async fn list(&self, kind: Kind) -> Result<Vec<Value>>;
    async fn get(&self, kind: Kind, name: &str) -> Result<Value>;
    async fn apply(&self, kind: Kind, value: Value) -> Result<String>;
    async fn delete(&self, kind: Kind, name: &str) -> Result<()>;
    async fn create_token(&self, roles: Vec<SystemRole>, ttl: Duration) -> Result<String>;
    async fn set_password(&self, user: &str, password: &str) -> Result<()>;
    async fn enrol_mfa(&self, user: &str) -> Result<String>;
    async fn confirm_mfa(&self, user: &str, code: &str) -> Result<()>;
    async fn reset_mfa(&self, user: &str) -> Result<()>;
    async fn mfa_status(&self, user: &str) -> Result<String>;
    async fn ca(&self) -> Result<CaResponse>;
    async fn events(&self, filter: &EventFilter) -> Result<Vec<Event>>;
    async fn recording(&self, id: &str) -> Result<Vec<u8>>;
    /// Only the local data directory can sign without a login.
    fn local(&self) -> Option<&AuthService>;
}

pub struct Local {
    service: AuthService,
}

impl Local {
    /// Local changes bypass the API, so they are logged here, as the
    /// operator on the auth host.
    async fn audit(&self, event: Event) {
        if let Err(err) = self.service.audit().record(event.user("local-admin")).await {
            eprintln!("warning: could not record audit event: {err}");
        }
    }

    /// Opens the auth store in `data_dir`. Only `init` may create one;
    /// every other command must find an existing store, so a wrong path
    /// fails loudly instead of quietly making a second cluster. The `auth/`
    /// subdirectory `warpd start` uses is found as well.
    pub async fn open(data_dir: &Path, cluster: &str, create: bool) -> Result<Self> {
        let db = if !data_dir.join("auth.db").exists() && data_dir.join("auth").join("auth.db").exists() {
            data_dir.join("auth").join("auth.db")
        } else {
            data_dir.join("auth.db")
        };
        if !db.exists() && !create {
            bail!(
                "no cluster store at {}; pass --data-dir to the auth service's data directory, or run `wctl init` to create one",
                db.display()
            );
        }
        std::fs::create_dir_all(data_dir).with_context(|| format!("create {}", data_dir.display()))?;
        let backend = Sqlite::open(&db).await.context("open database")?;
        Ok(Self { service: AuthService::open(Arc::new(backend), cluster).await? })
    }
}

#[async_trait]
impl Admin for Local {
    async fn cluster(&self) -> Result<String> {
        Ok(self.service.cluster().to_owned())
    }

    async fn list(&self, kind: Kind) -> Result<Vec<Value>> {
        Ok(warp_api::resources::list(self.service.store(), kind).await?)
    }

    async fn get(&self, kind: Kind, name: &str) -> Result<Value> {
        Ok(warp_api::resources::get(self.service.store(), kind, name).await?)
    }

    async fn apply(&self, kind: Kind, value: Value) -> Result<String> {
        let name = warp_api::resources::put(self.service.store(), kind, value).await?;
        self.audit(Event::new("resource.applied").detail("kind", kind.as_str()).detail("name", name.clone())).await;
        Ok(name)
    }

    async fn delete(&self, kind: Kind, name: &str) -> Result<()> {
        self.service.store().delete(kind, name).await?;
        if kind == Kind::User {
            self.service.credentials().delete_all(name).await?;
        }
        self.audit(Event::new("resource.deleted").detail("kind", kind.as_str()).detail("name", name)).await;
        Ok(())
    }

    async fn events(&self, filter: &EventFilter) -> Result<Vec<Event>> {
        Ok(self.service.audit().list(filter).await?)
    }

    async fn recording(&self, id: &str) -> Result<Vec<u8>> {
        self.service.recordings().cast(id).await?.with_context(|| format!("no recording {id}"))
    }

    async fn create_token(&self, roles: Vec<SystemRole>, ttl: Duration) -> Result<String> {
        Ok(self.service.create_token(roles, ttl).await?)
    }

    async fn set_password(&self, user: &str, password: &str) -> Result<()> {
        self.service.store().expect::<warp_types::User>(user).await?;
        Ok(self.service.credentials().set_password(user, password).await?)
    }

    async fn enrol_mfa(&self, user: &str) -> Result<String> {
        self.service.store().expect::<warp_types::User>(user).await?;
        Ok(self.service.credentials().enrol_totp(user, self.service.cluster()).await?)
    }

    async fn confirm_mfa(&self, user: &str, code: &str) -> Result<()> {
        Ok(self.service.credentials().confirm_totp(user, code).await?)
    }

    async fn reset_mfa(&self, user: &str) -> Result<()> {
        Ok(self.service.credentials().reset_totp(user).await?)
    }

    async fn mfa_status(&self, user: &str) -> Result<String> {
        Ok(match self.service.credentials().mfa_status(user).await? {
            MfaStatus::None => "none",
            MfaStatus::Pending => "pending",
            MfaStatus::Enabled => "enabled",
        }
        .to_owned())
    }

    async fn ca(&self) -> Result<CaResponse> {
        Ok(CaResponse {
            web_url: None,
            cluster: self.service.cluster().to_owned(),
            user_tls_pem: self.service.user_ca_tls_pem(),
            host_tls_pem: self.service.host_ca_tls_pem(),
            user_ssh: self.service.user_ca_ssh(),
            host_ssh: self.service.host_ca_ssh(),
            db_tls_pem: self.service.db_ca_tls_pem(),
            db_client_tls_pem: self.service.db_client_ca_tls_pem(),
            jwt_public_key: self.service.jwt_public_key(),
        })
    }

    fn local(&self) -> Option<&AuthService> {
        Some(&self.service)
    }
}

/// Administration over the API, authenticated with the certificates a
/// `wsh login` stored.
pub struct Remote {
    client: Client,
}

impl Remote {
    /// `url` is the proxy or, as for `wsh --proxy`, its console.
    pub fn from_profile(url: &str) -> Result<Self> {
        let dir = profile_dir()?;
        let (profile, name) = profile_for(&dir, url)?;
        let key = std::fs::read_to_string(dir.join(format!("{name}.key"))).context("read profile key")?;
        let field = |f: &str| profile[f].as_str().map(str::to_owned).with_context(|| format!("profile has no {f}"));
        let client = Client::with_identity(
            &field("proxy_url")?,
            &Trust::Ca(field("host_ca_pem")?),
            &field("tls_cert_pem")?,
            &key,
        )?;
        Ok(Self { client })
    }
}

fn profile_for(dir: &std::path::Path, url: &str) -> Result<(Value, String)> {
    let name = profile_name(url);
    if let Ok(text) = std::fs::read_to_string(dir.join(format!("{name}.json"))) {
        return Ok((serde_json::from_str(&text)?, name));
    }
    let url = url.trim_end_matches('/');
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "json")
            && let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(profile) = serde_json::from_str::<Value>(&text)
            && profile["web_url"].as_str() == Some(url)
            && let Some(stem) = path.file_stem()
        {
            return Ok((profile, stem.to_string_lossy().into_owned()));
        }
    }
    bail!("no wsh profile for {url}; run `wsh login --proxy {url} --user <name>` first")
}

fn profile_dir() -> Result<std::path::PathBuf> {
    if let Ok(dir) = std::env::var("WARP_HOME") {
        return Ok(std::path::PathBuf::from(dir).join("profiles"));
    }
    dirs::home_dir().map(|h| h.join(".warp").join("profiles")).context("cannot determine home directory")
}

fn profile_name(proxy_url: &str) -> String {
    proxy_url
        .trim_start_matches("https://")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect()
}

#[async_trait]
impl Admin for Remote {
    async fn cluster(&self) -> Result<String> {
        Ok(self.client.ca().await?.cluster)
    }

    async fn list(&self, kind: Kind) -> Result<Vec<Value>> {
        Ok(self.client.list_resources(kind).await?)
    }

    async fn get(&self, kind: Kind, name: &str) -> Result<Value> {
        Ok(self.client.get_resource(kind, name).await?)
    }

    async fn apply(&self, kind: Kind, value: Value) -> Result<String> {
        Ok(self.client.apply_resource(kind, &value).await?)
    }

    async fn delete(&self, kind: Kind, name: &str) -> Result<()> {
        Ok(self.client.delete_resource(kind, name).await?)
    }

    async fn create_token(&self, roles: Vec<SystemRole>, ttl: Duration) -> Result<String> {
        Ok(self.client.create_token(roles, ttl.as_secs()).await?)
    }

    async fn set_password(&self, user: &str, password: &str) -> Result<()> {
        Ok(self.client.set_password(user, password).await?)
    }

    async fn enrol_mfa(&self, user: &str) -> Result<String> {
        Ok(self.client.enrol_mfa(user).await?)
    }

    async fn confirm_mfa(&self, user: &str, code: &str) -> Result<()> {
        Ok(self.client.confirm_mfa(user, code).await?)
    }

    async fn reset_mfa(&self, user: &str) -> Result<()> {
        Ok(self.client.reset_mfa(user).await?)
    }

    async fn events(&self, filter: &EventFilter) -> Result<Vec<Event>> {
        Ok(self.client.events(filter).await?)
    }

    async fn recording(&self, id: &str) -> Result<Vec<u8>> {
        Ok(self.client.recording(id).await?)
    }

    async fn mfa_status(&self, user: &str) -> Result<String> {
        Ok(self.client.mfa_status(user).await?)
    }

    async fn ca(&self) -> Result<CaResponse> {
        Ok(self.client.ca().await?)
    }

    fn local(&self) -> Option<&AuthService> {
        None
    }
}

pub fn require_local(admin: &dyn Admin) -> Result<&AuthService> {
    match admin.local() {
        Some(service) => Ok(service),
        None => bail!("this command needs the auth data directory; drop --auth"),
    }
}
