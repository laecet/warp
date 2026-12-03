use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use warp_api::client::Trust;
use warp_api::{ALPN_AUTH, ALPN_PROXY, Client, ClusterInfo, UserCertsResponse, cluster_server_name};

/// Everything a login produced, kept under `~/.warp/profiles/<host>.json`
/// with the private key beside it in a `0600` file. The proxy URL is the
/// one address of the cluster: the auth service is reached through it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub proxy_url: String,
    /// The console, when it is not the proxy itself; `--proxy` may name it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    pub username: String,
    pub cluster: String,
    pub expires: DateTime<Utc>,
    pub host_ca_pem: String,
    pub user_ca_pem: String,
    pub tls_cert_pem: String,
    pub ssh_cert: Option<String>,
    pub ssh_host_ca: String,
    #[serde(default)]
    pub method: Method,
}

/// How a login signed in, so the next bare `wsh login` signs in the same way.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Method {
    #[default]
    Password,
    Sso {
        connector: String,
    },
    WebLogin,
}

/// What a logout leaves behind so the next `wsh login` needs no flags: where
/// the cluster is, who you were, and its CA.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Last {
    pub proxy_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    pub username: String,
    pub host_ca_pem: String,
    #[serde(default)]
    pub method: Method,
}

impl Last {
    pub fn load() -> Result<Option<Self>> {
        match std::fs::read_to_string(home()?.join("last.json")) {
            Ok(text) => Ok(Some(serde_json::from_str(&text).context("parse last.json")?)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).context("read last.json"),
        }
    }

    fn save(profile: &Profile) -> Result<()> {
        let last = Self {
            proxy_url: profile.proxy_url.clone(),
            web_url: profile.web_url.clone(),
            username: profile.username.clone(),
            host_ca_pem: profile.host_ca_pem.clone(),
            method: profile.method.clone(),
        };
        write_private(&home()?.join("last.json"), &serde_json::to_string_pretty(&last)?)
    }
}

pub fn home() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("WARP_HOME") {
        return Ok(PathBuf::from(dir));
    }
    dirs::home_dir().map(|h| h.join(".warp")).context("cannot determine home directory")
}

fn profile_name(proxy_url: &str) -> String {
    proxy_url
        .trim_start_matches("https://")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect()
}

impl Profile {
    pub fn from_login(proxy_url: &str, certs: UserCertsResponse) -> Self {
        Self {
            proxy_url: proxy_url.to_owned(),
            web_url: None,
            username: certs.identity.username.clone(),
            cluster: certs.identity.cluster.clone(),
            expires: certs.identity.expires,
            host_ca_pem: certs.host_ca_pem,
            user_ca_pem: certs.user_ca_pem,
            tls_cert_pem: certs.tls_cert_pem,
            ssh_cert: certs.ssh_cert,
            ssh_host_ca: certs.ssh_host_ca,
            method: Method::Password,
        }
    }

    #[must_use]
    pub fn with_method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    #[must_use]
    pub fn with_web_url(mut self, web_url: Option<String>) -> Self {
        self.web_url = web_url.map(|u| u.trim_end_matches('/').to_owned()).filter(|u| *u != self.proxy_url);
        self
    }

    /// The profile a URL names: the proxy's, or the one whose console it is.
    fn name_for(url: &str) -> Result<String> {
        let dir = home()?.join("profiles");
        let name = profile_name(url);
        if dir.join(format!("{name}.json")).exists() {
            return Ok(name);
        }
        let url = url.trim_end_matches('/');
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "json")
                && let Ok(text) = std::fs::read_to_string(&path)
                && let Ok(profile) = serde_json::from_str::<Profile>(&text)
                && profile.web_url.as_deref() == Some(url)
                && let Some(stem) = path.file_stem()
            {
                return Ok(stem.to_string_lossy().into_owned());
            }
        }
        Ok(name)
    }

    pub fn is_expired(&self) -> bool {
        self.expires <= Utc::now()
    }

    pub fn save(&self, key_pem: &str, ssh_key: &str) -> Result<PathBuf> {
        let dir = home()?.join("profiles");
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        let name = profile_name(&self.proxy_url);
        let path = dir.join(format!("{name}.json"));
        write_private(&dir.join(format!("{name}.key")), key_pem)?;
        write_private(&dir.join(format!("{name}.ssh")), ssh_key)?;
        if let Some(cert) = &self.ssh_cert {
            std::fs::write(dir.join(format!("{name}.ssh-cert.pub")), format!("{cert}\n"))?;
        }
        write_private(&path, &serde_json::to_string_pretty(self)?)?;
        std::fs::write(home()?.join("current"), &name).context("write current profile")?;
        Last::save(self)?;
        Ok(path)
    }

    pub fn load(proxy_url: Option<&str>) -> Result<(Self, String)> {
        let dir = home()?.join("profiles");
        let name = match proxy_url {
            Some(url) => Self::name_for(url)?,
            None => std::fs::read_to_string(home()?.join("current")).ok().map_or_default(|s| s.trim().to_owned()),
        };
        if name.is_empty() {
            bail!("not logged in; run `wsh login --proxy https://<proxy> --user <name>`");
        }
        let path = dir.join(format!("{name}.json"));
        let profile: Profile = serde_json::from_str(
            &std::fs::read_to_string(&path).with_context(|| format!("no profile at {}", path.display()))?,
        )?;
        let key = std::fs::read_to_string(dir.join(format!("{name}.key"))).context("read profile key")?;
        Ok((profile, key))
    }

    pub fn remove(proxy_url: Option<&str>) -> Result<()> {
        let dir = home()?.join("profiles");
        let name = match proxy_url {
            Some(url) => Self::name_for(url)?,
            None => std::fs::read_to_string(home()?.join("current")).unwrap_or_default().trim().to_owned(),
        };
        for ext in ["json", "key"] {
            let _ = std::fs::remove_file(dir.join(format!("{name}.{ext}")));
        }
        let _ = std::fs::remove_file(home()?.join("current"));
        Ok(())
    }

    /// A trusted cluster by name, as the root describes it; `None` for this
    /// cluster itself.
    pub async fn cluster_info(&self, key_pem: &str, cluster: Option<&str>) -> Result<Option<ClusterInfo>> {
        let Some(name) = cluster.filter(|c| *c != self.cluster) else { return Ok(None) };
        let clusters = self.client(key_pem)?.clusters().await?;
        clusters
            .into_iter()
            .find(|c| c.name == name)
            .map(Some)
            .with_context(|| format!("cluster {name:?} is not one this cluster trusts; `wsh clusters` lists them"))
    }

    /// A client for the auth service of `cluster`: this one, or a leaf
    /// reached through this proxy under its trust name.
    pub async fn client_for(&self, key_pem: &str, cluster: Option<&str>) -> Result<Client> {
        match self.cluster_info(key_pem, cluster).await? {
            None => self.client(key_pem),
            Some(leaf) => self.via(key_pem, &leaf, ALPN_AUTH).await,
        }
    }

    /// A client for the proxy API of `cluster`.
    pub async fn proxy_client_for(&self, key_pem: &str, cluster: Option<&str>) -> Result<Client> {
        match self.cluster_info(key_pem, cluster).await? {
            None => self.proxy_client(key_pem),
            Some(leaf) => self.via(key_pem, &leaf, ALPN_PROXY).await,
        }
    }

    async fn via(&self, key_pem: &str, leaf: &ClusterInfo, alpn: &str) -> Result<Client> {
        self.check_valid()?;
        Ok(Client::via(
            &cluster_server_name(&leaf.name),
            &self.proxy_url,
            &Trust::Ca(leaf.host_ca_pem.clone()),
            Some((&self.tls_cert_pem, key_pem)),
            alpn,
        )
        .await?)
    }

    /// A client for the auth service, through the proxy.
    pub fn client(&self, key_pem: &str) -> Result<Client> {
        self.check_valid()?;
        Ok(Client::with_identity(&self.proxy_url, &Trust::Ca(self.host_ca_pem.clone()), &self.tls_cert_pem, key_pem)?)
    }

    /// A client for the proxy's own API.
    pub fn proxy_client(&self, key_pem: &str) -> Result<Client> {
        self.check_valid()?;
        Ok(Client::proxy(&self.proxy_url, &Trust::Ca(self.host_ca_pem.clone()), &self.tls_cert_pem, key_pem)?)
    }

    fn check_valid(&self) -> Result<()> {
        if self.is_expired() {
            bail!("certificates for {} expired at {}; run `wsh login` again", self.username, self.expires.to_rfc3339());
        }
        Ok(())
    }
}

#[cfg(unix)]
pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("write {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("write {}", path.display()))
}

/// Paths OpenSSH needs for this profile.
pub struct SshFiles {
    pub key: PathBuf,
    pub cert: PathBuf,
}

impl Profile {
    pub fn ssh_files(&self) -> Result<SshFiles> {
        let dir = home()?.join("profiles");
        let name = profile_name(&self.proxy_url);
        Ok(SshFiles { key: dir.join(format!("{name}.ssh")), cert: dir.join(format!("{name}.ssh-cert.pub")) })
    }
}
