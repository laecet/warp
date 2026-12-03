use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use warp_api::client::Trust;
use warp_api::{Client, IamRegisterRequest, KubernetesRegisterRequest, RegisterRequest, RenewRequest};
use warp_ca::Key;
use warp_types::SystemRole;

use crate::ProxyError;

const FILE: &str = "identity.json";
const RETRY: Duration = Duration::from_secs(60);

/// What a service received when it joined the cluster. Saved in the data
/// directory so restarts do not need a new join token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceIdentity {
    pub auth_url: String,
    pub hostname: String,
    pub roles: Vec<SystemRole>,
    #[serde(default)]
    pub names: Vec<String>,
    pub key_pem: String,
    pub tls_cert_pem: String,
    pub host_ca_pem: String,
    pub user_ca_pem: String,
    pub expires: DateTime<Utc>,
}

impl ServiceIdentity {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join(FILE)
    }

    pub fn load(data_dir: &Path) -> Result<Option<Self>, ProxyError> {
        let path = Self::path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)?;
        let identity: Self =
            serde_json::from_str(&text).map_err(|e| ProxyError::Config(format!("{}: {e}", path.display())))?;
        Ok(Some(identity))
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), ProxyError> {
        std::fs::create_dir_all(data_dir)?;
        let text = serde_json::to_string_pretty(self).map_err(|e| ProxyError::Config(e.to_string()))?;
        write_private(&Self::path(data_dir), &text)
    }

    pub fn is_expired(&self) -> bool {
        self.expires <= Utc::now()
    }

    /// Joins the cluster with a token and keeps the resulting certificates.
    pub async fn join(
        auth_url: &str,
        trust: &Trust,
        token: &str,
        roles: Vec<SystemRole>,
        hostname: &str,
        names: Vec<String>,
    ) -> Result<Self, ProxyError> {
        let key = Key::generate();
        let client = Client::anonymous(auth_url, trust)?;
        let certs = client
            .register(&RegisterRequest {
                token: token.to_owned(),
                roles: roles.clone(),
                hostname: hostname.to_owned(),
                names: names.clone(),
                public_key: key.public().to_base64(),
            })
            .await?;
        Ok(Self {
            auth_url: auth_url.to_owned(),
            hostname: hostname.to_owned(),
            roles,
            names,
            key_pem: key.pkcs8_pem().map_err(|e| ProxyError::Config(e.to_string()))?.to_string(),
            tls_cert_pem: certs.tls_cert_pem,
            host_ca_pem: certs.host_ca_pem,
            user_ca_pem: certs.user_ca_pem,
            expires: certs.identity.expires,
        })
    }

    /// Joins with an `iam` token: the auth service issues a challenge, this
    /// process signs `sts:GetCallerIdentity` over it with the environment's
    /// AWS credentials, and the auth service asks STS who signed it.
    pub async fn join_iam(
        auth_url: &str,
        trust: &Trust,
        token: &str,
        roles: Vec<SystemRole>,
        hostname: &str,
        names: Vec<String>,
    ) -> Result<Self, ProxyError> {
        use warp_api::aws;
        let key = Key::generate();
        let client = Client::anonymous(auth_url, trust)?;
        let challenge = client.iam_challenge().await?.challenge;
        let credentials = aws::Credentials::load().await.map_err(|e| ProxyError::Config(e.to_string()))?;
        let region = std::env::var("AWS_REGION").or_else(|_| std::env::var("AWS_DEFAULT_REGION")).ok();
        let sts = aws::sign_get_caller_identity(
            &credentials,
            &aws::sts_host(region.as_deref()),
            &challenge,
            chrono::Utc::now(),
        );
        let certs = client
            .register_iam(&IamRegisterRequest {
                token: token.to_owned(),
                challenge,
                sts,
                roles: roles.clone(),
                hostname: hostname.to_owned(),
                names: names.clone(),
                public_key: key.public().to_base64(),
            })
            .await?;
        Ok(Self {
            auth_url: auth_url.to_owned(),
            hostname: hostname.to_owned(),
            roles,
            names,
            key_pem: key.pkcs8_pem().map_err(|e| ProxyError::Config(e.to_string()))?.to_string(),
            tls_cert_pem: certs.tls_cert_pem,
            host_ca_pem: certs.host_ca_pem,
            user_ca_pem: certs.user_ca_pem,
            expires: certs.identity.expires,
        })
    }

    /// Joins with a `kubernetes` token: `sa_token` is the service account
    /// token projected into this pod for the cluster, which the auth
    /// service has the API server vouch for.
    pub async fn join_kubernetes(
        auth_url: &str,
        trust: &Trust,
        token: &str,
        roles: Vec<SystemRole>,
        hostname: &str,
        names: Vec<String>,
        sa_token: &str,
    ) -> Result<Self, ProxyError> {
        let key = Key::generate();
        let client = Client::anonymous(auth_url, trust)?;
        let certs = client
            .register_kubernetes(&KubernetesRegisterRequest {
                token: token.to_owned(),
                service_account_token: sa_token.to_owned(),
                roles: roles.clone(),
                hostname: hostname.to_owned(),
                names: names.clone(),
                public_key: key.public().to_base64(),
            })
            .await?;
        Ok(Self {
            auth_url: auth_url.to_owned(),
            hostname: hostname.to_owned(),
            roles,
            names,
            key_pem: key.pkcs8_pem().map_err(|e| ProxyError::Config(e.to_string()))?.to_string(),
            tls_cert_pem: certs.tls_cert_pem,
            host_ca_pem: certs.host_ca_pem,
            user_ca_pem: certs.user_ca_pem,
            expires: certs.identity.expires,
        })
    }

    /// Fresh certificates for the same hostname and roles, on a new key.
    pub async fn renew(&self) -> Result<Self, ProxyError> {
        let key = Key::generate();
        let certs = self
            .client()?
            .renew(&RenewRequest { public_key: key.public().to_base64(), names: self.names.clone() })
            .await?;
        Ok(Self {
            key_pem: key.pkcs8_pem().map_err(|e| ProxyError::Config(e.to_string()))?.to_string(),
            tls_cert_pem: certs.tls_cert_pem,
            host_ca_pem: certs.host_ca_pem,
            user_ca_pem: certs.user_ca_pem,
            expires: certs.identity.expires,
            ..self.clone()
        })
    }

    /// An API client authenticated as this service.
    pub fn client(&self) -> Result<Client, ProxyError> {
        Ok(Client::with_identity(
            &self.auth_url,
            &Trust::Ca(self.host_ca_pem.clone()),
            &self.tls_cert_pem,
            &self.key_pem,
        )?)
    }

    /// TLS for this service's own listener: present the host certificate,
    /// accept clients holding user or host certificates, plus any from
    /// `extra_client_cas`: the CAs of clusters this one trusts.
    pub fn server_tls(&self, extra_client_cas: &[String]) -> Result<Arc<rustls::ServerConfig>, ProxyError> {
        let chain = format!("{}{}", self.tls_cert_pem, self.host_ca_pem);
        let mut cas: Vec<&str> = vec![&self.user_ca_pem, &self.host_ca_pem];
        cas.extend(extra_client_cas.iter().map(String::as_str));
        warp_api::tls::server_config(&chain, &self.key_pem, &cas, warp_api::ALPN_PROXY)
            .map_err(|e| ProxyError::Config(e.to_string()))
    }

    /// The cluster that issued this identity, read from its certificate.
    pub fn cluster(&self) -> String {
        let host_ca = warp_api::pem_to_der(&self.host_ca_pem);
        warp_ca::tls::verify_user(&warp_api::pem_to_der(&self.tls_cert_pem), &[&host_ca], Utc::now())
            .map_or_default(|identity| identity.cluster)
    }

    pub fn user_ca_der(&self) -> Vec<u8> {
        warp_api::pem_to_der(&self.user_ca_pem)
    }

    /// The point at which to renew: halfway to expiry, at least a minute
    /// from now.
    fn renew_at(&self) -> Duration {
        let total = (self.expires - Utc::now()).to_std().unwrap_or_default();
        (total / 2).max(Duration::from_secs(60))
    }
}

#[derive(Debug)]
struct Current {
    identity: Arc<ServiceIdentity>,
    client: Client,
    tls: Arc<rustls::ServerConfig>,
}

/// A service identity that renews itself. Listeners ask it for TLS on each
/// connection and API callers for a client on each use, so a renewal takes
/// effect everywhere without a restart.
#[derive(Debug)]
pub struct Renewable {
    data_dir: Option<PathBuf>,
    current: RwLock<Current>,
    /// CAs of trusted clusters, accepted as client certificates too.
    extra_cas: RwLock<Vec<String>>,
}

impl Renewable {
    pub fn new(identity: ServiceIdentity, data_dir: Option<PathBuf>) -> Result<Arc<Self>, ProxyError> {
        let current =
            Current { client: identity.client()?, tls: identity.server_tls(&[])?, identity: Arc::new(identity) };
        Ok(Arc::new(Self { data_dir, current: RwLock::new(current), extra_cas: RwLock::new(Vec::new()) }))
    }

    /// Replaces the trusted clusters' CAs; the listener accepts them from
    /// the next connection on.
    pub fn set_extra_client_cas(&self, cas: Vec<String>) -> Result<(), ProxyError> {
        if *self.extra_cas.read().expect("cas lock") == cas {
            return Ok(());
        }
        let tls = self.identity().server_tls(&cas)?;
        *self.extra_cas.write().expect("cas lock") = cas;
        self.current.write().expect("identity lock").tls = tls;
        Ok(())
    }

    pub fn identity(&self) -> Arc<ServiceIdentity> {
        self.current.read().expect("identity lock").identity.clone()
    }

    pub fn client(&self) -> Client {
        self.current.read().expect("identity lock").client.clone()
    }

    pub fn tls(&self) -> Arc<rustls::ServerConfig> {
        self.current.read().expect("identity lock").tls.clone()
    }

    pub async fn renew_now(&self) -> Result<(), ProxyError> {
        let renewed = self.identity().renew().await?;
        if let Some(dir) = &self.data_dir {
            renewed.save(dir)?;
        }
        let extra = self.extra_cas.read().expect("cas lock").clone();
        let next = Current { client: renewed.client()?, tls: renewed.server_tls(&extra)?, identity: Arc::new(renewed) };
        *self.current.write().expect("identity lock") = next;
        Ok(())
    }

    /// Renews halfway to each expiry. Retries every minute after a failure
    /// while the current certificate still works, and returns once it has
    /// expired: no renewal can succeed then, and only a new join recovers.
    pub async fn run(self: Arc<Self>) {
        loop {
            let wait = self.identity().renew_at();
            tokio::time::sleep(wait).await;
            match self.renew_now().await {
                Ok(()) => tracing::info!(expires = %self.identity().expires, "service certificate renewed"),
                Err(err) if self.identity().is_expired() => {
                    tracing::error!(error = %err, "service certificate expired without renewal");
                    return;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "certificate renewal failed; retrying");
                    tokio::time::sleep(RETRY).await;
                }
            }
        }
    }
}

#[cfg(unix)]
fn write_private(path: &Path, contents: &str) -> Result<(), ProxyError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, contents: &str) -> Result<(), ProxyError> {
    Ok(std::fs::write(path, contents)?)
}

/// The cluster a pin-less service found through a publicly trusted URL.
#[derive(Clone, Debug)]
pub struct Discovered {
    /// Where to join and tunnel.
    pub api_url: String,
    /// The host CA, written to the data directory for the next start.
    pub ca_path: PathBuf,
}

/// Finds the cluster the way `wsh login` does: `url` (the console or the
/// proxy) is asked over its publicly trusted certificate for the host CA
/// and the API address. Both are kept in `data_dir`, so a restart does not
/// depend on the console being reachable.
pub async fn discover(url: &str, data_dir: &Path) -> Result<Discovered, ProxyError> {
    let ca_path = data_dir.join("discovered-ca.pem");
    let url_path = data_dir.join("discovered-proxy");
    let api_url = match Client::find(url).await {
        Ok(found) => {
            std::fs::create_dir_all(data_dir)?;
            std::fs::write(&ca_path, &found.host_ca_pem)?;
            std::fs::write(&url_path, &found.api_url)?;
            tracing::info!(cluster = %found.cluster, api = %found.api_url, "found the cluster over {url}");
            found.api_url
        }
        Err(err) if ca_path.exists() && url_path.exists() => {
            tracing::warn!(error = %err, "could not reach {url}; using the cluster found earlier");
            std::fs::read_to_string(&url_path)?.trim().to_owned()
        }
        Err(err) => {
            return Err(ProxyError::Config(format!(
                "find the cluster at {url}: {err}; give --ca-pin or --ca when its certificate is not publicly trusted"
            )));
        }
    };
    Ok(Discovered { api_url, ca_path })
}
