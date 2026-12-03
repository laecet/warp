//! Trust between clusters, on the auth service side. The leaf's
//! administrator applies a `trusted_cluster`; [`run_leaf`] turns it into a
//! handshake with the root and a `remote_cluster` on each side.
//! [`RemoteClusters`] is the live set every listener consults: which user
//! CAs to accept, and whose roles map to what.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use warp_auth::AuthService;
use warp_backend::Event as BackendEvent;
use warp_ca::Identity;
use warp_types::{Kind, Metadata, RemoteCluster, RemoteClusterSpec, RemoteRole, Resource, TrustedCluster, map_roles};

use crate::client::{Client, Trust};
use crate::types::TrustJoinRequest;

/// The remote clusters this one knows, and a generation that changes with
/// them so TLS configurations can be rebuilt only when needed.
#[derive(Debug, Default)]
pub struct RemoteClusters {
    inner: RwLock<(u64, Vec<RemoteCluster>)>,
}

impl RemoteClusters {
    pub fn set(&self, clusters: Vec<RemoteCluster>) {
        let mut guard = self.inner.write().expect("remotes lock");
        guard.0 += 1;
        guard.1 = clusters;
    }

    pub fn generation(&self) -> u64 {
        self.inner.read().expect("remotes lock").0
    }

    pub fn snapshot(&self) -> Vec<RemoteCluster> {
        self.inner.read().expect("remotes lock").1.clone()
    }

    pub fn get(&self, name: &str) -> Option<RemoteCluster> {
        self.inner.read().expect("remotes lock").1.iter().find(|c| c.name() == name).cloned()
    }

    /// User CAs of the roots that trust us with their people: what a
    /// listener here accepts as client certificates besides its own.
    pub fn root_user_ca_pems(&self) -> Vec<String> {
        self.snapshot()
            .into_iter()
            .filter(|c| c.spec.role == RemoteRole::Root)
            .filter_map(|c| c.spec.user_ca_pem)
            .collect()
    }

    /// Host CAs of the leaves we trust: what accepts their proxies' tunnels.
    pub fn leaf_host_ca_pems(&self) -> Vec<String> {
        self.snapshot().into_iter().filter(|c| c.spec.role == RemoteRole::Leaf).map(|c| c.spec.host_ca_pem).collect()
    }

    /// A root cluster's user, if `leaf_der` is a certificate one of them
    /// issued: the identity with the roles the role map grants here and the
    /// user named `user@root`, so audit and sessions say where they are from.
    pub fn remote_user(&self, leaf_der: &[u8], now: DateTime<Utc>) -> Option<(Identity, String)> {
        for root in self.snapshot().into_iter().filter(|c| c.spec.role == RemoteRole::Root) {
            let ca = crate::server::pem_to_der(root.spec.user_ca_pem.as_deref()?);
            if let Ok(mut identity) = warp_ca::tls::verify_user(leaf_der, &[&ca], now) {
                if identity.cluster != root.metadata.name {
                    continue;
                }
                identity.roles = map_roles(&root.spec.role_map, &identity.roles);
                identity.username = format!("{}@{}", identity.username, root.metadata.name);
                return Some((identity, root.metadata.name));
            }
        }
        None
    }

    /// A leaf's proxy, if `leaf_der` is a host certificate that leaf issued.
    pub fn remote_service(&self, leaf_der: &[u8], now: DateTime<Utc>) -> Option<(Identity, String)> {
        for leaf in self.snapshot().into_iter().filter(|c| c.spec.role == RemoteRole::Leaf) {
            let ca = crate::server::pem_to_der(&leaf.spec.host_ca_pem);
            if let Ok(identity) = warp_ca::tls::verify_user(leaf_der, &[&ca], now)
                && identity.cluster == leaf.metadata.name
            {
                return Some((identity, leaf.metadata.name));
            }
        }
        None
    }
}

type Issue = dyn Fn(&[String]) -> Result<Arc<rustls::ServerConfig>, crate::tls::TlsError> + Send + Sync;

/// A listener's TLS configuration that follows the remote cluster set:
/// `issue` builds one from the extra client CAs to accept, and
/// [`current`](Self::current) rebuilds it whenever the set has changed.
pub struct RefreshingTls {
    issue: Box<Issue>,
    remotes: Arc<RemoteClusters>,
    current: Mutex<(u64, Arc<rustls::ServerConfig>)>,
}

impl std::fmt::Debug for RefreshingTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshingTls").finish_non_exhaustive()
    }
}

impl RefreshingTls {
    pub fn new(
        issue: impl Fn(&[String]) -> Result<Arc<rustls::ServerConfig>, crate::tls::TlsError> + Send + Sync + 'static,
        remotes: Arc<RemoteClusters>,
    ) -> Result<Arc<Self>, crate::tls::TlsError> {
        let generation = remotes.generation();
        let config = issue(&remotes.root_user_ca_pems())?;
        Ok(Arc::new(Self { issue: Box::new(issue), remotes, current: Mutex::new((generation, config)) }))
    }

    /// The configuration to use for a connection accepted now.
    pub fn current(&self) -> Arc<rustls::ServerConfig> {
        let generation = self.remotes.generation();
        let mut guard = self.current.lock().expect("tls lock");
        if guard.0 != generation {
            match (self.issue)(&self.remotes.root_user_ca_pems()) {
                Ok(config) => *guard = (generation, config),
                Err(err) => tracing::warn!(error = %err, "could not rebuild tls for the trusted clusters"),
            }
        }
        guard.1.clone()
    }

    /// Issues a fresh certificate; called on the renewal schedule.
    pub fn renew(&self) -> Result<(), crate::tls::TlsError> {
        let generation = self.remotes.generation();
        let config = (self.issue)(&self.remotes.root_user_ca_pems())?;
        *self.current.lock().expect("tls lock") = (generation, config);
        Ok(())
    }
}

/// Keeps `remotes` equal to the stored remote clusters, forever.
pub async fn watch_remotes(service: Arc<AuthService>, remotes: Arc<RemoteClusters>) {
    let store = service.store();
    loop {
        let mut watcher = store.watch(Kind::RemoteCluster);
        match store.list::<RemoteCluster>().await {
            Ok(list) => remotes.set(list),
            Err(err) => tracing::warn!(error = %err, "could not list remote clusters"),
        }
        while watcher.next().await.is_ok() {
            match store.list::<RemoteCluster>().await {
                Ok(list) => remotes.set(list),
                Err(err) => tracing::warn!(error = %err, "could not list remote clusters"),
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Carries out the handshake for one `trusted_cluster`: the root spends the
/// token, keeps our host CA, and hands back its own CAs, which become a
/// `remote_cluster` here. The token is cleared afterwards.
pub async fn establish(service: &AuthService, trusted: &TrustedCluster) -> Result<RemoteCluster, EstablishError> {
    let spec = &trusted.spec;
    let token = spec.token.clone().ok_or(EstablishError::NoToken)?;
    let trust = match (&spec.ca_pem, &spec.ca_pin) {
        (Some(pem), _) => Trust::Ca(pem.clone()),
        (None, Some(pin)) => Trust::Pin(pin.clone()),
        (None, None) => Trust::Ca(Client::find(&spec.proxy_url).await?.host_ca_pem),
    };
    let client = Client::anonymous(&spec.proxy_url, &trust)?;
    let answer = client
        .trust_join(&TrustJoinRequest {
            token,
            cluster: service.cluster().to_owned(),
            host_ca_pem: service.host_ca_tls_pem(),
            ssh_host_ca: service.host_ca_ssh(),
        })
        .await?;
    if answer.cluster != trusted.metadata.name {
        return Err(EstablishError::Name { expected: trusted.metadata.name.clone(), actual: answer.cluster });
    }
    let remote = RemoteCluster {
        metadata: Metadata::new(&answer.cluster),
        spec: RemoteClusterSpec {
            role: RemoteRole::Root,
            proxy_url: Some(spec.proxy_url.clone()),
            host_ca_pem: answer.host_ca_pem,
            user_ca_pem: Some(answer.user_ca_pem),
            ssh_host_ca: answer.ssh_host_ca,
            role_map: spec.role_map.clone(),
        },
    };
    service.store().upsert(&remote).await?;
    let mut spent = trusted.clone();
    spent.spec.token = None;
    service.store().upsert(&spent).await?;
    Ok(remote)
}

#[derive(Debug, thiserror::Error)]
pub enum EstablishError {
    #[error("the trusted_cluster carries no token; apply it again with a fresh one from the root")]
    NoToken,
    #[error("the root calls itself {actual:?}; name the trusted_cluster that, not {expected:?}")]
    Name { expected: String, actual: String },
    #[error(transparent)]
    Client(#[from] crate::ClientError),
    #[error(transparent)]
    Auth(#[from] warp_auth::Error),
}

/// On a leaf: establishes trust for every `trusted_cluster` that asks for
/// it, now and as they are applied, and drops the `remote_cluster` when one
/// is deleted. Role map changes take effect without a new handshake.
pub async fn run_leaf(service: Arc<AuthService>) {
    let store = service.store();
    loop {
        let mut watcher = store.watch(Kind::TrustedCluster);
        if let Ok(all) = store.list::<TrustedCluster>().await {
            for trusted in all {
                reconcile(&service, &trusted).await;
            }
        }
        while let Ok(event) = watcher.next().await {
            match event {
                BackendEvent::Put(item) => {
                    if let Ok(trusted) = serde_json::from_slice::<TrustedCluster>(&item.value) {
                        reconcile(&service, &trusted).await;
                    }
                }
                BackendEvent::Delete { key, .. } => {
                    let name = key.last_segment().to_owned();
                    if let Ok(Some(remote)) = store.get::<RemoteCluster>(&name).await
                        && remote.spec.role == RemoteRole::Root
                    {
                        let _ = store.delete(Kind::RemoteCluster, &name).await;
                        tracing::info!(root = %name, "trust removed");
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn reconcile(service: &AuthService, trusted: &TrustedCluster) {
    let name = trusted.name();
    let existing = service.store().get::<RemoteCluster>(name).await.ok().flatten();
    if !trusted.spec.enabled {
        if existing.is_some() {
            let _ = service.store().delete(Kind::RemoteCluster, name).await;
            tracing::info!(root = %name, "trust disabled");
        }
        return;
    }
    match existing {
        Some(mut remote) if trusted.spec.token.is_none() => {
            if remote.spec.role_map != trusted.spec.role_map
                || remote.spec.proxy_url.as_deref() != Some(&trusted.spec.proxy_url)
            {
                remote.spec.role_map = trusted.spec.role_map.clone();
                remote.spec.proxy_url = Some(trusted.spec.proxy_url.clone());
                if let Err(err) = service.store().upsert(&remote).await {
                    tracing::warn!(root = %name, error = %err, "could not update trust");
                }
            }
        }
        _ => match establish(service, trusted).await {
            Ok(_) => tracing::info!(root = %name, "trust established"),
            Err(err) => tracing::warn!(root = %name, error = %err, "trust not established"),
        },
    }
}
