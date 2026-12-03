use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;
use warp_ca::Identity;
use warp_rbac::AccessChecker;
use warp_types::{Resource, Role};

use crate::ProxyError;
use crate::identity::Renewable;

type Snapshot<R> = Arc<HashMap<String, R>>;

/// Resources of one kind fetched from the auth service and kept for a
/// short time, so requests are authorised against current data without a
/// round trip each.
#[derive(Debug)]
pub struct ResourceCache<R> {
    source: Arc<Renewable>,
    ttl: Duration,
    cached: RwLock<Option<(Instant, Snapshot<R>)>>,
}

impl<R: Resource + Send + Sync> ResourceCache<R> {
    pub fn new(source: Arc<Renewable>, ttl: Duration) -> Self {
        Self { source, ttl, cached: RwLock::new(None) }
    }

    /// One resource by name. A miss refreshes once before answering: a
    /// resource created since the last fetch is far more common than a
    /// request for one that never existed.
    pub async fn get(&self, name: &str) -> Result<Option<R>, ProxyError> {
        if let Some(found) = self.all().await?.get(name) {
            return Ok(Some(found.clone()));
        }
        Ok(self.refresh().await?.get(name).cloned())
    }

    pub async fn all(&self) -> Result<Snapshot<R>, ProxyError> {
        if let Some((at, snapshot)) = self.cached.read().await.as_ref()
            && at.elapsed() < self.ttl
        {
            return Ok(snapshot.clone());
        }
        self.refresh().await
    }

    /// Fetches now, whatever the cache holds, and keeps the result.
    pub async fn refresh(&self) -> Result<Snapshot<R>, ProxyError> {
        let mut guard = self.cached.write().await;
        let fetched = self.source.client().list_resources(R::KIND).await?;
        let mut map = HashMap::with_capacity(fetched.len());
        for value in fetched {
            let resource: R =
                serde_json::from_value(value).map_err(|e| ProxyError::Config(format!("{}: {e}", R::KIND)))?;
            map.insert(resource.name().to_owned(), resource);
        }
        let snapshot = Arc::new(map);
        *guard = Some((Instant::now(), snapshot.clone()));
        Ok(snapshot)
    }
}

impl<R: Resource + Send + Sync + Clone> ResourceCache<R> {
    /// Applies a change seen on a watch to the cached snapshot, so the
    /// cache is current without waiting for the next fetch.
    pub async fn apply(&self, resource: R) {
        let mut guard = self.cached.write().await;
        if let Some((at, snapshot)) = guard.as_mut() {
            let mut map = (**snapshot).clone();
            map.insert(resource.name().to_owned(), resource);
            *snapshot = Arc::new(map);
            *at = Instant::now();
        }
    }

    pub async fn forget(&self, name: &str) {
        let mut guard = self.cached.write().await;
        if let Some((at, snapshot)) = guard.as_mut() {
            let mut map = (**snapshot).clone();
            map.remove(name);
            *snapshot = Arc::new(map);
            *at = Instant::now();
        }
    }
}

/// Roles, plus the checker built from them for a certificate's identity.
#[derive(Debug)]
pub struct RoleCache(ResourceCache<Role>);

impl RoleCache {
    pub fn new(source: Arc<Renewable>, ttl: Duration) -> Self {
        Self(ResourceCache::new(source, ttl))
    }

    /// A role named in the certificate that no longer exists denies access,
    /// since its deny rules can no longer be evaluated.
    pub async fn checker(&self, identity: &Identity) -> Result<AccessChecker, ProxyError> {
        let mut roles = self.0.all().await?;
        if identity.roles.iter().any(|name| !roles.contains_key(name)) {
            // A role created since the last fetch, most likely; one refresh
            // tells it apart from a deleted one.
            roles = self.0.refresh().await?;
        }
        let mut held = Vec::with_capacity(identity.roles.len());
        for name in &identity.roles {
            match roles.get(name) {
                Some(role) => held.push(role.clone()),
                None => return Err(warp_rbac::Denied(format!("role {name} no longer exists")).into()),
            }
        }
        Ok(AccessChecker::new(held, identity.traits.clone()))
    }
}
