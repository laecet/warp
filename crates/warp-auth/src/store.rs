use std::sync::Arc;

use warp_backend::{Backend, Error as BackendError, Item, Key, SegmentRange, Watcher};
use warp_types::{Kind, Resource};

use crate::{Error, Result};

const RESOURCES: &str = "resources";

/// Typed resource storage on top of the key/value backend.
///
/// Resources live at `/resources/<kind>/<name>`. The backend revision is
/// surfaced as `metadata.revision`, so a caller that reads a resource,
/// changes it and calls [`Store::update`] fails if someone else wrote in
/// between.
#[derive(Clone, Debug)]
pub struct Store {
    backend: Arc<dyn Backend>,
}

impl Store {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.backend
    }

    pub fn prefix(kind: Kind) -> Key {
        Key::of([RESOURCES, kind.as_str()])
    }

    pub fn key(kind: Kind, name: &str) -> Result<Key> {
        Self::prefix(kind).child(name).map_err(|e| Error::Invalid { kind, reason: e.to_string() })
    }

    pub async fn get<R: Resource>(&self, name: &str) -> Result<Option<R>> {
        let key = Self::key(R::KIND, name)?;
        self.backend.get(&key).await?.map(|item| decode::<R>(&item)).transpose()
    }

    pub async fn expect<R: Resource>(&self, name: &str) -> Result<R> {
        self.get(name).await?.ok_or_else(|| Error::NotFound { kind: R::KIND, name: name.to_owned() })
    }

    pub async fn list<R: Resource>(&self) -> Result<Vec<R>> {
        let items = self.backend.list(&Self::prefix(R::KIND), None).await?;
        items.iter().map(decode::<R>).collect()
    }

    /// Resources whose names fall in `range`, newest first when asked; for
    /// kinds whose names sort by time.
    pub async fn list_range<R: Resource>(
        &self,
        range: SegmentRange<'_>,
        limit: Option<usize>,
        newest_first: bool,
    ) -> Result<Vec<R>> {
        let items = self.backend.list_range(&Self::prefix(R::KIND), range, limit, newest_first).await?;
        items.iter().map(decode::<R>).collect()
    }

    /// Stores a new resource; fails if one with the same name exists.
    pub async fn create<R: Resource>(&self, resource: &R) -> Result<u64> {
        let (key, value, expires) = encode(resource)?;
        self.backend.create(key, value, expires).await.map_err(|e| map_write(e, R::KIND, resource.name()))
    }

    /// Creates or replaces a resource regardless of its current revision.
    pub async fn upsert<R: Resource>(&self, resource: &R) -> Result<u64> {
        let (key, value, expires) = encode(resource)?;
        Ok(self.backend.put(key, value, expires).await?)
    }

    /// Replaces a resource only if `metadata.revision` still matches what is
    /// stored. A resource without a revision is treated like an upsert.
    pub async fn update<R: Resource>(&self, resource: &R) -> Result<u64> {
        let Some(expected) = resource.metadata().revision else {
            return self.upsert(resource).await;
        };
        let (key, value, expires) = encode(resource)?;
        self.backend.update(key, value, expires, expected).await.map_err(|e| map_write(e, R::KIND, resource.name()))
    }

    pub async fn delete(&self, kind: Kind, name: &str) -> Result<()> {
        let key = Self::key(kind, name)?;
        self.backend.delete(&key).await.map_err(|e| map_write(e, kind, name))
    }

    pub fn watch(&self, kind: Kind) -> Watcher {
        self.backend.watch(Self::prefix(kind))
    }
}

fn encode<R: Resource>(resource: &R) -> Result<(Key, Vec<u8>, Option<chrono::DateTime<chrono::Utc>>)> {
    resource.validate().map_err(|e| Error::Invalid { kind: R::KIND, reason: e.to_string() })?;
    let key = Store::key(R::KIND, resource.name())?;
    let mut stored = resource.clone();
    stored.metadata_mut().revision = None;
    Ok((key, serde_json::to_vec(&stored)?, resource.metadata().expires))
}

fn decode<R: Resource>(item: &Item) -> Result<R> {
    let mut resource: R = serde_json::from_slice(&item.value)?;
    resource.metadata_mut().revision = Some(item.revision);
    Ok(resource)
}

fn map_write(err: BackendError, kind: Kind, name: &str) -> Error {
    match err {
        BackendError::NotFound(_) => Error::NotFound { kind, name: name.to_owned() },
        BackendError::AlreadyExists(_) => Error::AlreadyExists { kind, name: name.to_owned() },
        BackendError::RevisionMismatch { .. } => Error::Conflict { kind, name: name.to_owned() },
        other => Error::Backend(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_backend::memory::Memory;
    use warp_types::{Role, RoleSpec, User};

    fn store() -> Store {
        Store::new(Arc::new(Memory::new()))
    }

    #[tokio::test]
    async fn crud_with_revisions() {
        let store = store();
        let user = User::new("alice", ["dev"]);
        store.create(&user).await.unwrap();
        assert!(matches!(store.create(&user).await, Err(Error::AlreadyExists { .. })));

        let mut loaded: User = store.expect("alice").await.unwrap();
        assert!(loaded.metadata.revision.is_some());
        loaded.spec.roles.push("ops".into());
        store.update(&loaded).await.unwrap();

        let stale = User { metadata: loaded.metadata.clone(), spec: user.spec.clone() };
        assert!(matches!(store.update(&stale).await, Err(Error::Conflict { .. })));

        let fresh: User = store.expect("alice").await.unwrap();
        assert_eq!(fresh.spec.roles, ["dev", "ops"]);
        assert_eq!(store.list::<User>().await.unwrap().len(), 1);
        assert!(store.list::<Role>().await.unwrap().is_empty());

        store.delete(Kind::User, "alice").await.unwrap();
        assert!(matches!(store.delete(Kind::User, "alice").await, Err(Error::NotFound { .. })));
        assert!(matches!(store.expect::<User>("alice").await, Err(Error::NotFound { .. })));
    }

    #[tokio::test]
    async fn validation_and_kind_separation() {
        let store = store();
        assert!(matches!(store.create(&User::new("bad name", ["dev"])).await, Err(Error::Invalid { .. })));
        store.create(&Role::new("shared", RoleSpec::default())).await.unwrap();
        store.create(&User::new("shared", ["shared"])).await.unwrap();
        assert!(store.get::<Role>("shared").await.unwrap().is_some());
        assert!(store.get::<User>("shared").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn watch_reports_kind_changes() {
        let store = store();
        let mut watcher = store.watch(Kind::Role);
        store.create(&User::new("alice", ["dev"])).await.unwrap();
        store.create(&Role::new("dev", RoleSpec::default())).await.unwrap();
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), watcher.next()).await.unwrap().unwrap();
        assert_eq!(event.key().last_segment(), "dev");
    }
}
