//! Storage for the auth service.
//!
//! The backend is a key/value store with per-item expiry, monotonically
//! increasing revisions for optimistic concurrency, and change notifications.
//! Everything above it (resources, sessions, audit) is built on this small
//! surface, so swapping SQLite for Postgres touches one module.

mod key;
pub mod memory;
pub mod postgres;
pub mod sqlite;

pub use key::{Key, KeyError};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::broadcast;

pub type Revision = u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub key: Key,
    pub value: Vec<u8>,
    pub expires: Option<DateTime<Utc>>,
    pub revision: Revision,
}

impl Item {
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires.is_some_and(|t| t <= now)
    }
}

/// A change to the store, delivered to watchers after it is durable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Put(Item),
    Delete { key: Key, revision: Revision },
}

impl Event {
    pub fn key(&self) -> &Key {
        match self {
            Event::Put(item) => &item.key,
            Event::Delete { key, .. } => key,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key {0} not found")]
    NotFound(Key),
    #[error("key {0} already exists")]
    AlreadyExists(Key),
    #[error("key {key} is at revision {actual}, expected {expected}")]
    RevisionMismatch { key: Key, expected: Revision, actual: Revision },
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("storage: {0}")]
    Storage(Box<dyn std::error::Error + Send + Sync>),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Watch events for keys under a prefix. Lagging watchers lose events and
/// receive [`broadcast::error::RecvError::Lagged`]; callers should re-list.
#[derive(Debug)]
pub struct Watcher {
    prefix: Key,
    rx: broadcast::Receiver<Event>,
}

impl Watcher {
    pub fn new(prefix: Key, rx: broadcast::Receiver<Event>) -> Self {
        Self { prefix, rx }
    }

    pub async fn next(&mut self) -> std::result::Result<Event, broadcast::error::RecvError> {
        loop {
            let event = self.rx.recv().await?;
            if self.prefix.contains(event.key()) {
                return Ok(event);
            }
        }
    }
}

/// Bounds on the last key segment: `from` inclusive, `to` exclusive.
#[derive(Clone, Copy, Debug, Default)]
pub struct SegmentRange<'a> {
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
}

impl SegmentRange<'_> {
    /// The raw key bounds for `prefix`.
    pub fn bounds(&self, prefix: &Key) -> (String, String) {
        let (lo, hi) = prefix.range_bounds();
        let lo = self.from.map_or(lo, |f| format!("{}/{f}", prefix.as_str()));
        let hi = self.to.map_or(hi, |t| format!("{}/{t}", prefix.as_str()));
        (lo, hi)
    }
}

#[async_trait]
pub trait Backend: Send + Sync + std::fmt::Debug {
    async fn get(&self, key: &Key) -> Result<Option<Item>>;

    /// Creates or replaces the item.
    async fn put(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision>;

    /// Creates the item; fails with [`Error::AlreadyExists`] if it is present
    /// and not expired.
    async fn create(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision>;

    /// Replaces the item only if it is still at `expected`.
    async fn update(
        &self,
        key: Key,
        value: Vec<u8>,
        expires: Option<DateTime<Utc>>,
        expected: Revision,
    ) -> Result<Revision>;

    async fn delete(&self, key: &Key) -> Result<()>;

    /// Lists every item under `prefix`, in key order.
    async fn list(&self, prefix: &Key, limit: Option<usize>) -> Result<Vec<Item>>;

    /// Lists items under `prefix` whose last segment is within `range`,
    /// ascending, or descending from the end when `newest_first`. Keys
    /// that sort by time make this a time-range scan.
    async fn list_range(
        &self,
        prefix: &Key,
        range: SegmentRange<'_>,
        limit: Option<usize>,
        newest_first: bool,
    ) -> Result<Vec<Item>>;

    /// Deletes every item under `prefix` and returns how many were removed.
    async fn delete_prefix(&self, prefix: &Key) -> Result<u64>;

    /// Removes expired items and returns how many were removed. Reads already
    /// hide expired items; this only reclaims space.
    async fn purge_expired(&self) -> Result<u64>;

    fn watch(&self, prefix: Key) -> Watcher;
}

#[doc(hidden)]
pub mod testing;
