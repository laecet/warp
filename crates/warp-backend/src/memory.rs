use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::broadcast;

use crate::{Backend, Error, Event, Item, Key, Result, Revision, SegmentRange, Watcher};

const EVENT_BUFFER: usize = 4096;

/// In-memory store for tests and single-process development.
#[derive(Debug)]
pub struct Memory {
    items: Mutex<BTreeMap<String, Item>>,
    revision: AtomicU64,
    events: broadcast::Sender<Event>,
}

impl Default for Memory {
    fn default() -> Self {
        Self::new()
    }
}

impl Memory {
    pub fn new() -> Self {
        Self {
            items: Mutex::new(BTreeMap::new()),
            revision: AtomicU64::new(0),
            events: broadcast::channel(EVENT_BUFFER).0,
        }
    }

    fn next_revision(&self) -> Revision {
        self.revision.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    fn live(items: &mut BTreeMap<String, Item>, key: &Key, now: DateTime<Utc>) -> Option<Item> {
        match items.get(key.as_str()) {
            Some(item) if item.is_expired_at(now) => {
                items.remove(key.as_str());
                None
            }
            Some(item) => Some(item.clone()),
            None => None,
        }
    }

    fn write(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Item {
        Item { key, value, expires, revision: self.next_revision() }
    }
}

#[async_trait]
impl Backend for Memory {
    async fn get(&self, key: &Key) -> Result<Option<Item>> {
        let mut items = self.items.lock().expect("memory backend lock");
        Ok(Self::live(&mut items, key, Utc::now()))
    }

    async fn put(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision> {
        // Revision and insertion under one lock, so revisions are stored
        // and announced in the order they were issued.
        let mut items = self.items.lock().expect("memory backend lock");
        let item = self.write(key, value, expires);
        let revision = item.revision;
        items.insert(item.key.as_str().to_owned(), item.clone());
        drop(items);
        self.emit(Event::Put(item));
        Ok(revision)
    }

    async fn create(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision> {
        let mut items = self.items.lock().expect("memory backend lock");
        if Self::live(&mut items, &key, Utc::now()).is_some() {
            return Err(Error::AlreadyExists(key));
        }
        let item = self.write(key, value, expires);
        let revision = item.revision;
        items.insert(item.key.as_str().to_owned(), item.clone());
        drop(items);
        self.emit(Event::Put(item));
        Ok(revision)
    }

    async fn update(
        &self,
        key: Key,
        value: Vec<u8>,
        expires: Option<DateTime<Utc>>,
        expected: Revision,
    ) -> Result<Revision> {
        let mut items = self.items.lock().expect("memory backend lock");
        let current = Self::live(&mut items, &key, Utc::now()).ok_or_else(|| Error::NotFound(key.clone()))?;
        if current.revision != expected {
            return Err(Error::RevisionMismatch { key, expected, actual: current.revision });
        }
        let item = self.write(key, value, expires);
        let revision = item.revision;
        items.insert(item.key.as_str().to_owned(), item.clone());
        drop(items);
        self.emit(Event::Put(item));
        Ok(revision)
    }

    async fn delete(&self, key: &Key) -> Result<()> {
        let mut items = self.items.lock().expect("memory backend lock");
        if Self::live(&mut items, key, Utc::now()).is_none() {
            return Err(Error::NotFound(key.clone()));
        }
        items.remove(key.as_str());
        drop(items);
        self.emit(Event::Delete { key: key.clone(), revision: self.next_revision() });
        Ok(())
    }

    async fn list(&self, prefix: &Key, limit: Option<usize>) -> Result<Vec<Item>> {
        let now = Utc::now();
        let (lo, hi) = prefix.range_bounds();
        let items = self.items.lock().expect("memory backend lock");
        Ok(items
            .range(lo..hi)
            .map(|(_, item)| item)
            .filter(|item| !item.is_expired_at(now))
            .take(limit.unwrap_or(usize::MAX))
            .cloned()
            .collect())
    }

    async fn list_range(
        &self,
        prefix: &Key,
        range: SegmentRange<'_>,
        limit: Option<usize>,
        newest_first: bool,
    ) -> Result<Vec<Item>> {
        let now = Utc::now();
        let (lo, hi) = range.bounds(prefix);
        let items = self.items.lock().expect("memory backend lock");
        let live = items.range(lo..hi).map(|(_, item)| item).filter(|item| !item.is_expired_at(now));
        let limit = limit.unwrap_or(usize::MAX);
        Ok(if newest_first { live.rev().take(limit).cloned().collect() } else { live.take(limit).cloned().collect() })
    }

    async fn delete_prefix(&self, prefix: &Key) -> Result<u64> {
        let (lo, hi) = prefix.range_bounds();
        let mut items = self.items.lock().expect("memory backend lock");
        let keys: Vec<String> = items.range(lo..hi).map(|(k, _)| k.clone()).collect();
        for k in &keys {
            items.remove(k);
        }
        drop(items);
        for k in &keys {
            let key = Key::new(k.split('/').skip(1))?;
            self.emit(Event::Delete { key, revision: self.next_revision() });
        }
        Ok(keys.len() as u64)
    }

    async fn purge_expired(&self) -> Result<u64> {
        let now = Utc::now();
        let mut items = self.items.lock().expect("memory backend lock");
        let before = items.len();
        items.retain(|_, item| !item.is_expired_at(now));
        Ok((before - items.len()) as u64)
    }

    fn watch(&self, prefix: Key) -> Watcher {
        Watcher::new(prefix, self.events.subscribe())
    }
}
