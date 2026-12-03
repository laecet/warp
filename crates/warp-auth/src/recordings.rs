//! Session recordings uploaded by servers, kept for the audit retention
//! period beside their `recording` records.

use std::time::Duration;

use chrono::Utc;
use warp_backend::Key;
use warp_types::Recording;

use crate::{Result, Store};

const PREFIX: &str = "recordings";

#[derive(Clone, Debug)]
pub struct Recordings {
    store: Store,
    retention: Duration,
}

impl Recordings {
    pub fn new(store: Store, retention: Duration) -> Self {
        Self { store, retention }
    }

    fn key(id: &str) -> Result<Key> {
        Key::new([PREFIX, id])
            .map_err(|e| crate::Error::Invalid { kind: warp_types::Kind::Recording, reason: e.to_string() })
    }

    /// Keeps the record and the asciicast until retention ends.
    pub async fn save(&self, mut recording: Recording, cast: &[u8]) -> Result<()> {
        let keep = chrono::Duration::from_std(self.retention).unwrap_or_else(|_| chrono::Duration::days(90));
        let expires = Utc::now() + keep;
        recording.metadata.expires = Some(expires);
        recording.spec.bytes = cast.len() as u64;
        // The record first: a duplicate name fails here, before any blob
        // could overwrite an existing recording.
        self.store.create(&recording).await?;
        self.store.backend().put(Self::key(&recording.metadata.name)?, cast.to_vec(), Some(expires)).await?;
        Ok(())
    }

    pub async fn cast(&self, id: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.store.backend().get(&Self::key(id)?).await?.map(|item| item.value))
    }
}
