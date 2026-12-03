//! PostgreSQL store for one or more auth processes. Revisions come from a
//! sequence and change notifications travel through `NOTIFY`, so every
//! process sees every write, including its own, in commit order.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions};
use sqlx::{Postgres as Pg, Row, Transaction};
use tokio::sync::broadcast;

use crate::{Backend, Error, Event, Item, Key, Result, Revision, SegmentRange, Watcher};

const EVENT_BUFFER: usize = 4096;
const CHANNEL: &str = "warp_kv";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kv (
    key      TEXT   PRIMARY KEY NOT NULL,
    value    BYTEA  NOT NULL,
    expires  BIGINT,
    revision BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS kv_expires ON kv (expires) WHERE expires IS NOT NULL;
CREATE SEQUENCE IF NOT EXISTS kv_revision;
";

#[derive(Debug)]
pub struct Postgres {
    pool: PgPool,
    events: broadcast::Sender<Event>,
    listener: Option<tokio::task::JoinHandle<()>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Notice {
    op: String,
    key: String,
    revision: i64,
}

impl Postgres {
    pub async fn open(url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new().max_connections(16).connect(url).await.map_err(storage)?;
        sqlx::raw_sql(SCHEMA).execute(&pool).await.map_err(storage)?;
        let events = broadcast::channel(EVENT_BUFFER).0;
        let mut listener = PgListener::connect_with(&pool).await.map_err(storage)?;
        listener.listen(CHANNEL).await.map_err(storage)?;
        let task = tokio::spawn(relay(listener, pool.clone(), events.clone()));
        Ok(Self { pool, events, listener: Some(task) })
    }

    /// Empties the store; for tests that share a database.
    #[doc(hidden)]
    pub async fn clear(&self) -> Result<()> {
        sqlx::query("TRUNCATE kv").execute(&self.pool).await.map_err(storage)?;
        Ok(())
    }

    async fn notify(tx: &mut Transaction<'_, Pg>, op: &str, key: &Key, revision: i64) -> Result<()> {
        let payload = serde_json::to_string(&Notice { op: op.into(), key: key.as_str().to_owned(), revision })
            .map_err(|e| Error::Storage(Box::new(e)))?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(payload)
            .execute(&mut **tx)
            .await
            .map_err(storage)?;
        Ok(())
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        if let Some(task) = self.listener.take() {
            task.abort();
        }
    }
}

/// Turns notifications into events. A put fetches the row at that
/// revision; a row already overwritten is skipped, since its own put
/// follows.
async fn relay(mut listener: PgListener, pool: PgPool, events: broadcast::Sender<Event>) {
    loop {
        let notification = match listener.recv().await {
            Ok(n) => n,
            Err(err) => {
                tracing::warn!(error = %err, "postgres notification stream failed; reconnecting");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };
        let Ok(notice) = serde_json::from_str::<Notice>(notification.payload()) else { continue };
        let Ok(key) = Key::new(notice.key.split('/').skip(1)) else { continue };
        let revision = u64::try_from(notice.revision).unwrap_or(0);
        let event = if notice.op == "put" {
            let row = sqlx::query("SELECT key, value, expires, revision FROM kv WHERE key = $1 AND revision = $2")
                .bind(&notice.key)
                .bind(notice.revision)
                .fetch_optional(&pool)
                .await;
            match row {
                Ok(Some(row)) => match item_from_row(&row) {
                    Ok(item) => Event::Put(item),
                    Err(_) => continue,
                },
                _ => continue,
            }
        } else {
            Event::Delete { key, revision }
        };
        let _ = events.send(event);
    }
}

fn storage(err: sqlx::Error) -> Error {
    Error::Storage(Box::new(err))
}

fn now_millis() -> i64 {
    Utc::now().timestamp_millis()
}

fn item_from_row(row: &sqlx::postgres::PgRow) -> Result<Item> {
    let key: String = row.get("key");
    let expires: Option<i64> = row.get("expires");
    let revision: i64 = row.get("revision");
    Ok(Item {
        key: Key::new(key.split('/').skip(1))?,
        value: row.get("value"),
        expires: expires.and_then(DateTime::<Utc>::from_timestamp_millis),
        revision: revision.try_into().unwrap_or(0),
    })
}

#[async_trait]
impl Backend for Postgres {
    async fn get(&self, key: &Key) -> Result<Option<Item>> {
        let row = sqlx::query(
            "SELECT key, value, expires, revision FROM kv WHERE key = $1 AND (expires IS NULL OR expires > $2)",
        )
        .bind(key.as_str())
        .bind(now_millis())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?;
        row.as_ref().map(item_from_row).transpose()
    }

    async fn put(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision> {
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let revision: i64 = sqlx::query_scalar(
            "INSERT INTO kv (key, value, expires, revision) VALUES ($1, $2, $3, nextval('kv_revision'))
             ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires = excluded.expires, revision = excluded.revision
             RETURNING revision",
        )
        .bind(key.as_str())
        .bind(&value)
        .bind(expires.map(|t| t.timestamp_millis()))
        .fetch_one(&mut *tx)
        .await
        .map_err(storage)?;
        Self::notify(&mut tx, "put", &key, revision).await?;
        tx.commit().await.map_err(storage)?;
        Ok(u64::try_from(revision).unwrap_or(0))
    }

    async fn create(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision> {
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let revision: Option<i64> = sqlx::query_scalar(
            "INSERT INTO kv (key, value, expires, revision) VALUES ($1, $2, $3, nextval('kv_revision'))
             ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires = excluded.expires, revision = excluded.revision
             WHERE kv.expires IS NOT NULL AND kv.expires <= $4
             RETURNING revision",
        )
        .bind(key.as_str())
        .bind(&value)
        .bind(expires.map(|t| t.timestamp_millis()))
        .bind(now_millis())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let Some(revision) = revision else {
            return Err(Error::AlreadyExists(key));
        };
        Self::notify(&mut tx, "put", &key, revision).await?;
        tx.commit().await.map_err(storage)?;
        Ok(u64::try_from(revision).unwrap_or(0))
    }

    async fn update(
        &self,
        key: Key,
        value: Vec<u8>,
        expires: Option<DateTime<Utc>>,
        expected: Revision,
    ) -> Result<Revision> {
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let revision: Option<i64> = sqlx::query_scalar(
            "UPDATE kv SET value = $1, expires = $2, revision = nextval('kv_revision')
             WHERE key = $3 AND revision = $4 AND (expires IS NULL OR expires > $5)
             RETURNING revision",
        )
        .bind(&value)
        .bind(expires.map(|t| t.timestamp_millis()))
        .bind(key.as_str())
        .bind(i64::try_from(expected).unwrap_or(i64::MAX))
        .bind(now_millis())
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?;
        let Some(revision) = revision else {
            drop(tx);
            return match self.get(&key).await? {
                Some(current) => Err(Error::RevisionMismatch { key, expected, actual: current.revision }),
                None => Err(Error::NotFound(key)),
            };
        };
        Self::notify(&mut tx, "put", &key, revision).await?;
        tx.commit().await.map_err(storage)?;
        Ok(u64::try_from(revision).unwrap_or(0))
    }

    async fn delete(&self, key: &Key) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let deleted = sqlx::query("DELETE FROM kv WHERE key = $1 AND (expires IS NULL OR expires > $2)")
            .bind(key.as_str())
            .bind(now_millis())
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        if deleted.rows_affected() == 0 {
            return Err(Error::NotFound(key.clone()));
        }
        let revision: i64 =
            sqlx::query_scalar("SELECT nextval('kv_revision')").fetch_one(&mut *tx).await.map_err(storage)?;
        Self::notify(&mut tx, "delete", key, revision).await?;
        tx.commit().await.map_err(storage)?;
        Ok(())
    }

    async fn list(&self, prefix: &Key, limit: Option<usize>) -> Result<Vec<Item>> {
        let (lo, hi) = prefix.range_bounds();
        let rows = sqlx::query(
            "SELECT key, value, expires, revision FROM kv
             WHERE key >= $1 AND key < $2 AND (expires IS NULL OR expires > $3)
             ORDER BY key LIMIT $4",
        )
        .bind(lo)
        .bind(hi)
        .bind(now_millis())
        .bind(limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX)))
        .fetch_all(&self.pool)
        .await
        .map_err(storage)?;
        rows.iter().map(item_from_row).collect()
    }

    async fn list_range(
        &self,
        prefix: &Key,
        range: SegmentRange<'_>,
        limit: Option<usize>,
        newest_first: bool,
    ) -> Result<Vec<Item>> {
        let (lo, hi) = range.bounds(prefix);
        let sql = if newest_first {
            "SELECT key, value, expires, revision FROM kv
             WHERE key >= $1 AND key < $2 AND (expires IS NULL OR expires > $3)
             ORDER BY key DESC LIMIT $4"
        } else {
            "SELECT key, value, expires, revision FROM kv
             WHERE key >= $1 AND key < $2 AND (expires IS NULL OR expires > $3)
             ORDER BY key ASC LIMIT $4"
        };
        let rows = sqlx::query(sql)
            .bind(lo)
            .bind(hi)
            .bind(now_millis())
            .bind(limit.map(|n| i64::try_from(n).unwrap_or(i64::MAX)))
            .fetch_all(&self.pool)
            .await
            .map_err(storage)?;
        rows.iter().map(item_from_row).collect()
    }

    async fn delete_prefix(&self, prefix: &Key) -> Result<u64> {
        let (lo, hi) = prefix.range_bounds();
        let mut tx = self.pool.begin().await.map_err(storage)?;
        let rows = sqlx::query("DELETE FROM kv WHERE key >= $1 AND key < $2 RETURNING key")
            .bind(lo)
            .bind(hi)
            .fetch_all(&mut *tx)
            .await
            .map_err(storage)?;
        for row in &rows {
            let key: String = row.get("key");
            let key = Key::new(key.split('/').skip(1))?;
            let revision: i64 =
                sqlx::query_scalar("SELECT nextval('kv_revision')").fetch_one(&mut *tx).await.map_err(storage)?;
            Self::notify(&mut tx, "delete", &key, revision).await?;
        }
        tx.commit().await.map_err(storage)?;
        Ok(rows.len() as u64)
    }

    async fn purge_expired(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM kv WHERE expires IS NOT NULL AND expires <= $1")
            .bind(now_millis())
            .execute(&self.pool)
            .await
            .map_err(storage)?;
        Ok(result.rows_affected())
    }

    fn watch(&self, prefix: Key) -> Watcher {
        Watcher::new(prefix, self.events.subscribe())
    }
}

/// Keeps `Arc` in the public surface for callers that share one store.
pub type Shared = Arc<Postgres>;
