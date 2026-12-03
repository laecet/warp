use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use sqlx::{Row, SqlitePool as Pool};
use tokio::sync::broadcast;

use crate::{Backend, Error, Event, Item, Key, Result, Revision, SegmentRange, Watcher};

const EVENT_BUFFER: usize = 4096;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kv (
    key      TEXT    PRIMARY KEY NOT NULL,
    value    BLOB    NOT NULL,
    expires  INTEGER,
    revision INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS kv_expires ON kv (expires) WHERE expires IS NOT NULL;
CREATE TABLE IF NOT EXISTS meta (
    name  TEXT PRIMARY KEY NOT NULL,
    value INTEGER NOT NULL
);
";

/// SQLite store for a single auth process. Change notifications are
/// in-process; a second process on the same file would not see them.
#[derive(Debug)]
pub struct Sqlite {
    pool: Pool,
    revision: AtomicU64,
    events: broadcast::Sender<Event>,
}

impl Sqlite {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new().max_connections(8).connect_with(options).await.map_err(storage)?;
        Self::with_pool(pool).await
    }

    async fn with_pool(pool: SqlitePool) -> Result<Self> {
        sqlx::raw_sql(SCHEMA).execute(&pool).await.map_err(storage)?;
        // Deletes consume revisions without leaving a row, so the high-water
        // mark is kept separately; a revision is never reissued after a restart.
        let max: Option<i64> =
            sqlx::query_scalar("SELECT MAX(revision) FROM kv").fetch_one(&pool).await.map_err(storage)?;
        let mark: Option<i64> = sqlx::query_scalar("SELECT value FROM meta WHERE name = 'revision'")
            .fetch_optional(&pool)
            .await
            .map_err(storage)?;
        let start = max.unwrap_or(0).max(mark.unwrap_or(0));
        Ok(Self {
            pool,
            revision: AtomicU64::new(start.try_into().unwrap_or(0)),
            events: broadcast::channel(EVENT_BUFFER).0,
        })
    }

    fn next_revision(&self) -> Revision {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let pool = self.pool.clone();
        tokio::spawn(async move {
            let _ = sqlx::query(
                "INSERT INTO meta (name, value) VALUES ('revision', ?)
                 ON CONFLICT(name) DO UPDATE SET value = MAX(value, excluded.value)",
            )
            .bind(to_i64(revision))
            .execute(&pool)
            .await;
        });
        revision
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    async fn upsert(&self, item: &Item) -> Result<()> {
        sqlx::query(
            "INSERT INTO kv (key, value, expires, revision) VALUES (?, ?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires = excluded.expires, revision = excluded.revision",
        )
        .bind(item.key.as_str())
        .bind(&item.value)
        .bind(item.expires.map(|t| t.timestamp_millis()))
        .bind(to_i64(item.revision))
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        Ok(())
    }
}

fn storage(err: sqlx::Error) -> Error {
    Error::Storage(Box::new(err))
}

fn to_i64(revision: Revision) -> i64 {
    i64::try_from(revision).expect("revision fits in i64")
}

fn now_millis() -> i64 {
    Utc::now().timestamp_millis()
}

fn item_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Item> {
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
impl Backend for Sqlite {
    async fn get(&self, key: &Key) -> Result<Option<Item>> {
        let row = sqlx::query(
            "SELECT key, value, expires, revision FROM kv WHERE key = ? AND (expires IS NULL OR expires > ?)",
        )
        .bind(key.as_str())
        .bind(now_millis())
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?;
        row.as_ref().map(item_from_row).transpose()
    }

    async fn put(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision> {
        let item = Item { key, value, expires, revision: self.next_revision() };
        self.upsert(&item).await?;
        let revision = item.revision;
        self.emit(Event::Put(item));
        Ok(revision)
    }

    async fn create(&self, key: Key, value: Vec<u8>, expires: Option<DateTime<Utc>>) -> Result<Revision> {
        let item = Item { key, value, expires, revision: self.next_revision() };
        let result = sqlx::query(
            "INSERT INTO kv (key, value, expires, revision) VALUES (?, ?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, expires = excluded.expires, revision = excluded.revision
             WHERE kv.expires IS NOT NULL AND kv.expires <= ?",
        )
        .bind(item.key.as_str())
        .bind(&item.value)
        .bind(item.expires.map(|t| t.timestamp_millis()))
        .bind(to_i64(item.revision))
        .bind(now_millis())
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        if result.rows_affected() == 0 {
            return Err(Error::AlreadyExists(item.key));
        }
        let revision = item.revision;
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
        let item = Item { key, value, expires, revision: self.next_revision() };
        let result = sqlx::query(
            "UPDATE kv SET value = ?, expires = ?, revision = ?
             WHERE key = ? AND revision = ? AND (expires IS NULL OR expires > ?)",
        )
        .bind(&item.value)
        .bind(item.expires.map(|t| t.timestamp_millis()))
        .bind(to_i64(item.revision))
        .bind(item.key.as_str())
        .bind(to_i64(expected))
        .bind(now_millis())
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        if result.rows_affected() == 0 {
            return match self.get(&item.key).await? {
                Some(current) => Err(Error::RevisionMismatch { key: item.key, expected, actual: current.revision }),
                None => Err(Error::NotFound(item.key)),
            };
        }
        let revision = item.revision;
        self.emit(Event::Put(item));
        Ok(revision)
    }

    async fn delete(&self, key: &Key) -> Result<()> {
        let result = sqlx::query("DELETE FROM kv WHERE key = ? AND (expires IS NULL OR expires > ?)")
            .bind(key.as_str())
            .bind(now_millis())
            .execute(&self.pool)
            .await
            .map_err(storage)?;
        if result.rows_affected() == 0 {
            return Err(Error::NotFound(key.clone()));
        }
        self.emit(Event::Delete { key: key.clone(), revision: self.next_revision() });
        Ok(())
    }

    async fn list(&self, prefix: &Key, limit: Option<usize>) -> Result<Vec<Item>> {
        let (lo, hi) = prefix.range_bounds();
        let rows = sqlx::query(
            "SELECT key, value, expires, revision FROM kv
             WHERE key >= ? AND key < ? AND (expires IS NULL OR expires > ?)
             ORDER BY key LIMIT ?",
        )
        .bind(lo)
        .bind(hi)
        .bind(now_millis())
        .bind(limit.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX)))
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
             WHERE key >= ? AND key < ? AND (expires IS NULL OR expires > ?)
             ORDER BY key DESC LIMIT ?"
        } else {
            "SELECT key, value, expires, revision FROM kv
             WHERE key >= ? AND key < ? AND (expires IS NULL OR expires > ?)
             ORDER BY key ASC LIMIT ?"
        };
        let rows = sqlx::query(sql)
            .bind(lo)
            .bind(hi)
            .bind(now_millis())
            .bind(limit.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX)))
            .fetch_all(&self.pool)
            .await
            .map_err(storage)?;
        rows.iter().map(item_from_row).collect()
    }

    async fn delete_prefix(&self, prefix: &Key) -> Result<u64> {
        let (lo, hi) = prefix.range_bounds();
        let rows = sqlx::query("DELETE FROM kv WHERE key >= ? AND key < ? RETURNING key")
            .bind(lo)
            .bind(hi)
            .fetch_all(&self.pool)
            .await
            .map_err(storage)?;
        for row in &rows {
            let key: String = row.get("key");
            self.emit(Event::Delete { key: Key::new(key.split('/').skip(1))?, revision: self.next_revision() });
        }
        Ok(rows.len() as u64)
    }

    async fn purge_expired(&self) -> Result<u64> {
        let result = sqlx::query("DELETE FROM kv WHERE expires IS NOT NULL AND expires <= ?")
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
