//! The audit log: events kept in the store for a retention period.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use warp_backend::SegmentRange;
use warp_types::Event;

use crate::{Result, Store};

pub const DEFAULT_RETENTION: Duration = Duration::from_hours(24 * 90);
/// Events read per round trip when a filter needs more than the range.
const PAGE: usize = 500;
/// Limit when the caller gives none; the whole log is still reachable with
/// `since`.
const DEFAULT_LIMIT: usize = 1000;

/// Event names start with their time in this form, so a time is also a key.
pub fn name_prefix(time: DateTime<Utc>) -> String {
    time.format("%Y%m%dT%H%M%S%.6fZ").to_string()
}

/// What to list from the log. Everything is optional; the newest `limit`
/// matching events come back, oldest first.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EventFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct Audit {
    store: Store,
    retention: Duration,
}

impl Audit {
    pub fn new(store: Store, retention: Duration) -> Self {
        Self { store, retention }
    }

    pub async fn record(&self, mut event: Event) -> Result<()> {
        let keep = chrono::Duration::from_std(self.retention).unwrap_or_else(|_| chrono::Duration::days(90));
        event.metadata.expires = Some(event.spec.time + keep);
        self.store.create(&event).await?;
        Ok(())
    }

    /// Scans the store newest-first from `since`, a page at a time, until
    /// `limit` events match; returns them oldest first.
    pub async fn list(&self, filter: &EventFilter) -> Result<Vec<Event>> {
        let limit = filter.limit.unwrap_or(DEFAULT_LIMIT);
        let from = filter.since.map(name_prefix);
        let matches = |e: &Event| {
            filter.user.as_deref().is_none_or(|u| e.spec.user.as_deref() == Some(u))
                && filter
                    .event_type
                    .as_deref()
                    .is_none_or(|t| e.spec.event_type == t || e.spec.event_type.starts_with(&format!("{t}.")))
        };
        let mut found: Vec<Event> = Vec::new();
        let mut before: Option<String> = None;
        while found.len() < limit {
            let range = SegmentRange { from: from.as_deref(), to: before.as_deref() };
            let page: Vec<Event> = self.store.list_range(range, Some(PAGE), true).await?;
            let Some(last) = page.last() else { break };
            before = Some(last.metadata.name.clone());
            let exhausted = page.len() < PAGE;
            found.extend(page.into_iter().filter(matches).take(limit - found.len()));
            if exhausted {
                break;
            }
        }
        found.reverse();
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use warp_backend::memory::Memory;

    #[tokio::test]
    async fn filters_and_limits_newest() {
        let audit = Audit::new(Store::new(Arc::new(Memory::new())), Duration::from_secs(60));
        audit.record(Event::new("user.login").user("alice")).await.unwrap();
        audit.record(Event::new("user.login.failed").user("bob")).await.unwrap();
        audit.record(Event::new("session.start").user("alice")).await.unwrap();

        let all = audit.list(&EventFilter::default()).await.unwrap();
        assert_eq!(all.len(), 3);
        assert!(all.windows(2).all(|w| w[0].spec.time <= w[1].spec.time));
        assert!(all.iter().all(|e| e.metadata.expires.is_some()));

        let alice = audit.list(&EventFilter { user: Some("alice".into()), ..Default::default() }).await.unwrap();
        assert_eq!(alice.len(), 2);
        let logins =
            audit.list(&EventFilter { event_type: Some("user.login".into()), ..Default::default() }).await.unwrap();
        assert_eq!(logins.len(), 2, "a type prefix matches its sub-types");
        let since_second =
            audit.list(&EventFilter { since: Some(all[1].spec.time), ..Default::default() }).await.unwrap();
        assert_eq!(since_second.len(), 2, "since is inclusive and applied as a key range");
        let last = audit.list(&EventFilter { limit: Some(1), ..Default::default() }).await.unwrap();
        assert_eq!(last[0].spec.event_type, "session.start");
        let none = audit
            .list(&EventFilter { since: Some(Utc::now() + chrono::Duration::hours(1)), ..Default::default() })
            .await
            .unwrap();
        assert!(none.is_empty());
    }

    #[tokio::test]
    async fn filtered_listing_pages_through_the_store() {
        let audit = Audit::new(Store::new(Arc::new(Memory::new())), Duration::from_secs(60));
        for i in 0..1203 {
            let user = if i % 100 == 0 { "rare" } else { "common" };
            audit.record(Event::new("tick").user(user).detail("i", i)).await.unwrap();
        }
        let rare = audit.list(&EventFilter { user: Some("rare".into()), ..Default::default() }).await.unwrap();
        assert_eq!(rare.len(), 13, "matches beyond the first page are found");
        assert_eq!(rare[0].spec.details["i"], 0);
        assert_eq!(rare[12].spec.details["i"], 1200);
        let last_two =
            audit.list(&EventFilter { user: Some("rare".into()), limit: Some(2), ..Default::default() }).await.unwrap();
        assert_eq!(last_two.iter().map(|e| e.spec.details["i"].as_u64().unwrap()).collect::<Vec<_>>(), [1100, 1200]);
        let capped = audit.list(&EventFilter::default()).await.unwrap();
        assert_eq!(capped.len(), 1000, "the default limit keeps the newest");
        assert_eq!(capped[0].spec.details["i"], 203);
    }
}
