use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// One entry of the audit log: who did what, when, as seen by the auth
/// service or reported by a proxy or server. Names sort chronologically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "event")]
pub struct Event {
    pub metadata: Metadata,
    pub spec: EventSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSpec {
    pub time: DateTime<Utc>,
    /// Dotted type, e.g. `user.login`, `session.start`, `access.denied`.
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Hostname of the service that reported the event; the auth service
    /// itself leaves this empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub details: serde_json::Map<String, serde_json::Value>,
}

impl Event {
    /// A new event stamped now, with a name that sorts by time.
    pub fn new(event_type: impl Into<String>) -> Self {
        let time = Utc::now();
        let suffix: u32 = rand::random();
        Self {
            metadata: Metadata::new(format!("{}-{suffix:08x}", time.format("%Y%m%dT%H%M%S%.6fZ"))),
            spec: EventSpec { time, event_type: event_type.into(), ..EventSpec::default() },
        }
    }

    #[must_use]
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.spec.user = Some(user.into());
        self
    }

    #[must_use]
    pub fn detail(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.spec.details.insert(key.to_owned(), value.into());
        self
    }
}

impl EventSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.event_type.is_empty() {
            return Err(ValidationError::invalid("event type must not be empty"));
        }
        Ok(())
    }
}

resource!(Event, Kind::Event);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_sort_by_time_and_details_round_trip() {
        let first = Event::new("user.login").user("alice").detail("method", "password");
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = Event::new("user.login");
        assert!(first.metadata.name < second.metadata.name);
        let json = serde_json::to_value(&first).unwrap();
        assert_eq!(json["spec"]["type"], "user.login");
        assert_eq!(json["spec"]["details"]["method"], "password");
        let back: Event = serde_json::from_value(json).unwrap();
        assert_eq!(back, first);
    }
}
