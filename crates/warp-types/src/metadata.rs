use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::labels::Labels;

pub const MAX_NAME_LEN: usize = 255;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub name: String,
    #[serde(default, skip_serializing_if = "Labels::is_empty")]
    pub labels: Labels,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<DateTime<Utc>>,
    /// Storage revision, set by the backend on write. Used for optimistic
    /// concurrency; never set by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

impl Metadata {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), ..Self::default() }
    }

    #[must_use]
    pub fn with_labels(mut self, labels: Labels) -> Self {
        self.labels = labels;
        self
    }

    #[must_use]
    pub fn with_expiry(mut self, expires: DateTime<Utc>) -> Self {
        self.expires = Some(expires);
        self
    }

    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires.is_some_and(|t| t <= now)
    }

    pub fn validate(&self) -> Result<(), NameError> {
        validate_name(&self.name)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NameError {
    #[error("name must not be empty")]
    Empty,
    #[error("name is longer than {MAX_NAME_LEN} characters")]
    TooLong,
    #[error(
        "name {0:?} may only contain letters, digits, '.', '_', '-' and '@', and must start with a letter or digit"
    )]
    InvalidChars(String),
}

/// Resource names appear in storage keys, certificates and log lines, so the
/// allowed alphabet is deliberately small.
pub fn validate_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(NameError::TooLong);
    }
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
    if first_ok && rest_ok { Ok(()) } else { Err(NameError::InvalidChars(name.to_owned())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(validate_name("admin"), Ok(()));
        assert_eq!(validate_name("alice@example.com"), Ok(()));
        assert_eq!(validate_name("node-1.eu_west"), Ok(()));
        assert_eq!(validate_name(""), Err(NameError::Empty));
        assert_eq!(validate_name(&"a".repeat(256)), Err(NameError::TooLong));
        assert!(matches!(validate_name("-lead"), Err(NameError::InvalidChars(_))));
        assert!(matches!(validate_name("a/b"), Err(NameError::InvalidChars(_))));
        assert!(matches!(validate_name("a b"), Err(NameError::InvalidChars(_))));
    }

    #[test]
    fn expiry() {
        let now = Utc::now();
        assert!(!Metadata::new("x").is_expired_at(now));
        assert!(Metadata::new("x").with_expiry(now).is_expired_at(now));
        assert!(!Metadata::new("x").with_expiry(now + chrono::Duration::seconds(1)).is_expired_at(now));
    }

    #[test]
    fn omits_empty_fields() {
        let json = serde_json::to_string(&Metadata::new("x")).unwrap();
        assert_eq!(json, r#"{"name":"x"}"#);
    }
}
