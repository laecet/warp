use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Key/value labels attached to a resource.
pub type Labels = BTreeMap<String, String>;

pub const WILDCARD: &str = "*";

/// Matches resources by their labels.
///
/// Every key in the selector must be present on the resource with one of the
/// listed values. `"*"` as a value matches any value; `"*"` as a key with
/// `"*"` as a value matches every resource. An empty selector matches nothing,
/// so a role grants access only when it says so.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LabelSelector(pub BTreeMap<String, Vec<String>>);

impl LabelSelector {
    pub fn any() -> Self {
        Self::from([(WILDCARD, vec![WILDCARD])])
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A selector that can never match is almost certainly a typo, and in a
    /// deny it would fail open: `*` as a key takes only `*` as its value,
    /// and every key needs at least one value.
    pub fn validate(&self) -> Result<(), crate::ValidationError> {
        for (key, values) in &self.0 {
            if values.is_empty() {
                return Err(crate::ValidationError::invalid(format!("label selector {key:?} has no values")));
            }
            if key == WILDCARD && values.iter().any(|v| v != WILDCARD) {
                return Err(crate::ValidationError::invalid("a `*` label key only takes the value `*`"));
            }
        }
        Ok(())
    }

    pub fn matches(&self, labels: &Labels) -> bool {
        if self.0.is_empty() {
            return false;
        }
        self.0.iter().all(|(key, values)| {
            if key == WILDCARD {
                return values.iter().any(|v| v == WILDCARD);
            }
            match labels.get(key) {
                Some(actual) => values.iter().any(|v| v == WILDCARD || v == actual),
                None => false,
            }
        })
    }
}

impl<K, V, const N: usize> From<[(K, Vec<V>); N]> for LabelSelector
where
    K: Into<String>,
    V: Into<String>,
{
    fn from(entries: [(K, Vec<V>); N]) -> Self {
        Self(entries.into_iter().map(|(k, vs)| (k.into(), vs.into_iter().map(Into::into).collect())).collect())
    }
}

pub fn labels<K: Into<String>, V: Into<String>, const N: usize>(entries: [(K, V); N]) -> Labels {
    entries.into_iter().map(|(k, v)| (k.into(), v.into())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_selector_matches_nothing() {
        assert!(!LabelSelector::default().matches(&labels([("env", "prod")])));
        assert!(!LabelSelector::default().matches(&Labels::new()));
    }

    #[test]
    fn wildcard_selector_matches_everything() {
        assert!(LabelSelector::any().matches(&Labels::new()));
        assert!(LabelSelector::any().matches(&labels([("env", "prod")])));
    }

    #[test]
    fn exact_and_wildcard_values() {
        let sel = LabelSelector::from([("env", vec!["prod", "staging"]), ("team", vec!["*"])]);
        assert!(sel.matches(&labels([("env", "prod"), ("team", "a")])));
        assert!(sel.matches(&labels([("env", "staging"), ("team", "b"), ("x", "y")])));
        assert!(!sel.matches(&labels([("env", "dev"), ("team", "a")])));
        assert!(!sel.matches(&labels([("env", "prod")])));
    }

    #[test]
    fn serialises_as_plain_map() {
        let sel = LabelSelector::from([("env", vec!["prod"])]);
        assert_eq!(serde_json::to_string(&sel).unwrap(), r#"{"env":["prod"]}"#);
    }
}
