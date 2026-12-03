use std::fmt;

use serde::{Deserialize, Serialize};

/// A storage key: `/`-separated segments such as `/roles/admin`.
///
/// Segments may not be empty or contain `/`, so a key and its children are
/// unambiguous: `/roles` contains `/roles/admin` but not `/roles-archive`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Key(String);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("key needs at least one segment")]
    Empty,
    #[error("key segment {0:?} is empty or contains '/'")]
    InvalidSegment(String),
}

impl Key {
    pub fn new<I, S>(segments: I) -> Result<Self, KeyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut out = String::new();
        for segment in segments {
            let segment = segment.as_ref();
            if segment.is_empty() || segment.contains('/') {
                return Err(KeyError::InvalidSegment(segment.to_owned()));
            }
            out.push('/');
            out.push_str(segment);
        }
        if out.is_empty() {
            return Err(KeyError::Empty);
        }
        Ok(Key(out))
    }

    /// Builds a key from segments known to be valid; panics otherwise.
    pub fn of<const N: usize>(segments: [&str; N]) -> Self {
        Self::new(segments).expect("static key segments are valid")
    }

    pub fn child(&self, segment: &str) -> Result<Self, KeyError> {
        if segment.is_empty() || segment.contains('/') {
            return Err(KeyError::InvalidSegment(segment.to_owned()));
        }
        Ok(Key(format!("{}/{segment}", self.0)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn last_segment(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or_default()
    }

    /// True when `other` is this key or one of its descendants.
    pub fn contains(&self, other: &Key) -> bool {
        other == self || other.0.strip_prefix(&self.0).is_some_and(|rest| rest.starts_with('/'))
    }

    /// The exclusive upper bound of the lexicographic range holding this key's
    /// descendants: `/` is `0x2F`, so `0x30` ends the range.
    pub(crate) fn range_bounds(&self) -> (String, String) {
        (format!("{}/", self.0), format!("{}0", self.0))
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_validates() {
        assert_eq!(Key::of(["roles", "admin"]).as_str(), "/roles/admin");
        assert_eq!(Key::new(Vec::<&str>::new()), Err(KeyError::Empty));
        assert_eq!(Key::new(["a", ""]), Err(KeyError::InvalidSegment(String::new())));
        assert_eq!(Key::new(["a/b"]), Err(KeyError::InvalidSegment("a/b".into())));
        assert_eq!(Key::of(["roles"]).child("admin").unwrap(), Key::of(["roles", "admin"]));
        assert_eq!(Key::of(["roles", "admin"]).last_segment(), "admin");
    }

    #[test]
    fn containment_respects_segments() {
        let roles = Key::of(["roles"]);
        assert!(roles.contains(&roles));
        assert!(roles.contains(&Key::of(["roles", "admin"])));
        assert!(roles.contains(&Key::of(["roles", "a", "b"])));
        assert!(!roles.contains(&Key::of(["roles-archive"])));
        assert!(!roles.contains(&Key::of(["users"])));
    }

    #[test]
    fn range_bounds_cover_exactly_the_children() {
        let (lo, hi) = Key::of(["roles"]).range_bounds();
        let inside = ["/roles/a", "/roles/zzz/x"];
        let outside = ["/roles", "/roles-archive/a", "/roles0", "/users/a"];
        for k in inside {
            assert!(k >= lo.as_str() && k < hi.as_str(), "{k}");
        }
        for k in outside {
            assert!(!(k >= lo.as_str() && k < hi.as_str()), "{k}");
        }
    }
}
