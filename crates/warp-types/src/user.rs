use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, metadata::validate_name, resource};

/// Attributes a user carries into role templates, such as the logins or
/// groups an identity provider reported.
pub type Traits = BTreeMap<String, Vec<String>>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "user")]
pub struct User {
    pub metadata: Metadata,
    pub spec: UserSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSpec {
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Traits::is_empty")]
    pub traits: Traits,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

impl User {
    pub fn new(name: impl Into<String>, roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            metadata: Metadata::new(name),
            spec: UserSpec { roles: roles.into_iter().map(Into::into).collect(), ..UserSpec::default() },
        }
    }

    #[must_use]
    pub fn with_traits(mut self, traits: Traits) -> Self {
        self.spec.traits = traits;
        self
    }
}

impl UserSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        for role in &self.roles {
            validate_name(role)?;
        }
        Ok(())
    }
}

resource!(User, Kind::User);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Resource;

    #[test]
    fn json_shape() {
        let user = User::new("alice", ["admin"]);
        let json = serde_json::to_value(&user).unwrap();
        assert_eq!(json, serde_json::json!({"kind":"user","metadata":{"name":"alice"},"spec":{"roles":["admin"]}}));
        let back: User = serde_json::from_value(json).unwrap();
        assert_eq!(back, user);
    }

    #[test]
    fn rejects_bad_role_names() {
        let user = User::new("alice", ["bad role"]);
        assert!(user.validate().is_err());
    }
}
