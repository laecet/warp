use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{Kind, LabelSelector, Metadata, ValidationError, resource};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "role")]
pub struct Role {
    pub metadata: Metadata,
    pub spec: RoleSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    #[serde(default)]
    pub options: RoleOptions,
    #[serde(default)]
    pub allow: RoleConditions,
    #[serde(default)]
    pub deny: RoleConditions,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleOptions {
    /// Longest certificate lifetime a user holding this role may receive.
    #[serde(with = "humantime_serde", default = "default_session_ttl")]
    pub max_session_ttl: Duration,
    #[serde(default)]
    pub forward_agent: bool,
    #[serde(default = "default_true")]
    pub port_forwarding: bool,
    /// Sign the holder in to databases under their own name, creating
    /// that database user when it is missing. Only on databases whose
    /// agent has an admin user to do it with.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub create_db_user: bool,
    /// What becomes of a created user when their last connection closes;
    /// set, it decides instead of `create_db_user`, which means `keep`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_db_user_mode: Option<CreateDbUserMode>,
}

/// Whether a role has database users created, and what happens to them
/// after the last connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreateDbUserMode {
    /// People sign in as existing database users only.
    #[default]
    Off,
    /// The user stays, without a login and without roles.
    Keep,
    /// The user is dropped, or kept as above while it owns anything.
    BestEffortDrop,
}

impl CreateDbUserMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Keep => "keep",
            Self::BestEffortDrop => "best_effort_drop",
        }
    }

    pub fn creates(self) -> bool {
        self != Self::Off
    }
}

impl RoleOptions {
    /// The mode this role asks for: `create_db_user_mode`, or what the
    /// older `create_db_user` switch stands for.
    pub fn db_user_mode(&self) -> CreateDbUserMode {
        match self.create_db_user_mode {
            Some(mode) => mode,
            None if self.create_db_user => CreateDbUserMode::Keep,
            None => CreateDbUserMode::Off,
        }
    }
}

pub const DEFAULT_SESSION_TTL: Duration = Duration::from_hours(12);
pub const MAX_SESSION_TTL: Duration = Duration::from_hours(30 * 24);

fn default_session_ttl() -> Duration {
    DEFAULT_SESSION_TTL
}

fn default_true() -> bool {
    true
}

impl Default for RoleOptions {
    fn default() -> Self {
        Self {
            max_session_ttl: DEFAULT_SESSION_TTL,
            forward_agent: false,
            port_forwarding: true,
            create_db_user: false,
            create_db_user_mode: None,
        }
    }
}

/// What a role grants or forbids. Strings may contain `{{trait.name}}`
/// templates that expand from the user's traits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleConditions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logins: Vec<String>,
    #[serde(default, skip_serializing_if = "LabelSelector::is_empty")]
    pub server_labels: LabelSelector,
    #[serde(default, skip_serializing_if = "LabelSelector::is_empty")]
    pub app_labels: LabelSelector,
    #[serde(default, skip_serializing_if = "LabelSelector::is_empty")]
    pub kube_labels: LabelSelector,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kube_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kube_users: Vec<String>,
    #[serde(default, skip_serializing_if = "LabelSelector::is_empty")]
    pub db_labels: LabelSelector,
    /// Database users the holder may sign in as; `*` is any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub db_users: Vec<String>,
    /// Databases within a server the holder may open; `*` is any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub db_names: Vec<String>,
    /// Database roles granted to a user created for the holder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub db_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
}

/// Permission to act on Warp's own resources through the API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub resources: Vec<Kind>,
    pub verbs: Vec<Verb>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    Read,
    List,
    Create,
    Update,
    Delete,
}

impl Verb {
    pub const ALL: [Verb; 5] = [Verb::Read, Verb::List, Verb::Create, Verb::Update, Verb::Delete];
}

impl Role {
    pub fn new(name: impl Into<String>, spec: RoleSpec) -> Self {
        Self { metadata: Metadata::new(name), spec }
    }
}

impl RoleSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.options.max_session_ttl.is_zero() {
            return Err(ValidationError::invalid("max_session_ttl must be positive"));
        }
        if self.options.max_session_ttl > MAX_SESSION_TTL {
            return Err(ValidationError::invalid("max_session_ttl may not exceed 30 days"));
        }
        for rule in self.allow.rules.iter().chain(&self.deny.rules) {
            if rule.resources.is_empty() || rule.verbs.is_empty() {
                return Err(ValidationError::invalid("rules need at least one resource and one verb"));
            }
        }
        for conditions in [&self.allow, &self.deny] {
            for selector in
                [&conditions.server_labels, &conditions.app_labels, &conditions.kube_labels, &conditions.db_labels]
            {
                selector.validate()?;
            }
        }
        Ok(())
    }
}

resource!(Role, Kind::Role);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Resource;

    #[test]
    fn defaults_apply_when_fields_are_missing() {
        let role: Role = serde_json::from_str(r#"{"kind":"role","metadata":{"name":"r"},"spec":{}}"#).unwrap();
        assert_eq!(role.spec.options.max_session_ttl, DEFAULT_SESSION_TTL);
        assert!(role.spec.options.port_forwarding);
        assert!(role.spec.allow.server_labels.is_empty());
        assert!(role.validate().is_ok());
    }

    #[test]
    fn ttl_is_human_readable() {
        let mut role = Role::new("r", RoleSpec::default());
        role.spec.options.max_session_ttl = Duration::from_mins(90);
        let json = serde_json::to_value(&role).unwrap();
        assert_eq!(json["spec"]["options"]["max_session_ttl"], "1h 30m");
    }

    #[test]
    fn validation() {
        let mut role = Role::new("r", RoleSpec::default());
        role.spec.options.max_session_ttl = Duration::ZERO;
        assert!(role.validate().is_err());
        role.spec.options.max_session_ttl = DEFAULT_SESSION_TTL;
        role.spec.allow.rules.push(Rule { resources: vec![], verbs: vec![Verb::Read] });
        assert!(role.validate().is_err());
    }
}
