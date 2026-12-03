use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A live connection through a proxy. Created when it opens, deleted when
/// it ends; deleting one by hand ends it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "session")]
pub struct Session {
    pub metadata: Metadata,
    pub spec: SessionSpec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Ssh,
    Db,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSpec {
    #[serde(rename = "type")]
    pub session_type: SessionKind,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// The server or cluster the session reaches.
    pub target: String,
    /// Hostname of the proxy carrying the session.
    pub proxy: String,
    pub started: DateTime<Utc>,
}

impl SessionSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.user.is_empty() || self.target.is_empty() {
            return Err(ValidationError::invalid("session needs a user and a target"));
        }
        Ok(())
    }
}

resource!(Session, Kind::Session);
