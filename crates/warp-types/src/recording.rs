use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A finished session recording kept by the auth service. The asciicast
/// itself is stored beside this record and fetched by id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "recording")]
pub struct Recording {
    pub metadata: Metadata,
    pub spec: RecordingSpec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingSpec {
    pub user: String,
    pub login: String,
    /// The server the session ran on.
    pub server: String,
    pub started: DateTime<Utc>,
    pub ended: DateTime<Utc>,
    pub cols: u16,
    pub rows: u16,
    pub bytes: u64,
}

impl RecordingSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.user.is_empty() || self.server.is_empty() {
            return Err(ValidationError::invalid("recording needs a user and a server"));
        }
        Ok(())
    }
}

resource!(Recording, Kind::Recording);
