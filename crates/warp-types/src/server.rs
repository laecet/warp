use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A host running the Warp SSH service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "server")]
pub struct Server {
    pub metadata: Metadata,
    pub spec: ServerSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
/// A server reaches the proxy through its own reverse tunnel; there is no
/// address to dial.
pub struct ServerSpec {
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl ServerSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.hostname.is_empty() {
            return Err(ValidationError::invalid("hostname must not be empty"));
        }
        Ok(())
    }
}

resource!(Server, Kind::Server);
