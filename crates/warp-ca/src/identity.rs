use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use warp_types::Traits;

/// Who a certificate was issued to. Embedded in TLS and SSH certificates so
/// a proxy can authorise without calling the auth service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub username: String,
    pub cluster: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Traits::is_empty")]
    pub traits: Traits,
    pub expires: DateTime<Utc>,
}

impl Identity {
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires <= now
    }
}
