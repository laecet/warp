use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// An internal web application published through the proxy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "app")]
pub struct App {
    pub metadata: Metadata,
    pub spec: AppSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSpec {
    /// Where the app service forwards requests, e.g. `http://argocd.argocd.svc:8080`.
    pub uri: String,
    /// Hostname users open in the browser; defaults to `<name>.<proxy address>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_addr: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure_skip_verify: bool,
}

impl AppSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(self.uri.starts_with("http://") || self.uri.starts_with("https://")) {
            return Err(ValidationError::invalid("uri must start with http:// or https://"));
        }
        Ok(())
    }
}

resource!(App, Kind::App);
