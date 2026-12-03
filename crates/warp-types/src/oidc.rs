use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, metadata::validate_name, resource};

/// An `OpenID` Connect provider people may sign in with. Claims from the ID
/// token decide the roles; users are created on first login and their
/// roles refreshed on each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "oidc_connector")]
pub struct OidcConnector {
    pub metadata: Metadata,
    pub spec: OidcConnectorSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConnectorSpec {
    /// Issuer URL, where `/.well-known/openid-configuration` lives.
    pub issuer: String,
    pub client_id: String,
    /// Stripped from listings; re-apply the connector to change it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// The proxy's callback, e.g. `https://warp.example:3443/-/warp/sso/callback`.
    pub redirect_url: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Claim that becomes the Warp username; `preferred_username`, falling
    /// back to `email`, when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_claim: Option<String>,
    #[serde(default)]
    pub claims_to_roles: Vec<ClaimMapping>,
    /// Shown on the sign-in button.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into(), "email".into()]
}

/// `roles` for anyone whose `claim` equals `value` or contains it when the
/// claim is a list. `*` as the value matches any user with the claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

impl OidcConnector {
    #[must_use]
    pub fn without_secret(&self) -> Self {
        let mut copy = self.clone();
        copy.spec.client_secret = None;
        copy
    }
}

impl OidcConnectorSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        let loopback_http = self.issuer.starts_with("http://127.0.0.1") || self.issuer.starts_with("http://localhost");
        if !self.issuer.starts_with("https://") && !loopback_http {
            return Err(ValidationError::invalid(
                "issuer must be an https:// URL (plain http is allowed only on loopback)",
            ));
        }
        if self.client_id.is_empty() || self.redirect_url.is_empty() {
            return Err(ValidationError::invalid("client_id and redirect_url are required"));
        }
        if self.claims_to_roles.is_empty() {
            return Err(ValidationError::invalid("claims_to_roles must map at least one claim to roles"));
        }
        for mapping in &self.claims_to_roles {
            for role in &mapping.roles {
                validate_name(role)?;
            }
        }
        Ok(())
    }
}

resource!(OidcConnector, Kind::OidcConnector);
