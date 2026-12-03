use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, metadata::validate_name, resource};

/// A SAML 2.0 identity provider people may sign in with: the path to AWS
/// IAM Identity Center, and to Entra ID or Google Workspace when their
/// SAML applications carry the group memberships that `OpenID` Connect
/// leaves out. Attributes of the assertion decide the roles; users are
/// created on first login and their roles refreshed on each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "saml_connector")]
pub struct SamlConnector {
    pub metadata: Metadata,
    pub spec: SamlConnectorSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlConnectorSpec {
    /// Where the provider publishes its metadata: entity ID, sign-in URL
    /// and signing certificates. Fetched again every ten minutes, so a key
    /// rotation needs no change here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp_metadata_url: Option<String>,
    /// The same metadata inline, for providers that only offer a download.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp_metadata: Option<String>,
    /// The proxy's assertion consumer service, registered with the
    /// provider: `https://warp.example/-/warp/sso/saml/acs`.
    pub acs_url: String,
    /// How this cluster names itself to the provider (the audience);
    /// `acs_url` unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    /// Attribute that becomes the Warp username: `email`, then the
    /// `NameID`, when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_attribute: Option<String>,
    #[serde(default)]
    pub attributes_to_roles: Vec<AttributeMapping>,
    /// Shown on the sign-in button.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// `roles` for anyone whose attribute `name` has `value` among its values.
/// `*` as the value matches any user with the attribute. An attribute is
/// known by its `Name` as the provider sends it and, for URI-style names,
/// by the last path segment: `groups` for
/// `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeMapping {
    pub name: String,
    pub value: String,
    pub roles: Vec<String>,
}

impl SamlConnector {
    /// The audience the provider must name in its assertions.
    pub fn entity_id(&self) -> &str {
        self.spec.entity_id.as_deref().unwrap_or(&self.spec.acs_url)
    }
}

impl SamlConnectorSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match (&self.idp_metadata_url, &self.idp_metadata) {
            (Some(_), Some(_)) => {
                return Err(ValidationError::invalid("set idp_metadata_url or idp_metadata, not both"));
            }
            (None, None) => return Err(ValidationError::invalid("idp_metadata_url or idp_metadata is required")),
            (Some(url), None) if !url.starts_with("https://") && !is_loopback_http(url) => {
                return Err(ValidationError::invalid(
                    "idp_metadata_url must be an https:// URL (plain http is allowed only on loopback)",
                ));
            }
            _ => {}
        }
        if !self.acs_url.starts_with("https://") && !is_loopback_http(&self.acs_url) {
            return Err(ValidationError::invalid(
                "acs_url must be an https:// URL (plain http is allowed only on loopback)",
            ));
        }
        if self.attributes_to_roles.is_empty() {
            return Err(ValidationError::invalid("attributes_to_roles must map at least one attribute to roles"));
        }
        for mapping in &self.attributes_to_roles {
            if mapping.name.is_empty() {
                return Err(ValidationError::invalid("attributes_to_roles: name is required"));
            }
            for role in &mapping.roles {
                validate_name(role)?;
            }
        }
        Ok(())
    }
}

fn is_loopback_http(url: &str) -> bool {
    url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost")
}

resource!(SamlConnector, Kind::SamlConnector);

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SamlConnectorSpec {
        SamlConnectorSpec {
            idp_metadata_url: Some("https://idp.example/metadata".into()),
            acs_url: "https://warp.example/-/warp/sso/saml/acs".into(),
            attributes_to_roles: vec![AttributeMapping {
                name: "groups".into(),
                value: "platform".into(),
                roles: vec!["admin".into()],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn metadata_comes_from_one_place_and_mappings_are_required() {
        spec().validate().unwrap();
        let mut both = spec();
        both.idp_metadata = Some("<xml/>".into());
        assert!(both.validate().is_err());
        let mut neither = spec();
        neither.idp_metadata_url = None;
        assert!(neither.validate().is_err());
        let mut plain = spec();
        plain.acs_url = "http://warp.example/acs".into();
        assert!(plain.validate().is_err());
        let mut none = spec();
        none.attributes_to_roles.clear();
        assert!(none.validate().is_err());
        let mut bad_role = spec();
        bad_role.attributes_to_roles[0].roles = vec!["no spaces".into()];
        assert!(bad_role.validate().is_err());
    }

    #[test]
    fn entity_id_defaults_to_the_acs_url() {
        let connector = SamlConnector { metadata: Metadata::new("aws"), spec: spec() };
        assert_eq!(connector.entity_id(), "https://warp.example/-/warp/sso/saml/acs");
        let json = serde_json::to_value(&connector).unwrap();
        assert_eq!(json["kind"], "saml_connector");
        assert!(json["spec"].get("entity_id").is_none());
    }
}
