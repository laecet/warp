//! Trust between clusters. A leaf cluster applies a [`TrustedCluster`]
//! naming a root cluster and a token the root minted; the handshake leaves a
//! [`RemoteCluster`] on each side carrying the other's certificate
//! authorities. Root users then reach the leaf through the root proxy, with
//! their root roles mapped onto leaf roles by the leaf's `role_map`.

use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A leaf's request to trust a root, applied on the leaf by an administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "trusted_cluster")]
pub struct TrustedCluster {
    /// Named after the root cluster.
    pub metadata: Metadata,
    pub spec: TrustedClusterSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedClusterSpec {
    /// The root's proxy, e.g. `https://warp.example`.
    pub proxy_url: String,
    /// A join token the root minted with the `trusted_cluster` role. Cleared
    /// once the handshake has used it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// How to trust the root on first contact: its host CA (PEM) or its pin.
    /// With neither, the root's console is asked, as `wsh login` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pin: Option<String>,
    /// Root roles to the leaf roles they grant; a root role matching no
    /// entry grants nothing.
    #[serde(default)]
    pub role_map: Vec<RoleMapping>,
    #[serde(default = "enabled")]
    pub enabled: bool,
}

fn enabled() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMapping {
    /// A root role name, or `*` for every role.
    pub remote: String,
    /// Leaf roles granted for it.
    pub local: Vec<String>,
}

impl TrustedClusterSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.proxy_url.starts_with("https://") {
            return Err(ValidationError::invalid("proxy_url must start with https://"));
        }
        if self.role_map.is_empty() {
            return Err(ValidationError::invalid("role_map must map at least one root role"));
        }
        for mapping in &self.role_map {
            if mapping.remote.is_empty() || mapping.local.is_empty() {
                return Err(ValidationError::invalid("each role_map entry needs a remote role and local roles"));
            }
        }
        Ok(())
    }
}

/// Leaf roles for a set of root roles under `map`.
pub fn map_roles(map: &[RoleMapping], remote: &[String]) -> Vec<String> {
    let mut local: Vec<String> = map
        .iter()
        .filter(|m| m.remote == "*" || remote.contains(&m.remote))
        .flat_map(|m| m.local.iter().cloned())
        .collect();
    local.sort();
    local.dedup();
    local
}

impl TrustedCluster {
    /// A copy safe to list: the token is a secret.
    #[must_use]
    pub fn without_token(&self) -> Self {
        let mut copy = self.clone();
        copy.spec.token = None;
        copy
    }
}

resource!(TrustedCluster, Kind::TrustedCluster);

/// Which way the trust runs, seen from this cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteRole {
    /// The remote is a root whose users may come here.
    Root,
    /// The remote is a leaf our users may go to.
    Leaf,
}

/// The other cluster, as the handshake left it. Written by the auth service
/// only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "remote_cluster")]
pub struct RemoteCluster {
    /// The remote cluster's name.
    pub metadata: Metadata,
    pub spec: RemoteClusterSpec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteClusterSpec {
    pub role: RemoteRole,
    /// The remote proxy; set for a root, which the leaf proxy dials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// The remote's host CA (PEM): verifies its proxy and auth service.
    pub host_ca_pem: String,
    /// The remote's user CA (PEM); set for a root, whose users it signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_ca_pem: Option<String>,
    /// `cert-authority` line for the remote's SSH host CA.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_host_ca: String,
    /// Root roles to local roles; set for a root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_map: Vec<RoleMapping>,
}

impl RemoteClusterSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.host_ca_pem.is_empty() {
            return Err(ValidationError::invalid("host_ca_pem must not be empty"));
        }
        if self.role == RemoteRole::Root && self.user_ca_pem.is_none() {
            return Err(ValidationError::invalid("a root needs user_ca_pem"));
        }
        Ok(())
    }
}

resource!(RemoteCluster, Kind::RemoteCluster);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_map_by_name_or_wildcard() {
        let map = vec![
            RoleMapping { remote: "admin".into(), local: vec!["admin".into(), "dev".into()] },
            RoleMapping { remote: "*".into(), local: vec!["viewer".into()] },
        ];
        assert_eq!(map_roles(&map, &["admin".into()]), ["admin", "dev", "viewer"]);
        assert_eq!(map_roles(&map, &["other".into()]), ["viewer"]);
        assert!(map_roles(&map[..1], &["other".into()]).is_empty());
    }

    #[test]
    fn specs_validate() {
        let mut spec = TrustedClusterSpec { proxy_url: "https://root.example".into(), ..Default::default() };
        assert!(spec.validate().is_err(), "needs a role map");
        spec.role_map.push(RoleMapping { remote: "admin".into(), local: vec!["admin".into()] });
        spec.validate().unwrap();
        spec.proxy_url = "http://root.example".into();
        assert!(spec.validate().is_err());
        let text = serde_json::to_string(&TrustedCluster { metadata: Metadata::new("root"), spec }).unwrap();
        assert!(text.contains(r#""kind":"trusted_cluster""#), "{text}");
    }
}
