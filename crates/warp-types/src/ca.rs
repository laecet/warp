use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A certificate authority owned by the auth service.
///
/// All Warp keys are Ed25519. One key pair serves SSH, TLS and JWT signing,
/// so a CA has exactly one active key and any number of retired keys kept
/// only for verification during rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "cert_authority")]
pub struct CertAuthority {
    pub metadata: Metadata,
    pub spec: CertAuthoritySpec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaKind {
    /// Signs user certificates (SSH, TLS) and JWTs.
    User,
    /// Signs host and service certificates.
    Host,
    /// Signs the certificates database servers present; agents trust it.
    Db,
    /// Signs the short-lived certificates agents sign in to databases
    /// with; databases trust it, and nothing else does.
    DbClient,
}

impl CaKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CaKind::User => "user",
            CaKind::Host => "host",
            CaKind::Db => "db",
            CaKind::DbClient => "db_client",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertAuthoritySpec {
    pub kind: CaKind,
    /// Cluster this CA belongs to.
    pub cluster: String,
    pub active: KeyPair,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<KeyPair>,
}

/// An Ed25519 key pair. The private half is present only on the auth
/// service; everything else receives copies with `private` unset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPair {
    /// Raw 32-byte public key, base64.
    pub public: String,
    /// Raw 32-byte seed, base64. Encrypted at rest in a later phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private: Option<String>,
}

impl CertAuthority {
    pub fn name_for(kind: CaKind, cluster: &str) -> String {
        format!("{cluster}.{}", kind.as_str())
    }

    pub fn new(kind: CaKind, cluster: impl Into<String>, active: KeyPair) -> Self {
        let cluster = cluster.into();
        Self {
            metadata: Metadata::new(Self::name_for(kind, &cluster)),
            spec: CertAuthoritySpec { kind, cluster, active, retired: Vec::new() },
        }
    }

    /// A copy safe to hand to proxies and clients.
    #[must_use]
    pub fn without_private_keys(&self) -> Self {
        let mut ca = self.clone();
        ca.spec.active.private = None;
        for key in &mut ca.spec.retired {
            key.private = None;
        }
        ca
    }

    pub fn public_keys(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.spec.active.public.as_str()).chain(self.spec.retired.iter().map(|k| k.public.as_str()))
    }
}

impl CertAuthoritySpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.cluster.is_empty() {
            return Err(ValidationError::invalid("cluster must not be empty"));
        }
        if self.active.public.is_empty() {
            return Err(ValidationError::invalid("active key must have a public key"));
        }
        Ok(())
    }
}

resource!(CertAuthority, Kind::CertAuthority);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_private_keys() {
        let mut ca =
            CertAuthority::new(CaKind::User, "main", KeyPair { public: "pub".into(), private: Some("secret".into()) });
        ca.spec.retired.push(KeyPair { public: "old".into(), private: Some("old-secret".into()) });
        let public = ca.without_private_keys();
        assert!(public.spec.active.private.is_none());
        assert!(public.spec.retired.iter().all(|k| k.private.is_none()));
        assert_eq!(public.public_keys().collect::<Vec<_>>(), ["pub", "old"]);
        assert_eq!(ca.metadata.name, "main.user");
        assert!(!serde_json::to_string(&public).unwrap().contains("secret"));
    }
}
