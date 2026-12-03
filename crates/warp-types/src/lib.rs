//! Resource types shared by every Warp component.
//!
//! A resource is a named, labelled document with a `kind`, a `metadata` block
//! and a kind-specific `spec`. Resources are serialised as JSON for storage
//! and as YAML for humans.

pub mod app;
pub mod ca;
pub mod database;
pub mod event;
pub mod kube;
pub mod labels;
pub mod metadata;
pub mod oidc;
pub mod recording;
pub mod role;
pub mod saml;
pub mod server;
pub mod session;
pub mod token;
pub mod trust;
pub mod user;
pub mod web_session;

pub use app::{App, AppSpec};
pub use ca::{CaKind, CertAuthority, CertAuthoritySpec, KeyPair};
pub use database::{Database, DatabaseProtocol, DatabaseSpec};
pub use event::{Event, EventSpec};
pub use kube::{KubeCluster, KubeClusterSpec};
pub use labels::{LabelSelector, Labels};
pub use metadata::{Metadata, NameError};
pub use oidc::{ClaimMapping, OidcConnector, OidcConnectorSpec};
pub use recording::{Recording, RecordingSpec};
pub use role::{CreateDbUserMode, Role, RoleConditions, RoleOptions, RoleSpec, Rule, Verb};
pub use saml::{AttributeMapping, SamlConnector, SamlConnectorSpec};
pub use server::{Server, ServerSpec};
pub use session::{Session, SessionKind, SessionSpec};
pub use token::{JoinMethod, SystemRole, Token, TokenRule, TokenSpec};
pub use trust::{
    RemoteCluster, RemoteClusterSpec, RemoteRole, RoleMapping, TrustedCluster, TrustedClusterSpec, map_roles,
};
pub use user::{Traits, User, UserSpec};
pub use web_session::{Proxy, ProxySpec, Tunnel, TunnelSpec, WebSession, WebSessionSpec};

use serde::{Serialize, de::DeserializeOwned};

/// Every kind of resource Warp stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    User,
    Role,
    CertAuthority,
    Server,
    App,
    KubeCluster,
    Token,
    Session,
    Event,
    OidcConnector,
    Recording,
    TrustedCluster,
    RemoteCluster,
    SamlConnector,
    WebSession,
    Proxy,
    Tunnel,
    Database,
}

impl Kind {
    pub const ALL: [Kind; 18] = [
        Kind::User,
        Kind::Role,
        Kind::CertAuthority,
        Kind::Server,
        Kind::App,
        Kind::KubeCluster,
        Kind::Token,
        Kind::Session,
        Kind::Event,
        Kind::OidcConnector,
        Kind::Recording,
        Kind::TrustedCluster,
        Kind::RemoteCluster,
        Kind::SamlConnector,
        Kind::WebSession,
        Kind::Proxy,
        Kind::Tunnel,
        Kind::Database,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::User => "user",
            Kind::Role => "role",
            Kind::CertAuthority => "cert_authority",
            Kind::Server => "server",
            Kind::App => "app",
            Kind::KubeCluster => "kube_cluster",
            Kind::Token => "token",
            Kind::Session => "session",
            Kind::Event => "event",
            Kind::OidcConnector => "oidc_connector",
            Kind::Recording => "recording",
            Kind::TrustedCluster => "trusted_cluster",
            Kind::RemoteCluster => "remote_cluster",
            Kind::SamlConnector => "saml_connector",
            Kind::WebSession => "web_session",
            Kind::Proxy => "proxy",
            Kind::Tunnel => "tunnel",
            Kind::Database => "database",
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Kind {
    type Err = UnknownKind;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s).ok_or_else(|| UnknownKind(s.to_owned()))
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("unknown resource kind {0:?}")]
pub struct UnknownKind(pub String);

/// Behaviour common to every resource.
pub trait Resource: Serialize + DeserializeOwned + Clone + std::fmt::Debug {
    const KIND: Kind;

    fn metadata(&self) -> &Metadata;
    fn metadata_mut(&mut self) -> &mut Metadata;

    fn name(&self) -> &str {
        &self.metadata().name
    }

    fn labels(&self) -> &Labels {
        &self.metadata().labels
    }

    /// Validates everything that can be checked without looking at other
    /// resources.
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(self.metadata().validate()?)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error("{0}")]
    Invalid(String),
}

impl ValidationError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        ValidationError::Invalid(msg.into())
    }
}

macro_rules! resource {
    ($ty:ident, $kind:expr) => {
        impl $crate::Resource for $ty {
            const KIND: $crate::Kind = $kind;

            fn metadata(&self) -> &$crate::Metadata {
                &self.metadata
            }

            fn metadata_mut(&mut self) -> &mut $crate::Metadata {
                &mut self.metadata
            }

            fn validate(&self) -> Result<(), $crate::ValidationError> {
                self.metadata.validate()?;
                self.spec.validate()
            }
        }
    };
}
pub(crate) use resource;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_through_strings() {
        for kind in Kind::ALL {
            assert_eq!(kind.as_str().parse::<Kind>(), Ok(kind));
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{kind}\""));
        }
        assert_eq!("nope".parse::<Kind>(), Err(UnknownKind("nope".into())));
    }
}
