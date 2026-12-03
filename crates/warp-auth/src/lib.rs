//! The auth service: the only component that holds certificate authority
//! private keys. It stores resources, checks credentials, and issues every
//! certificate in the cluster.

pub mod audit;
pub mod aws;
mod credentials;
mod error;
pub mod kubernetes;
pub mod recordings;
pub mod saml;
mod service;
pub mod sso;
mod store;
pub mod totp;
pub mod xml;

pub use audit::{Audit, EventFilter};
pub use credentials::{Credentials, MfaStatus, SecondFactor, StoredPasskey};
pub use error::{Error, Result};
pub use recordings::Recordings;
pub use service::{AuthService, HOST_CERT_TTL, HostCerts, UserCerts};
pub use store::Store;
pub use webauthn_rs::prelude as webauthn;
