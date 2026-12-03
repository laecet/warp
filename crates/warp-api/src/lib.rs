//! The auth service's network API: HTTPS and JSON over mutual TLS.
//!
//! Every caller presents a certificate issued by the cluster. People hold
//! certificates from the user CA, services from the host CA; the identity
//! inside the certificate decides what each request may do. Only `login`,
//! `register` and `ca` accept anonymous connections.

pub mod client;
pub mod error;
pub mod html;
pub mod pg;
pub mod policy;
pub mod resources;
pub mod server;
pub mod tls;
pub mod trust;
pub mod types;

pub use client::{Client, ClientError};
pub use error::ApiError;
pub use server::{AGENT_LABEL, ApiState, Caller, CallerKind, caller_from_cert, pem_to_der, router, system_role};
pub use types::*;
pub use warp_auth::aws;
pub use warp_auth::sso::is_loopback_redirect;
pub use warp_auth::webauthn;
