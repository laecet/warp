//! Keys and certificates.
//!
//! Warp uses one algorithm, Ed25519, for everything: SSH certificates, TLS
//! certificates and JWTs are all signed by the same kind of key, so a
//! certificate authority is a single key pair and rotation is one operation.

pub mod identity;
pub mod jwt;
pub mod key;
pub mod ssh;
pub mod tls;

pub use identity::Identity;
pub use key::{Key, PublicKey};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("key pair has no private half")]
    NoPrivateKey,
    #[error("certificate: {0}")]
    Certificate(String),
    #[error("certificate is not valid at this time")]
    Expired,
    #[error("certificate was not signed by a trusted authority")]
    Untrusted,
    #[error("invalid token: {0}")]
    InvalidToken(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
