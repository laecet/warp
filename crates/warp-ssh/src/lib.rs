//! An SSH server that trusts the cluster's user CA and nothing else.
//!
//! Every connection must present a certificate signed by the user CA whose
//! principals include the requested login. Sessions run as that Unix user;
//! those with a PTY are recorded as asciicasts (output and resizes only —
//! never keystrokes). Exec without a PTY and SFTP are not recorded.

pub mod auth;
pub mod recording;
pub mod server;

pub use auth::{Policy, authorize};
pub use recording::{RecordingDone, RecordingHook};
pub use server::{SshServer, SshServerConfig};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("certificate rejected: {0}")]
    Certificate(String),
    #[error("login {0:?} is not allowed on this host")]
    LoginNotAllowed(String),
    #[error("session: {0}")]
    Session(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("ssh: {0}")]
    Russh(#[from] russh::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
