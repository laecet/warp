use warp_types::Kind;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{kind} {name:?} not found")]
    NotFound { kind: Kind, name: String },
    #[error("{kind} {name:?} already exists")]
    AlreadyExists { kind: Kind, name: String },
    #[error("{kind} {name:?} was modified concurrently; reload and retry")]
    Conflict { kind: Kind, name: String },
    #[error("invalid {kind}: {reason}")]
    Invalid { kind: Kind, reason: String },
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("second factor required")]
    MfaRequired,
    #[error("a second factor is already enrolled; reset it first")]
    MfaEnrolled,
    #[error("too many failed attempts; locked until {0}")]
    LockedOut(chrono::DateTime<chrono::Utc>),
    #[error("user {0:?} is disabled")]
    UserDisabled(String),
    #[error("user {user:?} signs in through {connector}; no password, passkey or code applies")]
    SsoUser { user: String, connector: String },
    #[error("invalid join token")]
    InvalidToken,
    #[error("iam join refused: {0}")]
    IamJoin(String),
    #[error("kubernetes join refused: {0}")]
    KubernetesJoin(String),
    #[error("token does not grant the {0} role")]
    TokenRoleNotGranted(String),
    #[error("requested certificate lifetime exceeds the maximum of {0:?}")]
    TtlTooLong(std::time::Duration),
    #[error(transparent)]
    Denied(#[from] warp_rbac::Denied),
    #[error(transparent)]
    Ca(#[from] warp_ca::Error),
    #[error(transparent)]
    Backend(#[from] warp_backend::Error),
    #[error("stored data is corrupt: {0}")]
    Corrupt(String),
    #[error("single sign-on failed: {0}")]
    Sso(String),
    #[error("passkey: {0}")]
    Webauthn(String),
    #[error("{0} is not configured")]
    NotConfigured(&'static str),
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::Corrupt(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
