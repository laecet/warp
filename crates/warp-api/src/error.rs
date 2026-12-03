use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::types::ErrorResponse;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error(transparent)]
    Auth(#[from] warp_auth::Error),
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error("bad request: {0}")]
    BadRequest(String),
}

impl ApiError {
    pub fn status(&self) -> StatusCode {
        use warp_auth::Error as E;
        match self {
            ApiError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            ApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Auth(err) => match err {
                E::NotFound { .. } => StatusCode::NOT_FOUND,
                E::AlreadyExists { .. } | E::Conflict { .. } | E::MfaEnrolled => StatusCode::CONFLICT,
                E::LockedOut(_) => StatusCode::TOO_MANY_REQUESTS,
                E::Invalid { .. }
                | E::TtlTooLong(_)
                | E::Webauthn(_)
                | E::NotConfigured(_)
                | E::Ca(warp_ca::Error::InvalidKey(_)) => StatusCode::BAD_REQUEST,
                E::InvalidCredentials | E::MfaRequired | E::InvalidToken | E::Sso(_) => StatusCode::UNAUTHORIZED,
                E::Denied(_)
                | E::UserDisabled(_)
                | E::SsoUser { .. }
                | E::TokenRoleNotGranted(_)
                | E::IamJoin(_)
                | E::KubernetesJoin(_) => StatusCode::FORBIDDEN,
                E::Ca(_) | E::Backend(_) | E::Corrupt(_) => StatusCode::INTERNAL_SERVER_ERROR,
            },
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(error = %self, "request failed");
            "internal error".to_owned()
        } else {
            self.to_string()
        };
        (status, Json(ErrorResponse { error: message })).into_response()
    }
}

impl From<warp_backend::Error> for ApiError {
    fn from(err: warp_backend::Error) -> Self {
        ApiError::Auth(err.into())
    }
}

impl From<warp_ca::Error> for ApiError {
    fn from(err: warp_ca::Error) -> Self {
        ApiError::BadRequest(err.to_string())
    }
}

impl From<warp_rbac::Denied> for ApiError {
    fn from(err: warp_rbac::Denied) -> Self {
        ApiError::Auth(err.into())
    }
}
