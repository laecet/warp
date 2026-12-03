use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error(transparent)]
    Denied(#[from] warp_rbac::Denied),
    #[error("unknown cluster {0:?}")]
    UnknownCluster(String),
    #[error("upstream: {0}")]
    Upstream(String),
    #[error("configuration: {0}")]
    Config(String),
    #[error(transparent)]
    Api(#[from] warp_api::ClientError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl ProxyError {
    pub fn status(&self) -> StatusCode {
        match self {
            ProxyError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            ProxyError::Denied(_) => StatusCode::FORBIDDEN,
            ProxyError::UnknownCluster(_) => StatusCode::NOT_FOUND,
            ProxyError::Upstream(_) | ProxyError::Api(_) => StatusCode::BAD_GATEWAY,
            ProxyError::Config(_) | ProxyError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Errors are shaped like a Kubernetes `Status` so `kubectl` prints the
/// message instead of "unknown".
impl IntoResponse for ProxyError {
    fn into_response(self) -> Response {
        let status = self.status();
        if status.is_server_error() {
            tracing::error!(error = %self, "request failed");
        }
        let reason = match status {
            StatusCode::UNAUTHORIZED => "Unauthorized",
            StatusCode::FORBIDDEN => "Forbidden",
            StatusCode::NOT_FOUND => "NotFound",
            StatusCode::BAD_GATEWAY => "ServiceUnavailable",
            _ => "InternalError",
        };
        let body = serde_json::json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": self.to_string(),
            "reason": reason,
            "code": status.as_u16(),
        });
        (status, Json(body)).into_response()
    }
}
