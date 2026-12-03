//! Credential plugins (`exec` in kubeconfig), such as `aws eks get-token`.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::sync::Mutex;

use super::kubeconfig::ExecConfig;
use crate::ProxyError;

#[derive(Debug)]
pub struct ExecTokens {
    config: ExecConfig,
    cached: Mutex<Option<(String, Option<DateTime<Utc>>)>>,
}

#[derive(Deserialize)]
struct ExecCredential {
    status: Option<ExecStatus>,
}

#[derive(Deserialize)]
struct ExecStatus {
    token: Option<String>,
    #[serde(rename = "expirationTimestamp")]
    expiration: Option<DateTime<Utc>>,
}

/// Refresh this long before the plugin says the token expires.
const EARLY_REFRESH_SECS: i64 = 60;

impl ExecTokens {
    pub fn new(config: ExecConfig) -> Self {
        Self { config, cached: Mutex::new(None) }
    }

    pub async fn token(&self) -> Result<String, ProxyError> {
        let mut cached = self.cached.lock().await;
        if let Some((token, expires)) = cached.as_ref()
            && expires.is_none_or(|t| t - chrono::Duration::seconds(EARLY_REFRESH_SECS) > Utc::now())
        {
            return Ok(token.clone());
        }
        let (token, expires) = self.run().await?;
        *cached = Some((token.clone(), expires));
        Ok(token)
    }

    async fn run(&self) -> Result<(String, Option<DateTime<Utc>>), ProxyError> {
        let api_version = self.config.api_version.as_deref().unwrap_or("client.authentication.k8s.io/v1beta1");
        let info = serde_json::json!({ "apiVersion": api_version, "kind": "ExecCredential", "spec": { "interactive": false } });
        let mut command = tokio::process::Command::new(&self.config.command);
        command.args(&self.config.args).env("KUBERNETES_EXEC_INFO", info.to_string());
        for var in &self.config.env {
            command.env(&var.name, &var.value);
        }
        let output =
            command.output().await.map_err(|e| ProxyError::Upstream(format!("run {}: {e}", self.config.command)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ProxyError::Upstream(format!("{} failed: {}", self.config.command, stderr.trim())));
        }
        let credential: ExecCredential = serde_json::from_slice(&output.stdout)
            .map_err(|e| ProxyError::Upstream(format!("exec credential: {e}")))?;
        let status = credential.status.ok_or_else(|| ProxyError::Upstream("exec credential has no status".into()))?;
        let token = status.token.ok_or_else(|| ProxyError::Upstream("exec credential has no token".into()))?;
        Ok((token, status.expiration))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo_plugin(body: &str) -> ExecConfig {
        ExecConfig {
            command: "sh".into(),
            args: vec!["-c".into(), format!("echo '{body}'")],
            env: vec![],
            api_version: None,
        }
    }

    #[tokio::test]
    async fn parses_and_caches_tokens() {
        let far = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let tokens = ExecTokens::new(echo_plugin(&format!(
            r#"{{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{{"token":"t1","expirationTimestamp":"{far}"}}}}"#
        )));
        assert_eq!(tokens.token().await.unwrap(), "t1");
        assert!(tokens.cached.lock().await.is_some());
    }

    #[tokio::test]
    async fn refreshes_expired_tokens_and_reports_failures() {
        let past = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        let tokens =
            ExecTokens::new(echo_plugin(&format!(r#"{{"status":{{"token":"t","expirationTimestamp":"{past}"}}}}"#)));
        tokens.token().await.unwrap();
        tokens.token().await.unwrap();
        let failing =
            ExecTokens::new(ExecConfig { command: "false".into(), args: vec![], env: vec![], api_version: None });
        assert!(matches!(failing.token().await, Err(ProxyError::Upstream(_))));
        let no_token = ExecTokens::new(echo_plugin(r#"{"status":{}}"#));
        assert!(matches!(no_token.token().await, Err(ProxyError::Upstream(_))));
    }
}
