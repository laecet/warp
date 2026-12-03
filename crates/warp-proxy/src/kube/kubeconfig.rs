//! The subset of kubeconfig a proxy needs to reach an API server.

use std::path::{Path, PathBuf};

use base64::Engine;
use serde::Deserialize;

use crate::ProxyError;

#[derive(Debug, Deserialize)]
pub struct KubeConfig {
    #[serde(default)]
    pub clusters: Vec<NamedCluster>,
    #[serde(default)]
    pub users: Vec<NamedUser>,
    #[serde(default)]
    pub contexts: Vec<NamedContext>,
    #[serde(rename = "current-context", default)]
    pub current_context: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NamedCluster {
    pub name: String,
    pub cluster: ClusterEntry,
}

#[derive(Debug, Deserialize)]
pub struct ClusterEntry {
    pub server: String,
    #[serde(rename = "certificate-authority-data")]
    pub ca_data: Option<String>,
    #[serde(rename = "certificate-authority")]
    pub ca_file: Option<String>,
    #[serde(rename = "insecure-skip-tls-verify", default)]
    pub insecure: bool,
}

#[derive(Debug, Deserialize)]
pub struct NamedUser {
    pub name: String,
    pub user: UserEntry,
}

#[derive(Debug, Default, Deserialize)]
pub struct UserEntry {
    pub token: Option<String>,
    #[serde(rename = "token-file")]
    pub token_file: Option<String>,
    #[serde(rename = "client-certificate-data")]
    pub cert_data: Option<String>,
    #[serde(rename = "client-certificate")]
    pub cert_file: Option<String>,
    #[serde(rename = "client-key-data")]
    pub key_data: Option<String>,
    #[serde(rename = "client-key")]
    pub key_file: Option<String>,
    pub exec: Option<ExecConfig>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ExecConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<EnvVar>,
    #[serde(rename = "apiVersion")]
    pub api_version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct NamedContext {
    pub name: String,
    pub context: ContextEntry,
}

#[derive(Debug, Deserialize)]
pub struct ContextEntry {
    pub cluster: String,
    pub user: String,
}

/// How to authenticate to an upstream API server.
#[derive(Clone, Debug)]
pub enum UpstreamAuth {
    None,
    Bearer(String),
    TokenFile(PathBuf),
    Exec(ExecConfig),
    ClientCert { cert_pem: Vec<u8>, key_pem: Vec<u8> },
}

/// One API server, fully resolved: no more file references.
#[derive(Clone, Debug)]
pub struct Upstream {
    pub server: String,
    pub ca_pem: Option<Vec<u8>>,
    pub insecure: bool,
    pub auth: UpstreamAuth,
}

pub fn load(path: &Path, context: Option<&str>) -> Result<Upstream, ProxyError> {
    let text = std::fs::read_to_string(path).map_err(|e| config(path, e))?;
    let config: KubeConfig = serde_yaml_ng::from_str(&text).map_err(|e| config(path, e))?;
    let base = path.parent().unwrap_or(Path::new("."));
    resolve(&config, context, base).map_err(|e| ProxyError::Config(format!("{}: {e}", path.display())))
}

fn resolve(config: &KubeConfig, context: Option<&str>, base: &Path) -> Result<Upstream, String> {
    let context_name = context.or(config.current_context.as_deref()).ok_or("no context selected")?;
    let context = &config
        .contexts
        .iter()
        .find(|c| c.name == context_name)
        .ok_or(format!("context {context_name:?} not found"))?
        .context;
    let cluster = &config
        .clusters
        .iter()
        .find(|c| c.name == context.cluster)
        .ok_or(format!("cluster {:?} not found", context.cluster))?
        .cluster;
    let user = config.users.iter().find(|u| u.name == context.user).map(|u| &u.user);

    let ca_pem = match (&cluster.ca_data, &cluster.ca_file) {
        (Some(data), _) => Some(decode(data)?),
        (None, Some(file)) => Some(std::fs::read(base.join(file)).map_err(|e| format!("{file}: {e}"))?),
        (None, None) => None,
    };
    let auth = match user {
        Some(u) if u.exec.is_some() => UpstreamAuth::Exec(u.exec.clone().expect("checked")),
        Some(u) if u.token.is_some() => UpstreamAuth::Bearer(u.token.clone().expect("checked")),
        Some(u) if u.token_file.is_some() => {
            UpstreamAuth::TokenFile(base.join(u.token_file.as_deref().expect("checked")))
        }
        Some(u) if u.cert_data.is_some() || u.cert_file.is_some() => UpstreamAuth::ClientCert {
            cert_pem: data_or_file(u.cert_data.as_deref(), u.cert_file.as_deref(), base)?,
            key_pem: data_or_file(u.key_data.as_deref(), u.key_file.as_deref(), base)?,
        },
        _ => UpstreamAuth::None,
    };
    Ok(Upstream { server: cluster.server.clone(), ca_pem, insecure: cluster.insecure, auth })
}

fn data_or_file(data: Option<&str>, file: Option<&str>, base: &Path) -> Result<Vec<u8>, String> {
    match (data, file) {
        (Some(data), _) => decode(data),
        (None, Some(file)) => std::fs::read(base.join(file)).map_err(|e| format!("{file}: {e}")),
        (None, None) => Err("client certificate without key".into()),
    }
}

fn decode(data: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD.decode(data.trim()).map_err(|e| format!("base64: {e}"))
}

fn config(path: &Path, err: impl std::fmt::Display) -> ProxyError {
    ProxyError::Config(format!("{}: {err}", path.display()))
}

/// The upstream a pod reaches through its service account.
pub fn in_cluster() -> Result<Upstream, ProxyError> {
    let host =
        std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| ProxyError::Config("not running in a cluster".into()))?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
    let dir = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
    Ok(Upstream {
        server: format!("https://{host}:{port}"),
        ca_pem: Some(std::fs::read(dir.join("ca.crt"))?),
        insecure: false,
        auth: UpstreamAuth::TokenFile(dir.join("token")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r"
apiVersion: v1
kind: Config
current-context: dev
clusters:
- name: dev
  cluster:
    server: https://10.0.0.1:6443
    certificate-authority-data: LS0tCg==
- name: prod
  cluster:
    server: https://prod.example
    certificate-authority: ca.crt
contexts:
- name: dev
  context: {cluster: dev, user: dev-token}
- name: prod
  context: {cluster: prod, user: prod-exec}
users:
- name: dev-token
  user:
    token: abc
- name: prod-exec
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args: [eks, get-token, --cluster-name, prod]
      env: [{name: AWS_PROFILE, value: production}]
";

    #[test]
    fn resolves_current_and_named_contexts() {
        let config: KubeConfig = serde_yaml_ng::from_str(SAMPLE).unwrap();
        let dev = resolve(&config, None, Path::new("/nowhere")).unwrap();
        assert_eq!(dev.server, "https://10.0.0.1:6443");
        assert_eq!(dev.ca_pem.as_deref(), Some(b"---\n".as_slice()));
        assert!(matches!(dev.auth, UpstreamAuth::Bearer(ref t) if t == "abc"));

        let err = resolve(&config, Some("prod"), Path::new("/nowhere")).unwrap_err();
        assert!(err.contains("ca.crt"), "{err}");
        assert!(resolve(&config, Some("missing"), Path::new(".")).is_err());
    }

    #[test]
    fn exec_users_keep_their_command() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.crt"), "CA").unwrap();
        let config: KubeConfig = serde_yaml_ng::from_str(SAMPLE).unwrap();
        let prod = resolve(&config, Some("prod"), dir.path()).unwrap();
        assert_eq!(prod.ca_pem.as_deref(), Some(b"CA".as_slice()));
        match prod.auth {
            UpstreamAuth::Exec(exec) => {
                assert_eq!(exec.command, "aws");
                assert_eq!(exec.args[0], "eks");
                assert_eq!(exec.env[0].value, "production");
            }
            other => panic!("expected exec auth, got {other:?}"),
        }
    }
}
