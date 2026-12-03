//! `warpd start --config warp.yaml`: every role this process runs, from
//! one file. Services that run next to the auth service join it over
//! loopback with a token minted in-process, so an all-in-one node needs no
//! join tokens at all. Remote agents and servers join through the proxy,
//! whose one port passes auth traffic through.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use warp_types::{JoinMethod, Metadata, SystemRole, Token, TokenRule, TokenSpec};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Cluster name; the auth service's CAs are named after it.
    #[serde(default = "default_cluster")]
    pub cluster: String,
    /// Where every role keeps its state, in a subdirectory per role.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub proxy: Proxy,
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub agent: Agent,
}

fn default_cluster() -> String {
    "warp".into()
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/warp")
}

/// How a role proves itself to the cluster on first start.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    /// Host CA (PEM) to verify the cluster with on first join.
    pub ca_file: Option<PathBuf>,
    /// Its pin instead, `sha256:…` from `wctl ca pin`.
    pub ca_pin: Option<String>,
    /// Join token, inline or in a file; unneeded when auth runs here.
    /// With `method: iam` it is the iam token's name.
    pub token: Option<String>,
    /// `token`, `iam` or `kubernetes`; see `warpd agent --join-method`.
    #[serde(default)]
    pub method: warp_types::JoinMethod,
    pub token_file: Option<PathBuf>,
    /// With `method: kubernetes`, the service account token projected for
    /// the cluster; `/var/run/secrets/warp/token` unless set.
    pub kubernetes_token_file: Option<PathBuf>,
    /// Extra DNS names or IPs for this role's certificate.
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    #[serde(default)]
    pub enabled: bool,
    pub listen: Option<SocketAddr>,
    pub hostname: Option<String>,
    /// Names the certificate answers for. Clients reach the auth service
    /// through the proxy under the proxy's public names; a proxy in this
    /// process adds its own, a remote one needs them listed here.
    #[serde(default)]
    pub names: Vec<String>,
    /// `postgres://` URL; SQLite under `data_dir` when unset. Several auth
    /// processes may share one Postgres database.
    pub database: Option<String>,
    /// Console URL advertised for `wsh login --sso`; defaults to the
    /// proxy's public URL when it runs here.
    pub web_url: Option<String>,
    /// Shortest password users may set; 8 unless set.
    pub password_min_length: Option<usize>,
    /// `iam` and `kubernetes` join tokens kept in step with this file:
    /// upserted at every start, and removed again when they leave it. How
    /// an operator, a proxy or an agent is admitted without anyone running
    /// `wctl`.
    #[serde(default)]
    pub tokens: Vec<BootstrapToken>,
    /// In Kubernetes: a `ConfigMap` in this pod's namespace to write the host
    /// CA into (key `host-ca.pem`), so pods joining with service account
    /// tokens can verify the auth service without a pin.
    pub publish_ca_configmap: Option<String>,
}

/// A rule token declared in the configuration rather than created with
/// `wctl`. Token-method tokens are secrets spent on use, so they do not
/// belong here.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapToken {
    pub name: String,
    /// Services the holder may join as.
    pub roles: Vec<SystemRole>,
    /// `iam` unless set to `kubernetes`.
    #[serde(default = "default_bootstrap_method")]
    pub method: JoinMethod,
    /// Identities admitted; any rule matching is enough.
    pub allow: Vec<TokenRule>,
    /// For a `kubernetes` token admitting another cluster's service
    /// accounts: that cluster's OIDC issuer.
    #[serde(default)]
    pub kubernetes_issuer: Option<String>,
}

fn default_bootstrap_method() -> JoinMethod {
    JoinMethod::Iam
}

impl BootstrapToken {
    pub fn to_token(&self) -> Token {
        Token {
            metadata: Metadata::new(self.name.clone()),
            spec: TokenSpec {
                roles: self.roles.clone(),
                join_method: self.method,
                allow: self.allow.clone(),
                kubernetes_issuer: self.kubernetes_issuer.clone(),
            },
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    #[serde(default)]
    pub enabled: bool,
    /// The one port everything arrives on: people, `kubectl`, agents and
    /// browsers. Defaults to 0.0.0.0:3080.
    pub listen: Option<SocketAddr>,
    pub hostname: Option<String>,
    /// URL clients are told to connect to; `https://<hostname>[:<port>]`
    /// unless a load balancer changes the port.
    pub public_url: Option<String>,
    /// Auth service URL; defaults to the auth service in this process.
    pub auth: Option<String>,
    /// With several proxies behind one address: `https://<address>:<port>`
    /// the others reach this one on directly, and a name unique among them
    /// (the pod's name unless set). Without `peer_url` the proxy runs alone.
    pub peer_url: Option<String>,
    pub peer_name: Option<String>,
    #[serde(default, flatten)]
    pub join: Join,
    pub web: Option<Web>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web {
    /// Hostname of the console; apps default to `<name>.<domain>`.
    pub domain: String,
    /// Public URL when it differs from `https://<domain>[:<port>]`.
    pub url: Option<String>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Also answer connections that are not TLS, as HTTP for the console
    /// and apps: for a load balancer or ingress that terminates TLS itself
    /// and reaches the pod over a private network.
    #[serde(default)]
    pub plain_http: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kube {
    pub name: String,
    pub kubeconfig: Option<PathBuf>,
    pub context: Option<String>,
    /// Serve the cluster this process runs in.
    #[serde(default)]
    pub in_cluster: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub name: String,
    pub uri: String,
    pub public_addr: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub insecure_upstream: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub name: String,
    /// `postgres` unless set.
    #[serde(default)]
    pub protocol: warp_types::DatabaseProtocol,
    /// Where this agent reaches the database: `host[:port]`.
    pub uri: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// A database user that may create roles; with it, roles that set
    /// `create_db_user` sign people in under their own name.
    pub admin_user: Option<String>,
    /// The database the admin user connects to when it creates users;
    /// the one the person asked for when unset.
    pub admin_db: Option<String>,
    /// CA certificates (PEM) the database's certificate may come from,
    /// beside the cluster's database CA: a cloud provider's bundle.
    pub ca_file: Option<PathBuf>,
    /// Accept any certificate from the database.
    #[serde(default)]
    pub insecure_tls: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    #[serde(default)]
    pub enabled: bool,
    /// Proxy to join through and tunnel to; defaults to the proxy in this
    /// process.
    pub proxy: Option<String>,
    pub hostname: Option<String>,
    pub ssh_listen: Option<SocketAddr>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub recordings: Option<PathBuf>,
    #[serde(default, flatten)]
    pub join: Join,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    #[serde(default)]
    pub enabled: bool,
    /// Proxy to join through and tunnel to; defaults to the proxy in this
    /// process.
    pub proxy: Option<String>,
    pub hostname: Option<String>,
    #[serde(default, flatten)]
    pub join: Join,
    #[serde(default)]
    pub kube: Vec<Kube>,
    #[serde(default)]
    pub apps: Vec<App>,
    #[serde(default)]
    pub databases: Vec<Database>,
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let config: Self = serde_yaml_ng::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if !(self.auth.enabled || self.proxy.enabled || self.server.enabled || self.agent.enabled) {
            bail!("no role is enabled; set auth.enabled, proxy.enabled, server.enabled or agent.enabled");
        }
        if self.proxy.enabled && self.proxy.auth.is_none() && !self.auth.enabled {
            bail!("proxy.auth is required when the auth service does not run in this process");
        }
        for (role, join) in [("proxy", &self.proxy.join), ("server", &self.server.join), ("agent", &self.agent.join)] {
            if join.token.is_some() && join.token_file.is_some() {
                bail!("{role}: set token or token_file, not both");
            }
        }
        for token in &self.auth.tokens {
            if token.method == JoinMethod::Token {
                bail!(
                    "auth.tokens: {} is a secret token; only iam and kubernetes tokens are declared here",
                    token.name
                );
            }
            token.to_token().spec.validate().map_err(|e| anyhow::anyhow!("auth.tokens: {}: {e}", token.name))?;
        }
        if let Some(web) = &self.proxy.web
            && web.cert_file.is_some() != web.key_file.is_some()
        {
            bail!("proxy.web: cert_file and key_file go together");
        }
        for (role, enabled, proxy) in
            [("server", self.server.enabled, &self.server.proxy), ("agent", self.agent.enabled, &self.agent.proxy)]
        {
            if enabled && proxy.is_none() && !self.proxy.enabled {
                bail!("{role}.proxy is required when the proxy does not run in this process");
            }
        }
        Ok(())
    }
}

impl Join {
    pub fn token(&self) -> Result<Option<String>> {
        if let Some(path) = &self.token_file {
            let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
            return Ok(Some(text.trim().to_owned()));
        }
        Ok(self.token.clone())
    }
}

impl Kube {
    /// The `NAME=KUBECONFIG[@CONTEXT]` form the flags take.
    pub fn flag(&self) -> Result<String> {
        let Some(kubeconfig) = &self.kubeconfig else {
            bail!("kube cluster {}: kubeconfig is required unless in_cluster is set", self.name);
        };
        Ok(match &self.context {
            Some(context) => format!("{}={}@{context}", self.name, kubeconfig.display()),
            None => format!("{}={}", self.name, kubeconfig.display()),
        })
    }
}

pub fn label_flags(name: &str, labels: &BTreeMap<String, String>) -> Vec<String> {
    labels.iter().map(|(k, v)| format!("{name}:{k}={v}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_in_one_needs_no_urls_or_tokens() {
        let config: Config = serde_yaml_ng::from_str(
            "cluster: demo\nauth: {enabled: true, listen: 127.0.0.1:3025}\nproxy: {enabled: true, listen: 0.0.0.0:3080, web: {domain: apps.example}}\nserver: {enabled: true, labels: {env: dev}}\n",
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.cluster, "demo");
        assert!(config.proxy.auth.is_none());
        assert_eq!(config.server.labels["env"], "dev");
    }

    #[test]
    fn agents_join_with_iam_by_token_name() {
        let config: Config = serde_yaml_ng::from_str(
            "agent: {enabled: true, proxy: https://warp.example, method: iam, token: kube-agents, kube: [{name: c, in_cluster: true}]}\n",
        )
        .unwrap();
        assert_eq!(config.agent.join.method, warp_types::JoinMethod::Iam);
        assert_eq!(config.agent.join.token().unwrap().as_deref(), Some("kube-agents"));
        assert!(config.agent.join.ca_pin.is_none() && config.agent.join.ca_file.is_none());
        assert!(serde_yaml_ng::from_str::<Config>("agent: {enabled: true, method: kerberos}\n").is_err());
    }

    #[test]
    fn agents_serve_databases() {
        let config: Config = serde_yaml_ng::from_str(
            "agent: {enabled: true, proxy: https://warp.example, token: t, databases: [{name: orders, uri: 'db.internal:5432', labels: {env: dev}, admin_user: warp-admin}, {name: legacy, protocol: postgres, uri: 10.0.0.9, insecure_tls: true}]}\n",
        )
        .unwrap();
        config.validate().unwrap();
        let dbs = &config.agent.databases;
        assert_eq!((dbs[0].name.as_str(), dbs[0].admin_user.as_deref()), ("orders", Some("warp-admin")));
        assert_eq!(dbs[0].protocol, warp_types::DatabaseProtocol::Postgres);
        assert!(dbs[1].insecure_tls && dbs[1].ca_file.is_none());
        assert!(
            serde_yaml_ng::from_str::<Config>(
                "agent: {enabled: true, databases: [{name: x, protocol: oracle, uri: h}]}\n"
            )
            .is_err()
        );
    }

    #[test]
    fn bootstrap_tokens_are_iam_tokens() {
        let config: Config = serde_yaml_ng::from_str(
            "auth: {enabled: true, tokens: [{name: aws-operator, roles: [operator], allow: [{aws_account: '123456789012', aws_arn: 'arn:aws:sts::123456789012:assumed-role/warp-operator-*'}]}]}\n",
        )
        .unwrap();
        let token = config.auth.tokens[0].to_token();
        assert_eq!(token.metadata.name, "aws-operator");
        assert_eq!(token.spec.join_method, warp_types::JoinMethod::Iam);
        assert_eq!(token.spec.roles, [warp_types::SystemRole::Operator]);
        assert_eq!(token.spec.allow[0].aws_account, "123456789012");
        assert!(
            serde_yaml_ng::from_str::<Config>("auth: {tokens: [{name: t, roles: [kube], join_method: token}]}\n")
                .is_err()
        );
        let secret: Config = serde_yaml_ng::from_str(
            "auth: {enabled: true, tokens: [{name: t, roles: [kube], method: token, allow: []}]}\n",
        )
        .unwrap();
        assert!(secret.validate().unwrap_err().to_string().contains("secret token"));
        let k8s: Config = serde_yaml_ng::from_str(
            "auth: {enabled: true, publish_ca_configmap: warp-hub-ca, tokens: [{name: proxies, roles: [proxy], method: kubernetes, allow: [{namespace: warp, service_account: warp-hub-proxy}]}]}\n",
        )
        .unwrap();
        k8s.validate().unwrap();
        assert_eq!(k8s.auth.tokens[0].to_token().spec.join_method, warp_types::JoinMethod::Kubernetes);
        assert_eq!(k8s.auth.publish_ca_configmap.as_deref(), Some("warp-hub-ca"));
        let aws_rule_on_k8s: Config = serde_yaml_ng::from_str(
            "auth: {enabled: true, tokens: [{name: p, roles: [proxy], method: kubernetes, allow: [{aws_account: '123456789012'}]}]}\n",
        )
        .unwrap();
        assert!(aws_rule_on_k8s.validate().is_err());
    }

    #[test]
    fn proxies_may_peer() {
        let config: Config = serde_yaml_ng::from_str(
            "auth: {enabled: true}\nproxy: {enabled: true, peer_url: 'https://10.0.0.5:3080', peer_name: hub-0, method: kubernetes}\n",
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.proxy.peer_url.as_deref(), Some("https://10.0.0.5:3080"));
        assert_eq!(config.proxy.join.method, warp_types::JoinMethod::Kubernetes);
        assert!(config.proxy.join.kubernetes_token_file.is_none());
    }

    #[test]
    fn remote_roles_need_an_auth_url_and_unknown_keys_fail() {
        let config: Config = serde_yaml_ng::from_str("proxy: {enabled: true, token: abc}\n").unwrap();
        assert!(config.validate().unwrap_err().to_string().contains("proxy.auth is required"));
        assert!(serde_yaml_ng::from_str::<Config>("auth: {enabled: true, port: 1}\n").is_err());
        assert!(
            serde_yaml_ng::from_str::<Config>("proxy: {enabled: true, web: {listen: 0.0.0.0:3443, domain: a}}\n")
                .is_err()
        );
        let remote_agent: Config =
            serde_yaml_ng::from_str("agent: {enabled: true, proxy: https://warp.example, token: t}\n").unwrap();
        remote_agent.validate().unwrap();
        let lost_agent: Config = serde_yaml_ng::from_str("agent: {enabled: true, token: t}\n").unwrap();
        assert!(lost_agent.validate().unwrap_err().to_string().contains("agent.proxy is required"));
        let both: Config =
            serde_yaml_ng::from_str("auth: {enabled: true}\nproxy: {enabled: true, token: a, token_file: b}\n")
                .unwrap();
        assert!(both.validate().is_err());
        let none: Config = serde_yaml_ng::from_str("cluster: x\n").unwrap();
        assert!(none.validate().unwrap_err().to_string().contains("no role is enabled"));
    }
}
