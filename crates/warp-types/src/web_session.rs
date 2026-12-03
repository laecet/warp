use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, Traits, ValidationError, resource};

/// A browser's session with a proxy, kept in the store so every proxy can
/// serve it: the name is the cookie's token, and `metadata.expires` the
/// certificate's expiry. A console session holds the key and certificates
/// the auth service issued to it; a session from `wsh apps login` holds
/// only the identity, since the person's certificate stays on their machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "web_session")]
pub struct WebSession {
    pub metadata: Metadata,
    pub spec: WebSessionSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSessionSpec {
    pub user: String,
    pub cluster: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Traits::is_empty")]
    pub traits: Traits,
    /// When the identity behind the session expires.
    pub expires: DateTime<Utc>,
    /// Hostname of the proxy that opened it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    /// The connector that signed the person in; absent for a local login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso: Option<String>,
    /// A one-time code the browser exchanges for the cookie, with its own
    /// short expiry; cleared once redeemed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_expires: Option<DateTime<Utc>>,
    /// The session's TLS key (PKCS#8 PEM) and certificate for calling the
    /// auth API as the person; absent for sessions without a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_pem: Option<String>,
    /// SSH key (OpenSSH PEM) and certificate for the browser terminal; the
    /// certificate is absent when the roles grant no logins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_cert: Option<String>,
}

impl WebSessionSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.user.is_empty() {
            return Err(ValidationError::invalid("web session needs a user"));
        }
        if self.key_pem.is_some() != self.tls_cert_pem.is_some() {
            return Err(ValidationError::invalid("key_pem and tls_cert_pem go together"));
        }
        Ok(())
    }

    /// Whether the session can call the auth API as its user.
    pub fn has_console(&self) -> bool {
        self.key_pem.is_some()
    }
}

impl WebSession {
    /// The session minus its private keys, for anyone but a proxy.
    #[must_use]
    pub fn without_keys(&self) -> Self {
        let mut copy = self.clone();
        copy.spec.key_pem = None;
        copy.spec.tls_cert_pem = None;
        copy.spec.ssh_key = None;
        copy.spec.ssh_cert = None;
        copy.spec.code = None;
        copy
    }
}

resource!(WebSession, Kind::WebSession);

/// A proxy announcing itself, so its siblings can hand it requests for
/// the agents tunnelled to it. Renewed while it runs; expires with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "proxy")]
pub struct Proxy {
    pub metadata: Metadata,
    pub spec: ProxySpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySpec {
    /// Where other proxies reach this one directly: `https://<address>:<port>`
    /// on the private network, not the public load balancer.
    pub peer_url: String,
    /// The hostname in its certificate.
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl ProxySpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.peer_url.starts_with("https://") {
            return Err(ValidationError::invalid("peer_url must be an https:// URL"));
        }
        Ok(())
    }
}

resource!(Proxy, Kind::Proxy);

/// That a proxy holds one of an agent's tunnels, named `<agent>.<proxy>`.
/// Written by that proxy when the tunnel attaches, renewed while it lasts,
/// deleted when it closes; a proxy without the tunnel forwards to one named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "tunnel")]
pub struct Tunnel {
    pub metadata: Metadata,
    pub spec: TunnelSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSpec {
    /// Name of the `proxy` resource holding the tunnel.
    pub proxy: String,
    /// The agent at the other end. Empty in records written before agents
    /// tunnelled to every proxy, which were named after the agent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent: String,
    /// Targets the agent announced: `kube/dev`, `app/grafana`, `ssh/host`.
    #[serde(default)]
    pub targets: Vec<String>,
}

impl TunnelSpec {
    /// The agent this record is about.
    pub fn agent_of<'a>(&'a self, metadata: &'a Metadata) -> &'a str {
        if self.agent.is_empty() { &metadata.name } else { &self.agent }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.proxy.is_empty() {
            return Err(ValidationError::invalid("tunnel needs a proxy"));
        }
        Ok(())
    }
}

resource!(Tunnel, Kind::Tunnel);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Resource;

    #[test]
    fn keys_are_stripped_but_identity_kept() {
        let session = WebSession {
            metadata: Metadata::new("tok3n"),
            spec: WebSessionSpec {
                user: "alice".into(),
                cluster: "c".into(),
                roles: vec!["dev".into()],
                expires: Utc::now(),
                key_pem: Some("k".into()),
                tls_cert_pem: Some("c".into()),
                ssh_key: Some("s".into()),
                code: Some("code".into()),
                ..Default::default()
            },
        };
        session.validate().unwrap();
        assert!(session.spec.has_console());
        let public = session.without_keys();
        assert_eq!(public.spec.user, "alice");
        assert!(public.spec.key_pem.is_none() && public.spec.ssh_key.is_none() && public.spec.code.is_none());
        assert!(!public.spec.has_console());
        let json = serde_json::to_value(&public).unwrap();
        assert_eq!(json["kind"], "web_session");
        assert!(json["spec"].get("key_pem").is_none());

        let half = WebSessionSpec { user: "a".into(), key_pem: Some("k".into()), ..Default::default() };
        assert!(half.validate().is_err());
    }

    #[test]
    fn proxies_and_tunnels_validate() {
        let proxy = Proxy {
            metadata: Metadata::new("hub-0"),
            spec: ProxySpec {
                peer_url: "https://10.0.0.5:3080".into(),
                hostname: "warp.example".into(),
                version: None,
            },
        };
        proxy.validate().unwrap();
        let plain = Proxy { spec: ProxySpec { peer_url: "http://x".into(), ..proxy.spec.clone() }, ..proxy.clone() };
        assert!(plain.validate().is_err());
        let tunnel = Tunnel { metadata: Metadata::new("agent-1"), spec: TunnelSpec::default() };
        assert!(tunnel.validate().is_err());
        assert_eq!(tunnel.spec.agent_of(&tunnel.metadata), "agent-1", "older records are named after the agent");
        let mesh = Tunnel {
            metadata: Metadata::new("agent-1.hub-0"),
            spec: TunnelSpec { proxy: "hub-0".into(), agent: "agent-1".into(), targets: vec![] },
        };
        assert_eq!(mesh.spec.agent_of(&mesh.metadata), "agent-1");
        assert_eq!(serde_json::to_value(&proxy).unwrap()["kind"], "proxy");
    }
}
