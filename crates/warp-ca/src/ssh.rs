use chrono::{DateTime, Utc};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::{Certificate, Fingerprint};

use crate::{Error, Identity, Key, PublicKey, Result};

/// Certificate extension holding the JSON [`Identity`].
pub const IDENTITY_EXTENSION: &str = "identity@warp";

const USER_EXTENSIONS: [&str; 4] = ["permit-pty", "permit-user-rc", "permit-port-forwarding", "permit-X11-forwarding"];
const AGENT_FORWARDING_EXTENSION: &str = "permit-agent-forwarding";
const CLOCK_SKEW_SECS: u64 = 60;

/// Permissions granted alongside an SSH user certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserCertOptions {
    pub forward_agent: bool,
    pub port_forwarding: bool,
}

/// An SSH certificate authority backed by one Ed25519 key.
#[derive(Debug)]
pub struct SshCa {
    key: Key,
}

impl SshCa {
    pub fn new(key: Key) -> Self {
        Self { key }
    }

    pub fn public_key(&self) -> PublicKey {
        self.key.public()
    }

    /// The `cert-authority` line for `~/.ssh/authorized_keys` or `known_hosts`.
    pub fn to_openssh(&self) -> String {
        self.key.public().to_openssh()
    }

    /// Issues a user certificate: `logins` are the Unix accounts the holder
    /// may log in as.
    pub fn issue_user(
        &self,
        subject: PublicKey,
        identity: &Identity,
        logins: &[String],
        options: &UserCertOptions,
    ) -> Result<Certificate> {
        let mut builder = Self::builder(subject, identity.expires)?;
        builder.cert_type(CertType::User).map_err(cert_err)?;
        builder.key_id(&identity.username).map_err(cert_err)?;
        for login in logins {
            builder.valid_principal(login).map_err(cert_err)?;
        }
        for name in USER_EXTENSIONS {
            if name == "permit-port-forwarding" && !options.port_forwarding {
                continue;
            }
            builder.extension(name, "").map_err(cert_err)?;
        }
        if options.forward_agent {
            builder.extension(AGENT_FORWARDING_EXTENSION, "").map_err(cert_err)?;
        }
        builder.extension(IDENTITY_EXTENSION, serde_json::to_string(identity)?).map_err(cert_err)?;
        builder.sign(&self.key.ssh_private_key()).map_err(cert_err)
    }

    /// Issues a host certificate for a server known by `names`.
    pub fn issue_host(
        &self,
        subject: PublicKey,
        hostname: &str,
        names: &[String],
        expires: DateTime<Utc>,
    ) -> Result<Certificate> {
        let mut builder = Self::builder(subject, expires)?;
        builder.cert_type(CertType::Host).map_err(cert_err)?;
        builder.key_id(hostname).map_err(cert_err)?;
        for name in std::iter::once(hostname).chain(names.iter().map(String::as_str)) {
            builder.valid_principal(name).map_err(cert_err)?;
        }
        builder.sign(&self.key.ssh_private_key()).map_err(cert_err)
    }

    fn builder(subject: PublicKey, expires: DateTime<Utc>) -> Result<Builder> {
        let now = u64::try_from(Utc::now().timestamp()).unwrap_or_default();
        let until = u64::try_from(expires.timestamp()).unwrap_or_default();
        let nonce: [u8; 32] = rand::random();
        let mut builder =
            Builder::new(nonce.to_vec(), subject.ssh_key_data(), now.saturating_sub(CLOCK_SKEW_SECS), until)
                .map_err(cert_err)?;
        builder.serial(rand::random()).map_err(cert_err)?;
        Ok(builder)
    }
}

/// Checks that `cert` is a user certificate signed by one of `trusted` CAs
/// and valid now, and returns its identity.
pub fn verify_user(cert: &Certificate, trusted: &[PublicKey], now: DateTime<Utc>) -> Result<Identity> {
    let fingerprints: Vec<Fingerprint> = trusted.iter().map(|k| k.ssh_fingerprint()).collect();
    let at = u64::try_from(now.timestamp()).unwrap_or_default();
    cert.validate_at(at, &fingerprints).map_err(|e| match e {
        ssh_key::Error::CertificateValidation => Error::Untrusted,
        other => Error::Certificate(other.to_string()),
    })?;
    if cert.cert_type() != CertType::User {
        return Err(Error::Certificate("not a user certificate".into()));
    }
    let raw = cert
        .extensions()
        .get(IDENTITY_EXTENSION)
        .ok_or_else(|| Error::Certificate("certificate carries no identity".into()))?;
    let identity: Identity = serde_json::from_str(raw)?;
    if identity.is_expired_at(now) {
        return Err(Error::Expired);
    }
    Ok(identity)
}

fn cert_err(e: impl std::fmt::Display) -> Error {
    Error::Certificate(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_types::Traits;

    fn identity(expires: DateTime<Utc>) -> Identity {
        Identity {
            username: "alice".into(),
            cluster: "main".into(),
            roles: vec!["dev".into()],
            traits: Traits::new(),
            expires,
        }
    }

    #[test]
    fn issues_and_verifies_user_certificates() {
        let ca = SshCa::new(Key::generate());
        let client = Key::generate();
        let wanted = identity(Utc::now() + chrono::Duration::hours(1));
        let cert = ca
            .issue_user(client.public(), &wanted, &["root".into(), "alice".into()], &UserCertOptions::default())
            .unwrap();

        assert_eq!(cert.key_id(), "alice");
        assert_eq!(cert.valid_principals(), ["root", "alice"]);
        assert!(cert.extensions().contains_key("permit-pty"));
        assert!(!cert.extensions().contains_key("permit-port-forwarding"));
        assert!(!cert.extensions().contains_key(AGENT_FORWARDING_EXTENSION));
        assert_eq!(verify_user(&cert, &[ca.public_key()], Utc::now()).unwrap(), wanted);

        let text = cert.to_openssh().unwrap();
        let parsed = Certificate::from_openssh(&text).unwrap();
        assert_eq!(parsed.public_key(), &client.public().ssh_key_data());
        assert!(ca.to_openssh().starts_with("ssh-ed25519 "));
    }

    #[test]
    fn options_add_extensions() {
        let ca = SshCa::new(Key::generate());
        let options = UserCertOptions { forward_agent: true, port_forwarding: true };
        let cert = ca
            .issue_user(
                Key::generate().public(),
                &identity(Utc::now() + chrono::Duration::hours(1)),
                &["root".into()],
                &options,
            )
            .unwrap();
        assert!(cert.extensions().contains_key("permit-port-forwarding"));
        assert!(cert.extensions().contains_key(AGENT_FORWARDING_EXTENSION));
    }

    #[test]
    fn rejects_other_authorities_expiry_and_host_certs() {
        let ca = SshCa::new(Key::generate());
        let other = SshCa::new(Key::generate());
        let soon = Utc::now() + chrono::Duration::hours(1);
        let cert = ca
            .issue_user(Key::generate().public(), &identity(soon), &["root".into()], &UserCertOptions::default())
            .unwrap();
        assert!(matches!(verify_user(&cert, &[other.public_key()], Utc::now()), Err(Error::Untrusted)));
        assert!(verify_user(&cert, &[ca.public_key()], soon + chrono::Duration::hours(1)).is_err());
        assert!(verify_user(&cert, &[other.public_key(), ca.public_key()], Utc::now()).is_ok());

        let host = ca.issue_host(Key::generate().public(), "node1", &["10.0.0.5".into()], soon).unwrap();
        assert_eq!(host.cert_type(), CertType::Host);
        assert_eq!(host.valid_principals(), ["node1", "10.0.0.5"]);
        assert!(verify_user(&host, &[ca.public_key()], Utc::now()).is_err());
    }
}
