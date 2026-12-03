use chrono::{DateTime, Utc};
use ssh_key::Certificate;
use ssh_key::certificate::CertType;
use warp_ca::{Identity, PublicKey};

use crate::{Error, Result};

/// Which Unix logins this host accepts.
#[derive(Clone, Debug)]
pub enum Policy {
    /// Any existing user; the server runs as root and switches to them.
    AnyUser,
    /// Only this user; the server runs unprivileged as them.
    Only(String),
    /// Any login the certificate names: sessions run as this process, in
    /// its working directory. For a container that is one person's.
    Process,
}

impl Policy {
    /// `AnyUser` when running as root, otherwise the current user only.
    pub fn detect() -> Result<Self> {
        if nix::unistd::geteuid().is_root() {
            return Ok(Policy::AnyUser);
        }
        let user = nix::unistd::User::from_uid(nix::unistd::getuid())
            .map_err(|e| Error::Session(e.to_string()))?
            .ok_or_else(|| Error::Session("current user has no passwd entry".into()))?;
        Ok(Policy::Only(user.name))
    }

    pub fn allows(&self, login: &str) -> bool {
        match self {
            Policy::AnyUser => nix::unistd::User::from_name(login).ok().flatten().is_some(),
            Policy::Only(user) => user == login,
            Policy::Process => true,
        }
    }
}

/// Decides whether `cert` may log in as `login`: it must be a user
/// certificate from one of `user_cas`, valid now, naming `login` as a
/// principal, and carrying a Warp identity.
pub fn authorize(
    cert: &Certificate,
    user_cas: &[PublicKey],
    login: &str,
    policy: &Policy,
    now: DateTime<Utc>,
) -> Result<Identity> {
    if cert.cert_type() != CertType::User {
        return Err(Error::Certificate("not a user certificate".into()));
    }
    let identity = warp_ca::ssh::verify_user(cert, user_cas, now).map_err(|e| Error::Certificate(e.to_string()))?;
    if !cert.valid_principals().iter().any(|p| p == login) {
        return Err(Error::Certificate(format!("certificate grants no login {login:?}")));
    }
    if !policy.allows(login) {
        return Err(Error::LoginNotAllowed(login.to_owned()));
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_ca::Key;
    use warp_ca::ssh::{SshCa, UserCertOptions};
    use warp_types::Traits;

    fn identity() -> Identity {
        Identity {
            username: "alice".into(),
            cluster: "c".into(),
            roles: vec!["dev".into()],
            traits: Traits::new(),
            expires: Utc::now() + chrono::Duration::hours(1),
        }
    }

    #[test]
    fn principal_ca_and_policy_are_all_required() {
        let ca = SshCa::new(Key::generate());
        let other = SshCa::new(Key::generate());
        let user = Key::generate();
        let cert = ca
            .issue_user(user.public(), &identity(), &["root".into(), "alice".into()], &UserCertOptions::default())
            .unwrap();
        let policy = Policy::Only("alice".into());

        let got = authorize(&cert, &[ca.public_key()], "alice", &policy, Utc::now()).unwrap();
        assert_eq!(got.username, "alice");
        assert!(matches!(
            authorize(&cert, &[other.public_key()], "alice", &policy, Utc::now()),
            Err(Error::Certificate(_))
        ));
        assert!(matches!(authorize(&cert, &[ca.public_key()], "bob", &policy, Utc::now()), Err(Error::Certificate(_))));
        assert!(matches!(
            authorize(&cert, &[ca.public_key()], "root", &policy, Utc::now()),
            Err(Error::LoginNotAllowed(_))
        ));
        assert!(
            authorize(&cert, &[ca.public_key()], "alice", &policy, Utc::now() + chrono::Duration::hours(2)).is_err()
        );

        let host = ca.issue_host(user.public(), "node", &[], Utc::now() + chrono::Duration::hours(1)).unwrap();
        assert!(matches!(
            authorize(&host, &[ca.public_key()], "alice", &policy, Utc::now()),
            Err(Error::Certificate(_))
        ));
    }

    #[test]
    fn detected_policy_matches_the_process_user() {
        match Policy::detect().unwrap() {
            Policy::Only(user) => assert_eq!(user, std::env::var("USER").unwrap_or(user.clone())),
            Policy::AnyUser => assert!(nix::unistd::geteuid().is_root()),
            Policy::Process => unreachable!("detect never picks the container policy"),
        }
    }
}
