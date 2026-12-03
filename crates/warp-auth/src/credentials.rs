use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Argon2, PasswordHash};
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use warp_backend::Key;
use zeroize::Zeroizing;

use crate::store::Store;
use crate::totp;
use crate::{Error, Result};

const SECRETS: &str = "secrets";
const USERS: &str = "users";
const PASSWORD: &str = "password";
const TOTP: &str = "totp";
const PASSKEYS: &str = "passkeys";
const PASSKEY_REG: &str = "passkey-reg";
const PASSKEY_AUTH: &str = "passkey-auth";
/// How long a passkey ceremony may take between its two halves.
const CEREMONY_TTL: chrono::Duration = chrono::Duration::minutes(5);

#[derive(Serialize, Deserialize)]
struct StoredPassword {
    hash: String,
}

#[derive(Serialize, Deserialize)]
struct StoredTotp {
    secret: String,
    confirmed: bool,
    /// Time step of the last accepted code; a code is good once.
    #[serde(default)]
    last_step: u64,
}

/// Failed logins per user, for lockout.
#[derive(Default, Serialize, Deserialize)]
struct Failures {
    count: u32,
    #[serde(default)]
    locked_until: Option<chrono::DateTime<Utc>>,
}

const FAILURES: &str = "failures";
/// Wrong passwords or codes before a lockout, and how long it lasts.
pub const LOCKOUT_AFTER: u32 = 5;
pub const LOCKOUT_FOR: chrono::Duration = chrono::Duration::minutes(15);

/// A registered passkey with what the owner needs to recognise it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredPasskey {
    pub id: String,
    pub name: String,
    pub created: chrono::DateTime<Utc>,
    pub passkey: webauthn_rs::prelude::Passkey,
}

/// What a login may present as a second factor.
#[derive(Debug, Default)]
pub struct SecondFactor<'a> {
    pub code: Option<&'a str>,
    pub webauthn: Option<&'a webauthn_rs::prelude::PublicKeyCredential>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfaStatus {
    None,
    /// A secret was issued but no code has been verified yet.
    Pending,
    Enabled,
}

/// Shortest password accepted unless the operator lowers it.
pub const DEFAULT_MIN_PASSWORD_LENGTH: usize = 8;

/// Local passwords and second factors. Secrets live under `/secrets`, away
/// from resources, so a resource listing can never return them.
#[derive(Clone, Debug)]
pub struct Credentials {
    store: Store,
    min_password_length: usize,
}

impl Credentials {
    pub fn new(store: Store) -> Self {
        Self { store, min_password_length: DEFAULT_MIN_PASSWORD_LENGTH }
    }

    /// Sets the shortest password `set_password` accepts; never below one character.
    #[must_use]
    pub fn with_min_password_length(mut self, chars: usize) -> Self {
        self.min_password_length = chars.max(1);
        self
    }

    pub fn min_password_length(&self) -> usize {
        self.min_password_length
    }

    fn key(user: &str, what: &str) -> Result<Key> {
        Key::new([SECRETS, USERS, user, what])
            .map_err(|e| Error::Invalid { kind: warp_types::Kind::User, reason: e.to_string() })
    }

    pub async fn set_password(&self, user: &str, password: &str) -> Result<()> {
        if password.chars().count() < self.min_password_length {
            return Err(Error::Invalid {
                kind: warp_types::Kind::User,
                reason: format!("password must be at least {} characters", self.min_password_length),
            });
        }
        let hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|e| Error::Corrupt(format!("hash password: {e}")))?
            .to_string();
        let value = serde_json::to_vec(&StoredPassword { hash })?;
        self.store.backend().put(Self::key(user, PASSWORD)?, value, None).await?;
        Ok(())
    }

    pub async fn has_password(&self, user: &str) -> Result<bool> {
        Ok(self.store.backend().get(&Self::key(user, PASSWORD)?).await?.is_some())
    }

    /// Verifies a password. Always runs a hash comparison, even for unknown
    /// users, so timing does not reveal which usernames exist.
    pub async fn check_password(&self, user: &str, password: &str) -> Result<()> {
        self.check_not_locked(user).await?;
        let stored = self.store.backend().get(&Self::key(user, PASSWORD)?).await?;
        let known = stored.is_some();
        let hash = match stored {
            Some(item) => serde_json::from_slice::<StoredPassword>(&item.value)?.hash,
            None => DUMMY_HASH.to_owned(),
        };
        let parsed = PasswordHash::new(&hash).map_err(|e| Error::Corrupt(format!("password hash: {e}")))?;
        let ok = Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok();
        if ok && known {
            self.clear_failures(user).await?;
            Ok(())
        } else {
            self.record_failure(user).await?;
            Err(Error::InvalidCredentials)
        }
    }

    async fn check_not_locked(&self, user: &str) -> Result<()> {
        if let Some(item) = self.store.backend().get(&Self::key(user, FAILURES)?).await?
            && let Ok(failures) = serde_json::from_slice::<Failures>(&item.value)
            && let Some(until) = failures.locked_until
            && until > Utc::now()
        {
            return Err(Error::LockedOut(until));
        }
        Ok(())
    }

    /// Counts a wrong password or code; the account locks for a while
    /// after too many, which also bounds guessing of second factors.
    async fn record_failure(&self, user: &str) -> Result<()> {
        let key = Self::key(user, FAILURES)?;
        let mut failures = match self.store.backend().get(&key).await? {
            Some(item) => serde_json::from_slice::<Failures>(&item.value).unwrap_or_default(),
            None => Failures::default(),
        };
        failures.count += 1;
        if failures.count >= LOCKOUT_AFTER {
            failures.locked_until = Some(Utc::now() + LOCKOUT_FOR);
            failures.count = 0;
        }
        let expires = Utc::now() + LOCKOUT_FOR;
        self.store.backend().put(key, serde_json::to_vec(&failures)?, Some(expires)).await?;
        Ok(())
    }

    async fn clear_failures(&self, user: &str) -> Result<()> {
        match self.store.backend().delete(&Self::key(user, FAILURES)?).await {
            Ok(()) | Err(warp_backend::Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Starts TOTP enrolment and returns the provisioning URI to show as a
    /// QR code. The factor is not enforced until [`confirm_totp`](Self::confirm_totp).
    pub async fn enrol_totp(&self, user: &str, issuer: &str) -> Result<String> {
        if self.load_totp(user).await?.is_some_and(|(stored, _)| stored.confirmed) {
            return Err(Error::MfaEnrolled);
        }
        let secret = Zeroizing::new(totp::generate_secret());
        let stored = StoredTotp { secret: totp::secret_to_base32(secret.as_slice()), confirmed: false, last_step: 0 };
        self.store.backend().put(Self::key(user, TOTP)?, serde_json::to_vec(&stored)?, None).await?;
        Ok(totp::provisioning_uri(secret.as_slice(), issuer, user))
    }

    pub async fn confirm_totp(&self, user: &str, code: &str) -> Result<()> {
        let Some((mut stored, item)) = self.load_totp(user).await? else {
            return Err(Error::InvalidCredentials);
        };
        if !verify_code(&stored.secret, code)? {
            return Err(Error::InvalidCredentials);
        }
        stored.confirmed = true;
        stored.last_step = verify_step(&stored.secret, code)?.unwrap_or_default();
        self.store.backend().update(item.key, serde_json::to_vec(&stored)?, None, item.revision).await?;
        Ok(())
    }

    /// Whether a confirmed authenticator code is on file.
    pub async fn totp_enabled(&self, user: &str) -> Result<bool> {
        Ok(self.load_totp(user).await?.is_some_and(|(stored, _)| stored.confirmed))
    }

    /// TOTP status; a user with passkeys but no code is reported `Enabled`
    /// too, since a second factor is demanded of them.
    pub async fn mfa_status(&self, user: &str) -> Result<MfaStatus> {
        let totp = match self.load_totp(user).await? {
            None => MfaStatus::None,
            Some((stored, _)) if stored.confirmed => MfaStatus::Enabled,
            Some(_) => MfaStatus::Pending,
        };
        if totp == MfaStatus::None && !self.passkeys(user).await?.is_empty() {
            return Ok(MfaStatus::Enabled);
        }
        Ok(totp)
    }

    /// Checks a second factor when one is enrolled: a TOTP code or a
    /// passkey assertion satisfies it. Nothing is required only of users
    /// with neither.
    pub async fn check_mfa(
        &self,
        user: &str,
        factor: SecondFactor<'_>,
        webauthn: Option<&webauthn_rs::Webauthn>,
    ) -> Result<()> {
        let totp = self.load_totp(user).await?.filter(|(stored, _)| stored.confirmed);
        let passkeys = self.passkeys(user).await?;
        if totp.is_none() && passkeys.is_empty() {
            return Ok(());
        }
        if let (Some((stored, item)), Some(code)) = (totp, factor.code) {
            return match verify_step(&stored.secret, code)? {
                Some(step) if step > stored.last_step => {
                    let updated = StoredTotp { last_step: step, ..stored };
                    self.store.backend().update(item.key, serde_json::to_vec(&updated)?, None, item.revision).await?;
                    Ok(())
                }
                _ => {
                    self.record_failure(user).await?;
                    Err(Error::InvalidCredentials)
                }
            };
        }
        if let (false, Some(credential), Some(webauthn)) = (passkeys.is_empty(), factor.webauthn, webauthn) {
            return self.finish_passkey_authentication(webauthn, user, credential).await;
        }
        if factor.code.is_some() || factor.webauthn.is_some() {
            self.record_failure(user).await?;
            return Err(Error::InvalidCredentials);
        }
        Err(Error::MfaRequired)
    }

    pub async fn passkeys(&self, user: &str) -> Result<Vec<StoredPasskey>> {
        match self.store.backend().get(&Self::key(user, PASSKEYS)?).await? {
            Some(item) => Ok(serde_json::from_slice(&item.value)?),
            None => Ok(Vec::new()),
        }
    }

    async fn save_passkeys(&self, user: &str, keys: &[StoredPasskey]) -> Result<()> {
        self.store.backend().put(Self::key(user, PASSKEYS)?, serde_json::to_vec(keys)?, None).await?;
        Ok(())
    }

    /// First half of adding a passkey: options for the browser.
    pub async fn start_passkey_registration(
        &self,
        webauthn: &webauthn_rs::Webauthn,
        user: &str,
    ) -> Result<webauthn_rs::prelude::CreationChallengeResponse> {
        let existing = self.passkeys(user).await?;
        let exclude: Vec<_> = existing.iter().map(|k| k.passkey.cred_id().clone()).collect();
        let unique = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_DNS, user.as_bytes());
        let (options, state) = webauthn
            .start_passkey_registration(unique, user, user, (!exclude.is_empty()).then_some(exclude))
            .map_err(|e| Error::Webauthn(e.to_string()))?;
        self.store
            .backend()
            .put(Self::key(user, PASSKEY_REG)?, serde_json::to_vec(&state)?, Some(Utc::now() + CEREMONY_TTL))
            .await?;
        Ok(options)
    }

    /// Second half: the browser's attestation becomes a stored passkey.
    pub async fn finish_passkey_registration(
        &self,
        webauthn: &webauthn_rs::Webauthn,
        user: &str,
        name: &str,
        credential: &webauthn_rs::prelude::RegisterPublicKeyCredential,
    ) -> Result<StoredPasskey> {
        let key = Self::key(user, PASSKEY_REG)?;
        let Some(item) = self.store.backend().get(&key).await? else {
            return Err(Error::Webauthn("no passkey registration in progress".into()));
        };
        self.store.backend().delete(&key).await.map_err(|_| Error::Webauthn("registration already finished".into()))?;
        let state: webauthn_rs::prelude::PasskeyRegistration = serde_json::from_slice(&item.value)?;
        let passkey =
            webauthn.finish_passkey_registration(credential, &state).map_err(|e| Error::Webauthn(e.to_string()))?;
        let stored = StoredPasskey {
            id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(passkey.cred_id().as_ref()),
            name: if name.trim().is_empty() { "passkey".to_owned() } else { name.trim().to_owned() },
            created: Utc::now(),
            passkey,
        };
        let mut keys = self.passkeys(user).await?;
        keys.push(stored.clone());
        self.save_passkeys(user, &keys).await?;
        Ok(stored)
    }

    pub async fn remove_passkey(&self, user: &str, id: &str) -> Result<()> {
        let mut keys = self.passkeys(user).await?;
        let before = keys.len();
        keys.retain(|k| k.id != id);
        if keys.len() == before {
            return Err(Error::NotFound { kind: warp_types::Kind::User, name: format!("{user} passkey {id}") });
        }
        self.save_passkeys(user, &keys).await
    }

    /// Options for the browser to sign with one of the user's passkeys;
    /// `None` when there are none.
    pub async fn start_passkey_authentication(
        &self,
        webauthn: &webauthn_rs::Webauthn,
        user: &str,
    ) -> Result<Option<webauthn_rs::prelude::RequestChallengeResponse>> {
        let keys = self.passkeys(user).await?;
        if keys.is_empty() {
            return Ok(None);
        }
        let passkeys: Vec<_> = keys.into_iter().map(|k| k.passkey).collect();
        let (options, state) =
            webauthn.start_passkey_authentication(&passkeys).map_err(|e| Error::Webauthn(e.to_string()))?;
        self.store
            .backend()
            .put(Self::key(user, PASSKEY_AUTH)?, serde_json::to_vec(&state)?, Some(Utc::now() + CEREMONY_TTL))
            .await?;
        Ok(Some(options))
    }

    /// A login with a passkey alone: user verification on the authenticator
    /// (Touch ID, a PIN) is the second factor, so no password is asked. The
    /// challenge is handed out without one, which is why a user with no
    /// passkey gets a decoy nothing can answer: the reply tells an outsider
    /// nothing about the account.
    pub async fn start_passwordless(
        &self,
        webauthn: &webauthn_rs::Webauthn,
        user: &str,
    ) -> Result<webauthn_rs::prelude::RequestChallengeResponse> {
        self.check_not_locked(user).await?;
        if let Some(options) = self.start_passkey_authentication(webauthn, user).await? {
            return Ok(options);
        }
        let rp_id = webauthn.get_allowed_origins().first().and_then(|o| o.host_str()).unwrap_or_default().to_owned();
        let random = || -> Vec<u8> { rand::random::<[u8; 32]>().to_vec() };
        Ok(webauthn_rs::prelude::RequestChallengeResponse {
            public_key: webauthn_rs_proto::PublicKeyCredentialRequestOptions {
                challenge: random().into(),
                timeout: Some(60_000),
                rp_id,
                allow_credentials: vec![webauthn_rs_proto::AllowCredentials {
                    type_: "public-key".into(),
                    id: random().into(),
                    transports: None,
                }],
                user_verification: webauthn_rs_proto::UserVerificationPolicy::Required,
                hints: None,
                extensions: None,
            },
            mediation: None,
        })
    }

    /// Second half of [`start_passwordless`](Self::start_passwordless).
    pub async fn passwordless(
        &self,
        webauthn: &webauthn_rs::Webauthn,
        user: &str,
        credential: &webauthn_rs::prelude::PublicKeyCredential,
    ) -> Result<()> {
        self.check_not_locked(user).await?;
        match self.finish_passkey_authentication(webauthn, user, credential).await {
            Ok(()) => self.clear_failures(user).await,
            Err(err) => {
                self.record_failure(user).await?;
                Err(err)
            }
        }
    }

    async fn finish_passkey_authentication(
        &self,
        webauthn: &webauthn_rs::Webauthn,
        user: &str,
        credential: &webauthn_rs::prelude::PublicKeyCredential,
    ) -> Result<()> {
        let key = Self::key(user, PASSKEY_AUTH)?;
        let Some(item) = self.store.backend().get(&key).await? else {
            return Err(Error::InvalidCredentials);
        };
        self.store.backend().delete(&key).await.map_err(|_| Error::InvalidCredentials)?;
        let state: webauthn_rs::prelude::PasskeyAuthentication = serde_json::from_slice(&item.value)?;
        let result =
            webauthn.finish_passkey_authentication(credential, &state).map_err(|_| Error::InvalidCredentials)?;
        // Counters guard against cloned authenticators; keep them current.
        let mut keys = self.passkeys(user).await?;
        let mut changed = false;
        for stored in &mut keys {
            changed |= stored.passkey.update_credential(&result).unwrap_or(false);
        }
        if changed {
            self.save_passkeys(user, &keys).await?;
        }
        Ok(())
    }

    pub async fn reset_totp(&self, user: &str) -> Result<()> {
        match self.store.backend().delete(&Self::key(user, TOTP)?).await {
            Ok(()) | Err(warp_backend::Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn delete_all(&self, user: &str) -> Result<()> {
        let prefix = Key::new([SECRETS, USERS, user])
            .map_err(|e| Error::Invalid { kind: warp_types::Kind::User, reason: e.to_string() })?;
        self.store.backend().delete_prefix(&prefix).await?;
        Ok(())
    }

    async fn load_totp(&self, user: &str) -> Result<Option<(StoredTotp, warp_backend::Item)>> {
        let Some(item) = self.store.backend().get(&Self::key(user, TOTP)?).await? else {
            return Ok(None);
        };
        let stored: StoredTotp = serde_json::from_slice(&item.value)?;
        Ok(Some((stored, item)))
    }
}

fn verify_code(secret_base32: &str, code: &str) -> Result<bool> {
    Ok(verify_step(secret_base32, code)?.is_some())
}

/// The time step a code is valid for, if any, so it can be marked used.
fn verify_step(secret_base32: &str, code: &str) -> Result<Option<u64>> {
    let secret =
        Zeroizing::new(totp::secret_from_base32(secret_base32).ok_or_else(|| Error::Corrupt("totp secret".into()))?);
    let now = u64::try_from(Utc::now().timestamp()).unwrap_or_default();
    Ok(totp::matching_step(&secret, code, now))
}

/// A real Argon2id hash of an unguessable value, compared against when the
/// user does not exist so both paths cost the same.
const DUMMY_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$2w3KAjXgIhmCk2cXy+N7UwE6fQ0PlV0NG7y4Yb2U7Ws";

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use warp_backend::memory::Memory;

    fn credentials() -> Credentials {
        Credentials::new(Store::new(Arc::new(Memory::new())))
    }

    #[tokio::test]
    async fn passwords() {
        let creds = credentials();
        assert!(!creds.has_password("alice").await.unwrap());
        assert!(matches!(creds.check_password("alice", "x").await, Err(Error::InvalidCredentials)));
        creds.set_password("alice", "correct horse").await.unwrap();
        assert!(creds.has_password("alice").await.unwrap());
        creds.check_password("alice", "correct horse").await.unwrap();
        assert!(matches!(creds.check_password("alice", "wrong").await, Err(Error::InvalidCredentials)));
        assert!(matches!(creds.check_password("bob", "correct horse").await, Err(Error::InvalidCredentials)));
        creds.delete_all("alice").await.unwrap();
        assert!(!creds.has_password("alice").await.unwrap());
    }

    #[tokio::test]
    async fn minimum_length_is_enforced_and_configurable() {
        let creds = credentials();
        assert!(matches!(creds.set_password("alice", "short").await, Err(Error::Invalid { .. })));
        let relaxed = credentials().with_min_password_length(0);
        assert_eq!(relaxed.min_password_length(), 1);
        assert!(matches!(relaxed.set_password("alice", "").await, Err(Error::Invalid { .. })));
        relaxed.set_password("alice", "short").await.unwrap();
        relaxed.check_password("alice", "short").await.unwrap();
    }

    #[tokio::test]
    async fn totp_enrolment_is_enforced_only_after_confirmation() {
        let creds = credentials();
        assert_eq!(creds.mfa_status("alice").await.unwrap(), MfaStatus::None);
        creds.check_mfa("alice", SecondFactor::default(), None).await.unwrap();

        let uri = creds.enrol_totp("alice", "warp").await.unwrap();
        assert_eq!(creds.mfa_status("alice").await.unwrap(), MfaStatus::Pending);
        creds.check_mfa("alice", SecondFactor::default(), None).await.unwrap();

        let secret_b32 = uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
        let secret = totp::secret_from_base32(secret_b32).unwrap();
        let now = u64::try_from(Utc::now().timestamp()).unwrap();
        assert!(matches!(creds.confirm_totp("alice", "000000").await, Err(Error::InvalidCredentials)));
        creds.confirm_totp("alice", &totp::code_at(&secret, now)).await.unwrap();
        assert_eq!(creds.mfa_status("alice").await.unwrap(), MfaStatus::Enabled);

        assert!(matches!(creds.check_mfa("alice", SecondFactor::default(), None).await, Err(Error::MfaRequired)));
        assert!(matches!(
            creds.check_mfa("alice", SecondFactor { code: Some("000000"), webauthn: None }, None).await,
            Err(Error::InvalidCredentials)
        ));
        creds
            .check_mfa("alice", SecondFactor { code: Some(&totp::code_at(&secret, now + 30)), webauthn: None }, None)
            .await
            .unwrap();

        creds.reset_totp("alice").await.unwrap();
        assert_eq!(creds.mfa_status("alice").await.unwrap(), MfaStatus::None);
    }

    #[test]
    fn dummy_hash_parses() {
        PasswordHash::new(DUMMY_HASH).unwrap();
    }
}
