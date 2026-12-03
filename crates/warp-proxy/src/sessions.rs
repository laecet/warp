//! Browser sessions, shared by every proxy of the cluster.
//!
//! A session is a `web_session` resource in the store: the cookie's token
//! is its name, the certificate's expiry its lifetime, and for a console
//! login the key and certificates the auth service issued to it. Any proxy
//! that gets the cookie finds the session; the proxy that made it holds
//! nothing another could not rebuild. A watch keeps every proxy's view
//! current, and a miss asks the auth service once before giving up.

use std::collections::HashMap;
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use warp_api::Client;
use warp_api::client::Trust;
use warp_ca::Identity;
use warp_types::{Kind, Metadata, Resource, WebSessionSpec};

use crate::ProxyError;
use crate::cache::ResourceCache;
use crate::identity::Renewable;

pub const CODE_TTL: Duration = Duration::from_secs(120);

/// A session as this proxy uses it: the stored record plus the clients
/// built from its keys, which are kept per revision.
#[derive(Debug)]
pub struct WebSession {
    pub token: String,
    pub identity: Identity,
    pub expires: DateTime<Utc>,
    /// An auth API client holding certificates issued for this session.
    /// Present when the person logged in through the console; absent for
    /// sessions started from `wsh apps login`, whose certificate stays on
    /// their machine.
    pub client: Option<Client>,
    /// SSH key (OpenSSH format) and certificate for the browser terminal;
    /// the certificate is absent when the roles grant no logins.
    pub ssh: Option<SshCredentials>,
    /// The connector that signed the person in; absent for a local login.
    pub sso: Option<String>,
    revision: Option<u64>,
    jwts: Mutex<HashMap<String, String>>,
}

#[derive(Debug)]
pub struct SshCredentials {
    pub key: zeroize::Zeroizing<String>,
    pub cert: Option<String>,
}

impl WebSession {
    pub fn is_expired(&self) -> bool {
        self.expires <= Utc::now()
    }

    pub fn jwt_for(&self, app: &str) -> Option<String> {
        self.jwts.lock().expect("jwt lock").get(app).cloned()
    }

    pub fn remember_jwt(&self, app: &str, jwt: String) {
        self.jwts.lock().expect("jwt lock").insert(app.to_owned(), jwt);
    }

    fn build(record: &warp_types::WebSession, source: &Renewable) -> Result<Self, ProxyError> {
        let spec = &record.spec;
        let identity = Identity {
            username: spec.user.clone(),
            cluster: spec.cluster.clone(),
            roles: spec.roles.clone(),
            traits: spec.traits.clone(),
            expires: spec.expires,
        };
        let client = match (&spec.key_pem, &spec.tls_cert_pem) {
            (Some(key), Some(cert)) => {
                let me = source.identity();
                Some(Client::with_identity(&me.auth_url, &Trust::Ca(me.host_ca_pem.clone()), cert, key)?)
            }
            _ => None,
        };
        let ssh = spec
            .ssh_key
            .as_ref()
            .map(|key| SshCredentials { key: zeroize::Zeroizing::new(key.clone()), cert: spec.ssh_cert.clone() });
        Ok(Self {
            token: record.metadata.name.clone(),
            expires: spec.expires,
            identity,
            client,
            ssh,
            sso: spec.sso.clone(),
            revision: record.metadata.revision,
            jwts: Mutex::new(HashMap::new()),
        })
    }
}

/// What a login hands the session: the key the certificates were issued to
/// and the certificates, or nothing for an app-only session.
#[derive(Debug, Default)]
pub struct Credentials {
    pub key_pem: Option<String>,
    pub tls_cert_pem: Option<String>,
    pub ssh_key: Option<String>,
    pub ssh_cert: Option<String>,
    pub sso: Option<String>,
}

#[derive(Debug)]
pub struct Sessions {
    source: std::sync::Arc<Renewable>,
    records: ResourceCache<warp_types::WebSession>,
    built: RwLock<HashMap<String, std::sync::Arc<WebSession>>>,
}

impl Sessions {
    pub fn new(source: std::sync::Arc<Renewable>, ttl: Duration) -> Self {
        Self { records: ResourceCache::new(source.clone(), ttl), source, built: RwLock::new(HashMap::new()) }
    }

    /// Starts a session for `identity` with no credentials and returns a
    /// one-time code the browser can exchange for it.
    pub async fn create(&self, identity: Identity) -> Result<String, ProxyError> {
        let (record, code) = self.record(identity, Credentials::default(), true);
        self.write(record).await?;
        Ok(code.expect("asked for a code"))
    }

    /// Starts a session and returns it; the caller sets the cookie.
    pub async fn start(
        &self,
        identity: Identity,
        credentials: Credentials,
    ) -> Result<std::sync::Arc<WebSession>, ProxyError> {
        let (record, _) = self.record(identity, credentials, false);
        let stored = self.write(record).await?;
        self.remember(&stored)
    }

    fn record(
        &self,
        identity: Identity,
        credentials: Credentials,
        with_code: bool,
    ) -> (warp_types::WebSession, Option<String>) {
        let code = with_code.then(random);
        let mut metadata = Metadata::new(random());
        metadata.expires = Some(identity.expires);
        let spec = WebSessionSpec {
            user: identity.username,
            cluster: identity.cluster,
            roles: identity.roles,
            traits: identity.traits,
            expires: identity.expires,
            proxy: self.source.identity().hostname.clone(),
            sso: credentials.sso,
            code: code.clone(),
            code_expires: code.as_ref().map(|_| Utc::now() + code_ttl()),
            key_pem: credentials.key_pem,
            tls_cert_pem: credentials.tls_cert_pem,
            ssh_key: credentials.ssh_key,
            ssh_cert: credentials.ssh_cert,
        };
        (warp_types::WebSession { metadata, spec }, code)
    }

    /// Writes the record and returns it as stored, revision included.
    async fn write(&self, record: warp_types::WebSession) -> Result<warp_types::WebSession, ProxyError> {
        let value = serde_json::to_value(&record).map_err(|e| ProxyError::Config(e.to_string()))?;
        self.source.client().apply_resource(Kind::WebSession, &value).await?;
        let stored: warp_types::WebSession =
            serde_json::from_value(self.source.client().get_resource(Kind::WebSession, record.name()).await?)
                .map_err(|e| ProxyError::Config(e.to_string()))?;
        self.records.apply(stored.clone()).await;
        Ok(stored)
    }

    /// A fresh one-time code for an existing session, used to carry it to
    /// another hostname.
    pub async fn new_code(&self, token: &str) -> Result<String, ProxyError> {
        let mut record =
            self.fetch(token).await?.ok_or_else(|| ProxyError::Unauthenticated("no such session".into()))?;
        let code = random();
        record.spec.code = Some(code.clone());
        record.spec.code_expires = Some(Utc::now() + code_ttl());
        self.write(record).await?;
        Ok(code)
    }

    /// Exchanges a code for the session, once: the code is cleared as it
    /// is redeemed, so a second redemption finds nothing.
    pub async fn redeem(&self, code: &str) -> Result<Option<std::sync::Arc<WebSession>>, ProxyError> {
        let find = |all: &HashMap<String, warp_types::WebSession>| {
            all.values().find(|r| r.spec.code.as_deref() == Some(code)).cloned()
        };
        let found = match find(&*self.records.all().await?) {
            Some(record) => Some(record),
            None => find(&*self.records.refresh().await?),
        };
        let Some(mut record) = found else { return Ok(None) };
        if record.spec.code_expires.is_none_or(|t| t <= Utc::now()) || record.metadata.is_expired_at(Utc::now()) {
            return Ok(None);
        }
        record.spec.code = None;
        record.spec.code_expires = None;
        // The conditional update is the single-use guarantee: two browsers
        // redeeming at once race on the revision, and one loses.
        let stored = match self.write(record).await {
            Ok(stored) => stored,
            Err(ProxyError::Api(err)) if err.to_string().contains("modified concurrently") => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(Some(self.remember(&stored)?))
    }

    /// The record for `token`, from the cache or, on a miss, the auth service.
    async fn fetch(&self, token: &str) -> Result<Option<warp_types::WebSession>, ProxyError> {
        if token.is_empty() || warp_types::metadata::validate_name(token).is_err() {
            return Ok(None);
        }
        Ok(self.records.get(token).await?.filter(|r| !r.metadata.is_expired_at(Utc::now())))
    }

    pub async fn get(&self, token: &str) -> Result<Option<std::sync::Arc<WebSession>>, ProxyError> {
        let Some(record) = self.fetch(token).await? else {
            self.built.write().expect("session lock").remove(token);
            return Ok(None);
        };
        if let Some(session) = self.built.read().expect("session lock").get(token)
            && session.revision == record.metadata.revision
            && !session.is_expired()
        {
            return Ok(Some(session.clone()));
        }
        Ok(Some(self.remember(&record)?))
    }

    fn remember(&self, record: &warp_types::WebSession) -> Result<std::sync::Arc<WebSession>, ProxyError> {
        let session = std::sync::Arc::new(WebSession::build(record, &self.source)?);
        self.built.write().expect("session lock").insert(session.token.clone(), session.clone());
        Ok(session)
    }

    pub async fn remove(&self, token: &str) {
        self.built.write().expect("session lock").remove(token);
        self.records.forget(token).await;
        if let Err(err) = self.source.client().delete_resource(Kind::WebSession, token).await {
            tracing::debug!(error = %err, "web session already gone");
        }
    }

    /// A change seen on the watch: the stored record is current, anything
    /// built from an older one is dropped.
    pub async fn apply(&self, record: warp_types::WebSession) {
        self.built.write().expect("session lock").remove(record.name());
        self.records.apply(record).await;
    }

    pub async fn forget(&self, token: &str) {
        self.built.write().expect("session lock").remove(token);
        self.records.forget(token).await;
    }

    /// Drops what this proxy built for sessions past their expiry; the
    /// store forgets the records on its own. Returns how many there were.
    pub fn sweep_expired(&self) -> usize {
        let mut built = self.built.write().expect("session lock");
        let before = built.len();
        built.retain(|_, s| !s.is_expired());
        before - built.len()
    }

    /// Ends every browser session of `user`, on every proxy; returns how
    /// many there were.
    pub async fn revoke_user(&self, user: &str) -> usize {
        let Ok(all) = self.records.refresh().await else { return 0 };
        let mut ended = 0;
        for record in all.values().filter(|r| r.spec.user == user) {
            self.remove(record.name()).await;
            ended += 1;
        }
        ended
    }
}

fn code_ttl() -> chrono::TimeDelta {
    chrono::TimeDelta::from_std(CODE_TTL).expect("a short, static ttl")
}

/// 160 bits of randomness as 32 lowercase alphanumerics: a valid resource
/// name and an unguessable token.
fn random() -> String {
    let bytes: [u8; 20] = rand::random();
    base32::encode(base32::Alphabet::Rfc4648Lower { padding: false }, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_valid_resource_names() {
        for _ in 0..50 {
            let token = random();
            assert_eq!(token.len(), 32);
            warp_types::metadata::validate_name(&token).unwrap();
        }
    }
}
