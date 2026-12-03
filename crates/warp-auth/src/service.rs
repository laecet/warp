use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use warp_backend::Backend;
use warp_ca::ssh::{SshCa, UserCertOptions};
use warp_ca::tls::TlsCa;
use warp_ca::{Identity, Key, PublicKey};
use warp_rbac::AccessChecker;
use warp_types::{CaKind, CertAuthority, JoinMethod, Kind, Role, SystemRole, Token, Traits, User};

use crate::audit::{Audit, DEFAULT_RETENTION};
use crate::aws;
use crate::credentials::Credentials;
use crate::store::Store;
use crate::{Error, Result};

/// How long a service certificate lasts before the service must renew it.
pub const HOST_CERT_TTL: Duration = Duration::from_hours(24);
/// How long a certificate for a database user lasts: long enough to start
/// a connection with, which is all it is for.
pub const DB_CLIENT_CERT_TTL: Duration = Duration::from_mins(10);

/// Certificates handed to a user after login.
#[derive(Clone, Debug)]
pub struct UserCerts {
    pub identity: Identity,
    pub tls_cert_der: Vec<u8>,
    /// OpenSSH-encoded certificate, ready for `~/.ssh`. Absent when the
    /// user's roles grant no Unix logins, since an SSH certificate must name
    /// at least one principal.
    pub ssh_cert: Option<String>,
    pub tls_ca_pem: String,
    /// `cert-authority` public key line for `known_hosts`.
    pub ssh_host_ca: String,
}

/// Certificates handed to a service that joined with a token.
#[derive(Clone, Debug)]
pub struct HostCerts {
    pub identity: Identity,
    pub tls_cert_der: Vec<u8>,
    pub ssh_cert: String,
    pub tls_ca_pem: String,
    pub ssh_user_ca: String,
}

/// What a service was granted when it joined, for renewals to honour.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ServiceRecord {
    pub roles: Vec<SystemRole>,
    pub names: Vec<String>,
    pub joined: chrono::DateTime<Utc>,
}

fn challenge_key(challenge: &str) -> Result<warp_backend::Key> {
    warp_backend::Key::new(["iam_challenges", challenge])
        .map_err(|e| Error::Invalid { kind: Kind::Token, reason: e.to_string() })
}

fn service_key(hostname: &str) -> Result<warp_backend::Key> {
    warp_backend::Key::new(["services", hostname])
        .map_err(|e| Error::Invalid { kind: Kind::Server, reason: e.to_string() })
}

/// The auth service: resources, credentials and certificate issuance for one
/// cluster.
#[derive(Debug)]
pub struct AuthService {
    cluster: String,
    store: Store,
    credentials: Credentials,
    audit: Audit,
    recordings: crate::Recordings,
    user_tls: TlsCa,
    user_ssh: SshCa,
    user_key: Key,
    host_tls: TlsCa,
    host_ssh: SshCa,
    db_tls: TlsCa,
    db_client_tls: TlsCa,
    http: reqwest::Client,
    sso_cache: crate::sso::SsoCache,
    webauthn: Option<webauthn_rs::Webauthn>,
    /// Who answers for Kubernetes service account tokens; absent outside a pod.
    kubernetes: Option<Arc<dyn crate::kubernetes::TokenReviewer>>,
    /// Checks service account tokens of other clusters against their issuers.
    issuers: crate::kubernetes::IssuerVerifier,
}

/// Marks tokens written from the configuration, so a later start can
/// remove the ones no longer declared.
const SEEDED_LABEL: &str = "warp.dev/source";

impl AuthService {
    /// Opens the service on `backend`, creating the cluster's certificate
    /// authorities on first use.
    pub async fn open(backend: Arc<dyn Backend>, cluster: &str) -> Result<Self> {
        warp_types::metadata::validate_name(cluster)
            .map_err(|e| Error::Invalid { kind: Kind::CertAuthority, reason: e.to_string() })?;
        let store = Store::new(backend);
        let user_key = load_or_create_ca(&store, CaKind::User, cluster).await?;
        let host_key = load_or_create_ca(&store, CaKind::Host, cluster).await?;
        let db_key = load_or_create_ca(&store, CaKind::Db, cluster).await?;
        let db_client_key = load_or_create_ca(&store, CaKind::DbClient, cluster).await?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| Error::Corrupt(format!("http client: {e}")))?;
        Ok(Self {
            cluster: cluster.to_owned(),
            credentials: Credentials::new(store.clone()),
            audit: Audit::new(store.clone(), DEFAULT_RETENTION),
            recordings: crate::Recordings::new(store.clone(), DEFAULT_RETENTION),
            store,
            user_tls: TlsCa::new(&user_key, cluster, CaKind::User)?,
            user_ssh: SshCa::new(user_key.clone()),
            user_key,
            host_tls: TlsCa::new(&host_key, cluster, CaKind::Host)?,
            host_ssh: SshCa::new(host_key),
            db_tls: TlsCa::new(&db_key, cluster, CaKind::Db)?,
            db_client_tls: TlsCa::new(&db_client_key, cluster, CaKind::DbClient)?,
            issuers: crate::kubernetes::IssuerVerifier::new(http.clone()),
            http,
            sso_cache: crate::sso::SsoCache::default(),
            webauthn: None,
            kubernetes: None,
        })
    }

    /// Lets services join with Kubernetes service account tokens, checked
    /// against `reviewer`: the API server this process runs in, normally.
    #[must_use]
    pub fn with_kubernetes(mut self, reviewer: Arc<dyn crate::kubernetes::TokenReviewer>) -> Self {
        self.kubernetes = Some(reviewer);
        self
    }

    /// Lowers or raises the shortest password users may set.
    #[must_use]
    pub fn with_min_password_length(mut self, chars: usize) -> Self {
        self.credentials = self.credentials.clone().with_min_password_length(chars);
        self
    }

    /// Enables passkeys, bound to the console's origin: the relying party
    /// is its hostname.
    pub fn with_web_url(mut self, url: &str) -> Result<Self> {
        let origin =
            url::Url::parse(url).map_err(|e| Error::Invalid { kind: Kind::User, reason: format!("web url: {e}") })?;
        let rp_id = origin
            .host_str()
            .ok_or_else(|| Error::Invalid { kind: Kind::User, reason: "web url has no host".into() })?
            .to_owned();
        let webauthn = webauthn_rs::WebauthnBuilder::new(&rp_id, &origin)
            .map_err(|e| Error::Webauthn(e.to_string()))?
            .rp_name(&format!("Warp {}", self.cluster))
            .build()
            .map_err(|e| Error::Webauthn(e.to_string()))?;
        self.webauthn = Some(webauthn);
        Ok(self)
    }

    pub fn webauthn(&self) -> Result<&webauthn_rs::Webauthn> {
        self.webauthn.as_ref().ok_or(Error::NotConfigured("passkeys (set the console URL)"))
    }

    pub fn cluster(&self) -> &str {
        &self.cluster
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    pub fn audit(&self) -> &Audit {
        &self.audit
    }

    pub fn recordings(&self) -> &crate::Recordings {
        &self.recordings
    }

    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub(crate) fn sso_cache(&self) -> &crate::sso::SsoCache {
        &self.sso_cache
    }

    pub fn user_ca_tls_pem(&self) -> String {
        self.user_tls.cert_pem()
    }

    pub fn host_ca_tls_pem(&self) -> String {
        self.host_tls.cert_pem()
    }

    pub fn user_ca_ssh(&self) -> String {
        self.user_ssh.to_openssh()
    }

    pub fn host_ca_ssh(&self) -> String {
        self.host_ssh.to_openssh()
    }

    /// The CA database servers' certificates come from; agents trust it.
    pub fn db_ca_tls_pem(&self) -> String {
        self.db_tls.cert_pem()
    }

    /// The CA databases trust for client certificates.
    pub fn db_client_ca_tls_pem(&self) -> String {
        self.db_client_tls.cert_pem()
    }

    /// A certificate for a database server to present, for `names`.
    pub fn issue_db_server_cert(&self, public_key: PublicKey, names: &[String], ttl: Duration) -> Result<Vec<u8>> {
        Ok(self.db_tls.issue_db_server(public_key, names, ttl)?)
    }

    /// A certificate that signs in to a database as `db_user`, good for
    /// starting connections over the next few minutes. Who may ask is the
    /// caller's to check: the agent that announced the database.
    pub fn issue_db_client_cert(&self, public_key: PublicKey, db_user: &str) -> Result<(Vec<u8>, DateTime<Utc>)> {
        if db_user.is_empty() || db_user.len() > 128 || db_user.chars().any(char::is_control) {
            return Err(Error::Invalid { kind: Kind::Database, reason: format!("database user {db_user:?}") });
        }
        let cert = self.db_client_tls.issue_db_client(public_key, db_user, DB_CLIENT_CERT_TTL)?;
        Ok((cert, Utc::now() + chrono::Duration::from_std(DB_CLIENT_CERT_TTL).unwrap_or_default()))
    }

    /// Public key that verifies application tokens, base64.
    pub fn jwt_public_key(&self) -> String {
        self.user_key.public().to_base64()
    }

    /// Signs a token an application behind the proxy can verify with
    /// [`jwt_public_key`](Self::jwt_public_key).
    pub async fn issue_app_token(&self, username: &str, audience: &str, ttl: Duration) -> Result<String> {
        let checker = self.checker_for(username).await?;
        let now = Utc::now();
        let claims = warp_ca::jwt::Claims {
            sub: username.to_owned(),
            iss: self.cluster.clone(),
            aud: audience.to_owned(),
            iat: now,
            exp: now + ttl.min(checker.max_session_ttl()),
            roles: checker.role_names().map(str::to_owned).collect(),
            traits: checker.traits().clone(),
        };
        Ok(warp_ca::jwt::sign(&self.user_key, &claims)?)
    }

    /// Full password (and second factor, if enabled) login. Returns the
    /// access checker for the user, which callers pass to
    /// [`issue_user_certs`](Self::issue_user_certs).
    pub async fn login(
        &self,
        username: &str,
        password: &str,
        factor: crate::SecondFactor<'_>,
    ) -> Result<AccessChecker> {
        self.require_local_user(username).await?;
        self.credentials.check_password(username, password).await?;
        self.credentials.check_mfa(username, factor, self.webauthn.as_ref()).await?;
        self.checker_for(username).await
    }

    /// Login with a passkey and nothing else; see
    /// [`Credentials::passwordless`](crate::Credentials::passwordless).
    pub async fn login_passwordless(
        &self,
        username: &str,
        credential: &webauthn_rs::prelude::PublicKeyCredential,
    ) -> Result<AccessChecker> {
        let webauthn = self.webauthn()?;
        self.require_local_user(username).await?;
        self.credentials.passwordless(webauthn, username, credential).await?;
        self.checker_for(username).await
    }

    /// A user a connector created signs in through it alone: no password,
    /// passkey or code is accepted or set for them, so removing them at the
    /// provider is the whole of removing them. Unknown users pass, so the
    /// credential checks keep answering for them in constant time.
    pub async fn require_local_user(&self, username: &str) -> Result<()> {
        if let Some(user) = self.store.get::<User>(username).await?
            && let Some(connector) = user.metadata.labels.get(crate::sso::SSO_LABEL)
        {
            return Err(Error::SsoUser { user: username.to_owned(), connector: connector.clone() });
        }
        Ok(())
    }

    /// The access checker for a set of role names, as granted to a root
    /// cluster's user by the role map; the roles must exist here.
    pub async fn checker_from_roles(&self, roles: &[String], traits: Traits) -> Result<AccessChecker> {
        let mut held = Vec::with_capacity(roles.len());
        for name in roles {
            held.push(self.store.expect::<Role>(name).await?);
        }
        Ok(AccessChecker::new(held, traits))
    }

    /// Builds the access checker for a user from their stored roles. Fails
    /// closed if a role is missing, since silently dropping one could change
    /// what a deny rule covers.
    pub async fn checker_for(&self, username: &str) -> Result<AccessChecker> {
        let user: User = self.store.expect(username).await?;
        if user.spec.disabled {
            return Err(Error::UserDisabled(username.to_owned()));
        }
        let mut roles = Vec::with_capacity(user.spec.roles.len());
        for name in &user.spec.roles {
            roles.push(self.store.expect::<Role>(name).await?);
        }
        Ok(AccessChecker::new(roles, user.spec.traits))
    }

    /// Issues TLS and SSH certificates for `username` to the holder of
    /// `public_key`, valid for `ttl` or the roles' maximum, whichever is
    /// shorter.
    pub async fn issue_user_certs(&self, username: &str, public_key: PublicKey, ttl: Duration) -> Result<UserCerts> {
        let checker = self.checker_for(username).await?;
        let max = checker.max_session_ttl();
        if ttl > max {
            return Err(Error::TtlTooLong(max));
        }
        let identity = Identity {
            username: username.to_owned(),
            cluster: self.cluster.clone(),
            roles: checker.role_names().map(str::to_owned).collect(),
            traits: checker.traits().clone(),
            expires: Utc::now() + ttl,
        };
        let options =
            UserCertOptions { forward_agent: checker.can_forward_agent(), port_forwarding: checker.can_port_forward() };
        let logins = checker.logins();
        let ssh_cert = if logins.is_empty() {
            None
        } else {
            let cert = self.user_ssh.issue_user(public_key, &identity, &logins, &options)?;
            Some(cert.to_openssh().map_err(|e| warp_ca::Error::Certificate(e.to_string()))?)
        };
        Ok(UserCerts {
            tls_cert_der: self.user_tls.issue_user(public_key, &identity)?,
            ssh_cert,
            tls_ca_pem: self.user_tls.cert_pem(),
            ssh_host_ca: self.host_ssh.to_openssh(),
            identity,
        })
    }

    /// Creates a single-use join token valid for `ttl`. The secret is the
    /// token's name; the returned string is the only copy.
    pub async fn create_token(&self, roles: Vec<SystemRole>, ttl: Duration) -> Result<String> {
        let secret = random_secret();
        let mut token = Token::new(secret.clone(), roles);
        token.metadata.expires = Some(Utc::now() + ttl);
        self.store.create(&token).await?;
        Ok(secret)
    }

    /// Keeps the tokens declared in the configuration in step with the
    /// store: each is upserted, and a token this method wrote earlier that
    /// is no longer declared is deleted. Only `iam` tokens qualify; a
    /// token-method token is a secret spent on use and has no place in a
    /// configuration file.
    pub async fn seed_tokens(&self, declared: Vec<Token>) -> Result<()> {
        let mut names = std::collections::BTreeSet::new();
        for mut token in declared {
            if token.spec.join_method == JoinMethod::Token {
                return Err(Error::Invalid {
                    kind: Kind::Token,
                    reason: format!(
                        "token {:?}: only iam and kubernetes tokens may be declared in the configuration",
                        token.metadata.name
                    ),
                });
            }
            token.spec.validate().map_err(|e| Error::Invalid { kind: Kind::Token, reason: e.to_string() })?;
            token.metadata.labels.insert(SEEDED_LABEL.to_owned(), "config".to_owned());
            token.metadata.expires = None;
            token.metadata.revision = None;
            names.insert(token.metadata.name.clone());
            self.store.upsert(&token).await?;
        }
        for stale in self.store.list::<Token>().await? {
            if stale.metadata.labels.get(SEEDED_LABEL).is_some_and(|v| v == "config")
                && !names.contains(&stale.metadata.name)
            {
                self.store.delete(Kind::Token, &stale.metadata.name).await?;
            }
        }
        Ok(())
    }

    /// Spends a token that must grant `role`, for joins that issue no
    /// certificate.
    pub async fn consume_token(&self, token_secret: &str, role: SystemRole) -> Result<()> {
        let token: Token = self.store.get(token_secret).await?.ok_or(Error::InvalidToken)?;
        // An iam token's name is public; only register_iam may use it.
        if token.spec.join_method != JoinMethod::Token {
            return Err(Error::InvalidToken);
        }
        if !token.spec.roles.contains(&role) {
            return Err(Error::TokenRoleNotGranted(role.as_str().to_owned()));
        }
        self.store.delete(Kind::Token, token_secret).await.map_err(|_| Error::InvalidToken)
    }

    /// Joins a service to the cluster: the token must grant every role in
    /// `roles`, and the service receives host certificates for `hostname`
    /// and `names`.
    pub async fn register(
        &self,
        token_secret: &str,
        roles: &[SystemRole],
        hostname: &str,
        names: &[String],
        public_key: PublicKey,
    ) -> Result<HostCerts> {
        if roles.is_empty() {
            return Err(Error::Invalid { kind: Kind::Token, reason: "at least one role is required".into() });
        }
        let token: Token = self.store.get(token_secret).await?.ok_or(Error::InvalidToken)?;
        // An iam token's name is public; only register_iam may use it.
        if token.spec.join_method != JoinMethod::Token {
            return Err(Error::InvalidToken);
        }
        if let Some(missing) = roles.iter().find(|r| !token.spec.roles.contains(r)) {
            return Err(Error::TokenRoleNotGranted(missing.as_str().to_owned()));
        }
        self.store.delete(Kind::Token, token_secret).await.map_err(|_| Error::InvalidToken)?;
        let certs = self.issue_host_certs(roles, hostname, names, public_key)?;
        let record = ServiceRecord { roles: roles.to_vec(), names: names.to_vec(), joined: Utc::now() };
        self.store.backend().put(service_key(hostname)?, serde_json::to_vec(&record)?, None).await?;
        Ok(certs)
    }

    /// A one-time challenge for an `iam` join, valid for five minutes.
    pub async fn iam_challenge(&self) -> Result<String> {
        let challenge = random_secret();
        let expires = Utc::now() + chrono::Duration::minutes(5);
        self.store.backend().create(challenge_key(&challenge)?, Vec::new(), Some(expires)).await?;
        Ok(challenge)
    }

    /// Joins a service that proved its AWS identity. `request` must be
    /// `sts:GetCallerIdentity` signed over a challenge from
    /// [`Self::iam_challenge`]; STS's answer must match one of the token's
    /// rules. The token is a rule, not a secret, so it is not spent.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_iam(
        &self,
        token_name: &str,
        challenge: &str,
        request: &aws::SignedStsRequest,
        roles: &[SystemRole],
        hostname: &str,
        names: &[String],
        public_key: PublicKey,
    ) -> Result<(HostCerts, aws::AwsIdentity)> {
        if roles.is_empty() {
            return Err(Error::Invalid { kind: Kind::Token, reason: "at least one role is required".into() });
        }
        let token: Token = self.store.get(token_name).await?.ok_or(Error::InvalidToken)?;
        if token.spec.join_method != JoinMethod::Iam {
            return Err(Error::InvalidToken);
        }
        if let Some(missing) = roles.iter().find(|r| !token.spec.roles.contains(r)) {
            return Err(Error::TokenRoleNotGranted(missing.as_str().to_owned()));
        }
        // Spent before STS is asked: one challenge, one attempt.
        let key = challenge_key(challenge)?;
        if self.store.backend().get(&key).await?.is_none() {
            return Err(Error::IamJoin("unknown or expired challenge".into()));
        }
        self.store.backend().delete(&key).await?;
        aws::check(request, challenge).map_err(|e| Error::IamJoin(e.to_string()))?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| Error::IamJoin(e.to_string()))?;
        let identity = aws::identify(&http, request).await.map_err(|e| Error::IamJoin(e.to_string()))?;
        if !token.spec.allow.iter().any(|rule| rule.matches(&identity.account, &identity.arn)) {
            return Err(Error::IamJoin(format!(
                "{} (account {}) is not allowed by token {token_name:?}",
                identity.arn, identity.account
            )));
        }
        let certs = self.issue_host_certs(roles, hostname, names, public_key)?;
        let record = ServiceRecord { roles: roles.to_vec(), names: names.to_vec(), joined: Utc::now() };
        self.store.backend().put(service_key(hostname)?, serde_json::to_vec(&record)?, None).await?;
        Ok((certs, identity))
    }

    /// Joins a service that proved its Kubernetes identity: `sa_token` is
    /// the token projected into its pod for this cluster as audience. The
    /// API server this process runs in says which service account it
    /// belongs to, or, when the token names an issuer, the token's signature
    /// is checked against that issuer's keys. Like an `iam` token, a
    /// `kubernetes` token is a rule and is not spent.
    pub async fn register_kubernetes(
        &self,
        token_name: &str,
        sa_token: &str,
        roles: &[SystemRole],
        hostname: &str,
        names: &[String],
        public_key: PublicKey,
    ) -> Result<(HostCerts, crate::kubernetes::ServiceAccount)> {
        if roles.is_empty() {
            return Err(Error::Invalid { kind: Kind::Token, reason: "at least one role is required".into() });
        }
        let token: Token = self.store.get(token_name).await?.ok_or(Error::InvalidToken)?;
        if token.spec.join_method != JoinMethod::Kubernetes {
            return Err(Error::InvalidToken);
        }
        if let Some(missing) = roles.iter().find(|r| !token.spec.roles.contains(r)) {
            return Err(Error::TokenRoleNotGranted(missing.as_str().to_owned()));
        }
        let account = if let Some(issuer) = token.spec.kubernetes_issuer.as_deref() {
            self.issuers.verify(sa_token, issuer, &self.cluster).await
        } else {
            let reviewer = self
                .kubernetes
                .as_ref()
                .ok_or_else(|| Error::KubernetesJoin("this auth service does not run in Kubernetes".into()))?;
            reviewer.review(sa_token, &self.cluster).await
        }
        .map_err(|e| Error::KubernetesJoin(e.to_string()))?;
        if !token.spec.allow.iter().any(|rule| rule.matches_service_account(&account.namespace, &account.name)) {
            return Err(Error::KubernetesJoin(format!(
                "service account {}:{} is not allowed by token {token_name:?}",
                account.namespace, account.name
            )));
        }
        let certs = self.issue_host_certs(roles, hostname, names, public_key)?;
        let record = ServiceRecord { roles: roles.to_vec(), names: names.to_vec(), joined: Utc::now() };
        self.store.backend().put(service_key(hostname)?, serde_json::to_vec(&record)?, None).await?;
        Ok((certs, account))
    }

    /// Renews a joined service's certificates. The roles are the ones
    /// granted at join; each name was granted at the last join under
    /// `hostname` or is in `held`, the names of the certificate renewing.
    /// So a compromised service cannot grow into other hostnames, and
    /// replicas sharing a hostname each keep their own names, though only
    /// the last to join is in the record.
    pub async fn renew(
        &self,
        hostname: &str,
        roles: &[SystemRole],
        names: &[String],
        held: &[String],
        public_key: PublicKey,
    ) -> Result<HostCerts> {
        let Some(item) = self.store.backend().get(&service_key(hostname)?).await? else {
            return Err(Error::Denied(warp_rbac::Denied(format!("{hostname} is not a joined service; join again"))));
        };
        let record: ServiceRecord = serde_json::from_slice(&item.value)?;
        if roles.iter().any(|r| !record.roles.contains(r)) {
            return Err(Error::Denied(warp_rbac::Denied(format!(
                "{hostname} may not renew with roles it did not join with"
            ))));
        }
        if let Some(extra) = names.iter().find(|n| !record.names.contains(n) && !held.contains(n)) {
            return Err(Error::Denied(warp_rbac::Denied(format!("{hostname} was not joined with the name {extra:?}"))));
        }
        self.issue_host_certs(roles, hostname, names, public_key)
    }

    /// Renews host certificates for a service that already holds valid ones.
    pub fn issue_host_certs(
        &self,
        roles: &[SystemRole],
        hostname: &str,
        names: &[String],
        public_key: PublicKey,
    ) -> Result<HostCerts> {
        let identity = Identity {
            username: hostname.to_owned(),
            cluster: self.cluster.clone(),
            roles: roles.iter().map(|r| r.as_str().to_owned()).collect(),
            traits: Traits::new(),
            expires: Utc::now() + HOST_CERT_TTL,
        };
        let ssh_cert = self.host_ssh.issue_host(public_key, hostname, names, identity.expires)?;
        Ok(HostCerts {
            tls_cert_der: self.host_tls.issue_host_with(public_key, hostname, names, HOST_CERT_TTL, Some(&identity))?,
            ssh_cert: ssh_cert.to_openssh().map_err(|e| warp_ca::Error::Certificate(e.to_string()))?,
            tls_ca_pem: self.host_tls.cert_pem(),
            ssh_user_ca: self.user_ssh.to_openssh(),
            identity,
        })
    }
}

async fn load_or_create_ca(store: &Store, kind: CaKind, cluster: &str) -> Result<Key> {
    let name = CertAuthority::name_for(kind, cluster);
    if let Some(ca) = store.get::<CertAuthority>(&name).await? {
        return Ok(Key::from_key_pair(&ca.spec.active)?);
    }
    let key = Key::generate();
    let ca = CertAuthority::new(kind, cluster, key.to_key_pair());
    match store.create(&ca).await {
        Ok(_) => Ok(key),
        Err(Error::AlreadyExists { .. }) => {
            let ca: CertAuthority = store.expect(&name).await?;
            Ok(Key::from_key_pair(&ca.spec.active)?)
        }
        Err(e) => Err(e),
    }
}

/// 160 bits of randomness as 32 lowercase alphanumerics, so the secret is
/// always a valid resource name.
fn random_secret() -> String {
    let bytes: [u8; 20] = rand::random();
    base32::encode(base32::Alphabet::Rfc4648Lower { padding: false }, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_backend::memory::Memory;
    use warp_types::{LabelSelector, RoleConditions, RoleSpec, TokenRule};

    async fn service() -> AuthService {
        AuthService::open(Arc::new(Memory::new()), "main").await.unwrap()
    }

    fn declared_token(name: &str, role: SystemRole) -> Token {
        let mut token = Token::new(name, [role]);
        token.spec.join_method = JoinMethod::Iam;
        token.spec.allow = vec![TokenRule { aws_account: "123456789012".into(), ..TokenRule::default() }];
        token
    }

    #[tokio::test]
    async fn seeded_tokens_follow_the_configuration() {
        let service = service().await;
        let by_hand = service.create_token(vec![SystemRole::Kube], Duration::from_secs(60)).await.unwrap();
        service
            .seed_tokens(vec![
                declared_token("aws-agents", SystemRole::Kube),
                declared_token("aws-operator", SystemRole::Operator),
            ])
            .await
            .unwrap();
        let mut again = declared_token("aws-operator", SystemRole::Operator);
        again.spec.roles.push(SystemRole::Kube);
        service.seed_tokens(vec![again]).await.unwrap();
        let tokens: Vec<Token> = service.store().list().await.unwrap();
        let mut names: Vec<&str> = tokens.iter().map(|t| t.metadata.name.as_str()).collect();
        names.sort_unstable();
        let mut expected = [by_hand.as_str(), "aws-operator"];
        expected.sort_unstable();
        assert_eq!(names, expected, "declared tokens come and go with the configuration; hand-made ones stay");
        let operator = tokens.iter().find(|t| t.metadata.name == "aws-operator").unwrap();
        assert_eq!(operator.spec.roles, [SystemRole::Operator, SystemRole::Kube]);
        assert!(operator.metadata.expires.is_none());
        assert!(service.seed_tokens(vec![Token::new("secret", [SystemRole::Kube])]).await.is_err());
        let mut k8s = Token::new("proxies", [SystemRole::Proxy]);
        k8s.spec.join_method = JoinMethod::Kubernetes;
        k8s.spec.allow =
            vec![warp_types::TokenRule { namespace: Some("warp".into()), ..warp_types::TokenRule::default() }];
        service.seed_tokens(vec![k8s]).await.unwrap();
        assert!(service.store().get::<Token>("proxies").await.unwrap().is_some(), "kubernetes tokens are declared too");
    }

    fn dev_role() -> Role {
        let mut role = Role::new(
            "dev",
            RoleSpec {
                allow: RoleConditions {
                    logins: vec!["{{trait.logins}}".into()],
                    server_labels: LabelSelector::any(),
                    ..RoleConditions::default()
                },
                ..RoleSpec::default()
            },
        );
        role.spec.options.max_session_ttl = Duration::from_hours(8);
        role.spec.options.forward_agent = true;
        role
    }

    async fn alice(service: &AuthService) {
        service.store().create(&dev_role()).await.unwrap();
        let user = User::new("alice", ["dev"])
            .with_traits(Traits::from([("logins".to_string(), vec!["alice".to_string(), "root".to_string()])]));
        service.store().create(&user).await.unwrap();
        service.credentials().set_password("alice", "hunter2hunter2").await.unwrap();
    }

    #[tokio::test]
    async fn bootstraps_once_and_reuses_the_same_authorities() {
        let backend: Arc<dyn Backend> = Arc::new(Memory::new());
        let first = AuthService::open(backend.clone(), "main").await.unwrap();
        let second = AuthService::open(backend, "main").await.unwrap();
        assert_eq!(first.user_ca_ssh(), second.user_ca_ssh());
        assert_eq!(first.host_ca_ssh(), second.host_ca_ssh());
        assert_ne!(first.user_ca_ssh(), first.host_ca_ssh());
        assert_eq!(first.store().list::<CertAuthority>().await.unwrap().len(), 4);
        assert_eq!(first.db_client_ca_tls_pem(), second.db_client_ca_tls_pem());
        assert_ne!(first.db_ca_tls_pem(), first.db_client_ca_tls_pem());
        assert!(AuthService::open(Arc::new(Memory::new()), "bad name").await.is_err());
    }

    #[tokio::test]
    async fn login_then_certificates() {
        let service = service().await;
        alice(&service).await;

        assert!(matches!(
            service.login("alice", "wrong", crate::SecondFactor::default()).await,
            Err(Error::InvalidCredentials)
        ));
        assert!(matches!(
            service.login("nobody", "hunter2hunter2", crate::SecondFactor::default()).await,
            Err(Error::InvalidCredentials)
        ));
        let checker = service.login("alice", "hunter2hunter2", crate::SecondFactor::default()).await.unwrap();
        assert_eq!(checker.logins(), ["alice", "root"]);

        let key = Key::generate();
        let certs = service.issue_user_certs("alice", key.public(), Duration::from_hours(1)).await.unwrap();
        assert_eq!(certs.identity.username, "alice");
        assert_eq!(certs.identity.roles, ["dev"]);

        let got = warp_ca::tls::verify_user(&certs.tls_cert_der, &[service.user_tls.cert_der()], Utc::now()).unwrap();
        assert_eq!(got, certs.identity);
        let ssh = ssh_key::Certificate::from_openssh(certs.ssh_cert.as_deref().unwrap()).unwrap();
        assert_eq!(ssh.valid_principals(), ["alice", "root"]);
        assert!(ssh.extensions().contains_key("permit-agent-forwarding"));
        warp_ca::ssh::verify_user(&ssh, &[service.user_ssh.public_key()], Utc::now()).unwrap();
        assert_eq!(certs.ssh_host_ca, service.host_ca_ssh());

        assert!(matches!(
            service.issue_user_certs("alice", key.public(), Duration::from_hours(9)).await,
            Err(Error::TtlTooLong(_))
        ));
    }

    #[tokio::test]
    async fn users_without_logins_get_tls_but_no_ssh_certificate() {
        let service = service().await;
        service.store().create(&Role::new("viewer", RoleSpec::default())).await.unwrap();
        service.store().create(&User::new("carol", ["viewer"])).await.unwrap();
        let certs = service.issue_user_certs("carol", Key::generate().public(), Duration::from_hours(1)).await.unwrap();
        assert!(certs.ssh_cert.is_none());
        warp_ca::tls::verify_user(&certs.tls_cert_der, &[service.user_tls.cert_der()], Utc::now()).unwrap();
    }

    #[tokio::test]
    async fn disabled_users_and_missing_roles_fail_closed() {
        let service = service().await;
        alice(&service).await;
        let mut user: User = service.store().expect("alice").await.unwrap();
        user.spec.roles.push("ghost".into());
        service.store().update(&user).await.unwrap();
        assert!(matches!(service.checker_for("alice").await, Err(Error::NotFound { kind: Kind::Role, .. })));

        let mut user: User = service.store().expect("alice").await.unwrap();
        user.spec.roles = vec!["dev".into()];
        user.spec.disabled = true;
        service.store().update(&user).await.unwrap();
        assert!(matches!(
            service.login("alice", "hunter2hunter2", crate::SecondFactor::default()).await,
            Err(Error::UserDisabled(_))
        ));
    }

    #[tokio::test]
    async fn mfa_gates_login_once_confirmed() {
        let service = service().await;
        alice(&service).await;
        let uri = service.credentials().enrol_totp("alice", "warp").await.unwrap();
        let secret_b32 = uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
        let secret = crate::totp::secret_from_base32(secret_b32).unwrap();
        let code = |ahead: u64| crate::totp::code_at(&secret, u64::try_from(Utc::now().timestamp()).unwrap() + ahead);
        service.credentials().confirm_totp("alice", &code(0)).await.unwrap();
        assert!(matches!(
            service.login("alice", "hunter2hunter2", crate::SecondFactor::default()).await,
            Err(Error::MfaRequired)
        ));
        assert!(
            service
                .login("alice", "hunter2hunter2", crate::SecondFactor { code: Some(&code(0)), webauthn: None })
                .await
                .is_err(),
            "a code is accepted once"
        );
        service
            .login("alice", "hunter2hunter2", crate::SecondFactor { code: Some(&code(30)), webauthn: None })
            .await
            .unwrap();
    }

    #[test]
    fn token_secrets_are_valid_names() {
        for _ in 0..200 {
            let secret = random_secret();
            assert_eq!(secret.len(), 32);
            warp_types::metadata::validate_name(&secret).unwrap();
        }
    }

    #[tokio::test]
    async fn tokens_join_services_exactly_once() {
        let service = service().await;
        let secret =
            service.create_token(vec![SystemRole::Server, SystemRole::Kube], Duration::from_hours(1)).await.unwrap();
        let key = Key::generate();
        assert!(matches!(
            service.register(&secret, &[SystemRole::Server, SystemRole::Proxy], "node1", &[], key.public()).await,
            Err(Error::TokenRoleNotGranted(_))
        ));
        let certs = service
            .register(&secret, &[SystemRole::Server, SystemRole::Kube], "node1", &["10.0.0.9".into()], key.public())
            .await
            .unwrap();
        assert_eq!(certs.identity.username, "node1");
        assert_eq!(certs.identity.roles, ["server", "kube"]);
        let ssh = ssh_key::Certificate::from_openssh(&certs.ssh_cert).unwrap();
        assert_eq!(ssh.valid_principals(), ["node1", "10.0.0.9"]);
        assert_eq!(certs.ssh_user_ca, service.user_ca_ssh());
        let identity =
            warp_ca::tls::verify_user(&certs.tls_cert_der, &[service.host_tls.cert_der()], Utc::now()).unwrap();
        assert_eq!(identity.roles, ["server", "kube"]);

        assert!(matches!(
            service.register(&secret, &[SystemRole::Server], "node2", &[], key.public()).await,
            Err(Error::InvalidToken)
        ));
        assert!(matches!(
            service.register("made-up", &[SystemRole::Server], "node2", &[], key.public()).await,
            Err(Error::InvalidToken)
        ));
    }

    async fn iam_token(service: &AuthService) {
        let mut token = Token::new("kube-agents", [SystemRole::Kube]);
        token.spec.join_method = JoinMethod::Iam;
        token.spec.allow = vec![warp_types::TokenRule { aws_account: "123456789012".into(), ..TokenRule::default() }];
        service.store.create(&token).await.unwrap();
    }

    #[tokio::test]
    async fn iam_tokens_are_not_secrets() {
        let service = service().await;
        iam_token(&service).await;
        let key = Key::generate();
        assert!(matches!(
            service.register("kube-agents", &[SystemRole::Kube], "agent", &[], key.public()).await,
            Err(Error::InvalidToken)
        ));
        assert!(matches!(service.consume_token("kube-agents", SystemRole::Kube).await, Err(Error::InvalidToken)));
    }

    #[tokio::test]
    async fn iam_challenges_are_single_use_and_checked_before_sts() {
        let service = service().await;
        iam_token(&service).await;
        let key = Key::generate();
        let credentials = aws::Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "secret".into(),
            session_token: None,
        };
        let challenge = service.iam_challenge().await.unwrap();
        // Signed over another challenge: refused without calling STS, and spent.
        let wrong = aws::sign_get_caller_identity(&credentials, "sts.amazonaws.com", "other", Utc::now());
        let refused = service
            .register_iam("kube-agents", &challenge, &wrong, &[SystemRole::Kube], "agent", &[], key.public())
            .await;
        assert!(matches!(refused, Err(Error::IamJoin(ref m)) if m.contains("challenge does not match")), "{refused:?}");
        let right = aws::sign_get_caller_identity(&credentials, "sts.amazonaws.com", &challenge, Utc::now());
        let again = service
            .register_iam("kube-agents", &challenge, &right, &[SystemRole::Kube], "agent", &[], key.public())
            .await;
        assert!(matches!(again, Err(Error::IamJoin(ref m)) if m.contains("unknown or expired")), "{again:?}");
        let fresh = service.iam_challenge().await.unwrap();
        let signed = aws::sign_get_caller_identity(&credentials, "sts.amazonaws.com", &fresh, Utc::now());
        assert!(matches!(
            service
                .register_iam("kube-agents", &fresh, &signed, &[SystemRole::Proxy], "agent", &[], key.public())
                .await,
            Err(Error::TokenRoleNotGranted(_))
        ));
    }

    #[derive(Debug)]
    struct FakeReviewer(&'static str);

    #[async_trait::async_trait]
    impl crate::kubernetes::TokenReviewer for FakeReviewer {
        async fn review(
            &self,
            token: &str,
            audience: &str,
        ) -> std::result::Result<crate::kubernetes::ServiceAccount, crate::kubernetes::KubernetesError> {
            assert_eq!(audience, "main");
            match token {
                "proxy-token" => {
                    Ok(crate::kubernetes::ServiceAccount { namespace: "warp".into(), name: self.0.into() })
                }
                _ => Err(crate::kubernetes::KubernetesError::Refused("unknown token".into())),
            }
        }
    }

    #[tokio::test]
    async fn kubernetes_joins_match_the_service_account() {
        let service = service().await.with_kubernetes(Arc::new(FakeReviewer("warp-hub")));
        let mut token = Token::new("proxies", [SystemRole::Proxy]);
        token.spec.join_method = JoinMethod::Kubernetes;
        token.spec.allow = vec![warp_types::TokenRule {
            namespace: Some("warp".into()),
            service_account: Some("warp-*".into()),
            ..warp_types::TokenRule::default()
        }];
        service.store().upsert(&token).await.unwrap();
        let key = Key::generate();
        let (certs, account) = service
            .register_kubernetes("proxies", "proxy-token", &[SystemRole::Proxy], "hub-0", &[], key.public())
            .await
            .unwrap();
        assert_eq!(account.name, "warp-hub");
        assert!(certs.identity.roles.contains(&"proxy".to_string()));
        assert!(service.store().get::<Token>("proxies").await.unwrap().is_some(), "rule tokens are not spent");

        let bad = service
            .register_kubernetes("proxies", "someone-else", &[SystemRole::Proxy], "hub-1", &[], key.public())
            .await;
        assert!(matches!(bad, Err(Error::KubernetesJoin(_))));
        let wrong_role = service
            .register_kubernetes("proxies", "proxy-token", &[SystemRole::Kube], "hub-1", &[], key.public())
            .await;
        assert!(matches!(wrong_role, Err(Error::TokenRoleNotGranted(_))));
        let secret_token =
            service.register_kubernetes("nope", "proxy-token", &[SystemRole::Proxy], "hub-1", &[], key.public()).await;
        assert!(matches!(secret_token, Err(Error::InvalidToken)));

        let stranger = service.with_kubernetes(Arc::new(FakeReviewer("intruder")));
        let denied = stranger
            .register_kubernetes("proxies", "proxy-token", &[SystemRole::Proxy], "hub-2", &[], key.public())
            .await;
        assert!(denied.unwrap_err().to_string().contains("not allowed"), "intruder matches no rule");

        let outside = service_outside_kubernetes().await;
        outside.store().upsert(&token).await.unwrap();
        assert!(matches!(
            outside.register_kubernetes("proxies", "proxy-token", &[SystemRole::Proxy], "h", &[], key.public()).await,
            Err(Error::KubernetesJoin(_))
        ));
    }

    #[tokio::test]
    async fn kubernetes_joins_from_another_cluster_are_checked_against_its_issuer() {
        use crate::kubernetes::tests::issuer::{claims, signer, token};
        const ISSUER: &str = "https://oidc.example.com/tenant/aks/";
        let service = service_outside_kubernetes().await;
        let mut agents = Token::new("aks-agents", [SystemRole::Kube, SystemRole::App]);
        agents.spec.join_method = JoinMethod::Kubernetes;
        agents.spec.kubernetes_issuer = Some(ISSUER.into());
        agents.spec.allow = vec![warp_types::TokenRule {
            namespace: Some("warp".into()),
            service_account: Some("warp-agent".into()),
            ..warp_types::TokenRule::default()
        }];
        service.store().upsert(&agents).await.unwrap();
        let aks = signer(7, "aks-1");
        service.issuers.seed(ISSUER, jsonwebtoken::jwk::JwkSet { keys: vec![aks.jwk.clone()] });
        let key = Key::generate();
        let cluster = service.cluster.clone();

        let sa = token(&aks, &claims(ISSUER, &cluster, "system:serviceaccount:warp:warp-agent", 600));
        let (_, account) = service
            .register_kubernetes("aks-agents", &sa, &[SystemRole::Kube], "aks-dev", &[], key.public())
            .await
            .unwrap();
        assert_eq!(account.name, "warp-agent");

        let other_sa = token(&aks, &claims(ISSUER, &cluster, "system:serviceaccount:default:intruder", 600));
        let denied = service
            .register_kubernetes("aks-agents", &other_sa, &[SystemRole::Kube], "aks-dev", &[], key.public())
            .await;
        assert!(denied.unwrap_err().to_string().contains("not allowed"));

        let forged =
            token(&signer(8, "aks-1"), &claims(ISSUER, &cluster, "system:serviceaccount:warp:warp-agent", 600));
        let forged =
            service.register_kubernetes("aks-agents", &forged, &[SystemRole::Kube], "aks-dev", &[], key.public()).await;
        assert!(matches!(forged, Err(Error::KubernetesJoin(_))));
    }

    async fn service_outside_kubernetes() -> AuthService {
        service().await
    }
}
