use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, CONNECTION, UPGRADE};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::{Json, Router};
use chrono::Utc;
use hyper_util::rt::TokioIo;
use warp_api::tls::PeerCerts;
use warp_api::{Client, DB_NAME_HEADER, DB_UPGRADE, DB_USER_HEADER, WatchEvent, WebSessionResponse};
use warp_ca::Identity;
use warp_types::{
    App, Database, Event, Kind, KubeCluster, Proxy as ProxyRecord, RemoteCluster, RemoteRole, Server, Session,
    SessionKind, SessionSpec, SystemRole, Tunnel, User, map_roles,
};

use crate::active::ActiveSessions;
use crate::apps::{AppCaller, JWT_HEADER, ROLES_HEADER, USER_HEADER};
use crate::cache::{ResourceCache, RoleCache};
use crate::identity::Renewable;
use crate::peer::{PEER_PATH, PeerInfo};
use crate::sessions::Sessions;
use crate::tunnel::{
    HELD_HEADER, PROXIES_HEADER, PROXY_HEADER, TARGET_HEADER, TARGETS_HEADER, Tunnels, UPGRADE_PROTOCOL, split_list,
};
use crate::{ProxyError, ServiceIdentity};

const CACHE_TTL: Duration = Duration::from_secs(10);
/// How often live sessions are checked against locked users and killed
/// session resources.
pub const REAP_INTERVAL: Duration = Duration::from_secs(5);

/// Value of the `Upgrade` header that turns a request into an SSH stream.
pub const SSH_UPGRADE: &str = "warp-ssh";
/// Unix login the SSH client wants.
pub const SSH_LOGIN_HEADER: &str = "warp-login";

/// Where the browser-facing listener is reachable.
#[derive(Clone, Debug)]
pub struct WebInfo {
    /// Origin, e.g. `https://apps.example:3443`.
    pub url: String,
    /// Hostname apps default under, e.g. `apps.example`.
    pub domain: String,
}

#[derive(Debug)]
pub struct ProxyState {
    pub renewable: Arc<Renewable>,
    pub roles: RoleCache,
    pub clusters: ResourceCache<KubeCluster>,
    pub apps: ResourceCache<App>,
    pub databases: ResourceCache<Database>,
    pub servers: ResourceCache<Server>,
    pub users: ResourceCache<User>,
    /// Clusters trust connects us to; see `warp_api::trust`.
    pub remotes: ResourceCache<RemoteCluster>,
    pub active: ActiveSessions,
    pub tunnels: Arc<Tunnels>,
    pub sessions: Sessions,
    /// How siblings reach this proxy; absent when it runs alone.
    pub peer: Option<PeerInfo>,
    /// Which proxy holds each agent's tunnel, and the proxies themselves.
    pub tunnel_records: ResourceCache<Tunnel>,
    pub proxies: ResourceCache<ProxyRecord>,
    pub web: Option<WebInfo>,
    pub web_domain: Option<String>,
    /// Where clients are told to connect: `wsh`, `kubectl` and agents.
    pub public_url: String,
    /// The `wsh` builds the console offers; see `downloads`.
    pub downloads: PathBuf,
}

impl ProxyState {
    pub fn new(renewable: Arc<Renewable>, web: Option<WebInfo>, public_url: &str) -> Self {
        Self {
            public_url: public_url.trim_end_matches('/').to_owned(),
            downloads: PathBuf::from(crate::downloads::DEFAULT_DIR),
            roles: RoleCache::new(renewable.clone(), CACHE_TTL),
            clusters: ResourceCache::new(renewable.clone(), CACHE_TTL),
            apps: ResourceCache::new(renewable.clone(), CACHE_TTL),
            databases: ResourceCache::new(renewable.clone(), CACHE_TTL),
            servers: ResourceCache::new(renewable.clone(), CACHE_TTL),
            users: ResourceCache::new(renewable.clone(), CACHE_TTL),
            remotes: ResourceCache::new(renewable.clone(), CACHE_TTL),
            active: ActiveSessions::default(),
            tunnels: Arc::new(Tunnels::default()),
            sessions: Sessions::new(renewable.clone(), CACHE_TTL),
            peer: None,
            tunnel_records: ResourceCache::new(renewable.clone(), CACHE_TTL),
            proxies: ResourceCache::new(renewable.clone(), CACHE_TTL),
            renewable,
            web_domain: web.as_ref().map(|w| w.domain.clone()),
            web,
        }
    }

    /// Makes this proxy one of several: it announces itself under `peer`
    /// and forwards to siblings for the tunnels it does not hold.
    #[must_use]
    pub fn with_peer(mut self, peer: PeerInfo) -> Self {
        self.peer = Some(peer);
        self
    }

    #[must_use]
    pub fn with_downloads(mut self, dir: impl Into<PathBuf>) -> Self {
        self.downloads = dir.into();
        self
    }

    pub fn identity(&self) -> Arc<ServiceIdentity> {
        self.renewable.identity()
    }

    pub fn client(&self) -> Client {
        self.renewable.client()
    }

    pub fn tls(&self) -> Arc<rustls::ServerConfig> {
        self.renewable.tls()
    }

    pub async fn kube_cluster(&self, name: &str) -> Result<Option<KubeCluster>, ProxyError> {
        self.clusters.get(name).await
    }

    pub async fn app(&self, name: &str) -> Result<Option<App>, ProxyError> {
        self.apps.get(name).await
    }

    /// Where browsers reach an app: its own public address, or
    /// `<name>.<console host>` when the agent announced none.
    pub fn app_public_addr(&self, app: &App) -> Option<String> {
        app.spec.public_addr.clone().or_else(|| {
            let authority = self.web.as_ref()?.url.trim_start_matches("https://").split('/').next()?.to_owned();
            Some(format!("{}.{authority}", app.metadata.name))
        })
    }

    pub async fn app_by_host(&self, host: &str) -> Result<Option<App>, ProxyError> {
        let matches = |addr: Option<String>| addr.is_some_and(|a| a.split(':').next() == Some(host));
        Ok(self.apps.all().await?.values().find(|a| matches(self.app_public_addr(a))).cloned())
    }

    /// The person behind a request: a valid user certificate whose user
    /// still exists and is not locked, or a trusted root's user with their
    /// roles mapped onto ours.
    ///
    /// The request is read before the future is built, so the future does
    /// not borrow it: request bodies are not `Sync`.
    pub fn user(&self, req: &Request) -> impl Future<Output = Result<Identity, ProxyError>> + Send + '_ {
        let leaf = peer_leaf(req);
        async move {
            let leaf = leaf?;
            if let Ok(identity) = warp_ca::tls::verify_user(&leaf, &[&self.identity().user_ca_der()], Utc::now()) {
                self.user_status(&identity.username).await?;
                return Ok(identity);
            }
            if let Some(identity) = self.remote_user(&leaf).await? {
                return Ok(identity);
            }
            Err(ProxyError::Unauthenticated(
                "certificate not issued by this cluster's user CA or a trusted root's".into(),
            ))
        }
    }

    /// A root cluster's user, named `user@root` here, with the roles the
    /// role map grants. Their user record lives at home, so there is no
    /// lock to check here; the root's proxy enforces that.
    async fn remote_user(&self, leaf: &[u8]) -> Result<Option<Identity>, ProxyError> {
        let remotes = self.remotes.all().await?;
        for root in remotes.values().filter(|c| c.spec.role == RemoteRole::Root) {
            let Some(ca) = &root.spec.user_ca_pem else { continue };
            if let Ok(mut identity) = warp_ca::tls::verify_user(leaf, &[&warp_api::pem_to_der(ca)], Utc::now())
                && identity.cluster == root.metadata.name
            {
                identity.roles = map_roles(&root.spec.role_map, &identity.roles);
                identity.username = format!("{}@{}", identity.username, root.metadata.name);
                return Ok(Some(identity));
            }
        }
        Ok(None)
    }

    /// The CAs of trusted clusters the listener must accept: roots' user CAs
    /// for their people, leaves' host CAs for their proxies' tunnels.
    pub async fn apply_remote_cas(&self) -> Result<(), ProxyError> {
        let remotes = self.remotes.refresh().await?;
        let mut cas: Vec<String> = remotes
            .values()
            .filter_map(|c| match c.spec.role {
                RemoteRole::Root => c.spec.user_ca_pem.clone(),
                RemoteRole::Leaf => Some(c.spec.host_ca_pem.clone()),
            })
            .collect();
        cas.sort();
        self.renewable.set_extra_client_cas(cas)
    }

    /// Certificates outlive a lock or deletion; this is what revokes them.
    pub async fn user_status(&self, username: &str) -> Result<(), ProxyError> {
        match self.users.get(username).await? {
            None => Err(ProxyError::Unauthenticated(format!("user {username} no longer exists"))),
            Some(user) if user.spec.disabled => Err(warp_rbac::Denied(format!("user {username} is locked")).into()),
            Some(_) => Ok(()),
        }
    }

    /// Reports to the audit log without holding up the request.
    pub fn audit(&self, event: Event) {
        let client = self.client();
        tokio::spawn(async move {
            if let Err(err) = client.record_event(&event).await {
                tracing::warn!(error = %err, event = %event.spec.event_type, "could not record audit event");
            }
        });
    }

    /// Follows user and session changes as they happen, so a lock or a kill
    /// takes effect at once rather than at the next check. Reconnects when
    /// the stream ends; the periodic check covers anything missed meanwhile.
    pub async fn watch_forever(self: Arc<Self>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let users = self.client().watch(Kind::User).await;
            let sessions = self.client().watch(Kind::Session).await;
            let remotes = self.client().watch(Kind::RemoteCluster).await;
            let web = self.client().watch(Kind::WebSession).await;
            match (users, sessions, remotes, web) {
                (Ok(mut users), Ok(mut sessions), Ok(mut remotes), Ok(mut web)) => {
                    backoff = Duration::from_secs(1);
                    tracing::info!("watching users, sessions, web sessions and remote clusters");
                    if let Err(err) = self.apply_remote_cas().await {
                        tracing::warn!(error = %err, "could not load remote clusters");
                    }
                    loop {
                        tokio::select! {
                            event = users.next() => match event {
                                Ok(Some(event)) => self.on_user_event(event).await,
                                Ok(None) => break,
                                Err(err) => { tracing::warn!(error = %err, "user watch failed"); break }
                            },
                            event = sessions.next() => match event {
                                Ok(Some(event)) => self.on_session_event(event).await,
                                Ok(None) => break,
                                Err(err) => { tracing::warn!(error = %err, "session watch failed"); break }
                            },
                            event = remotes.next() => match event {
                                Ok(Some(_)) => if let Err(err) = self.apply_remote_cas().await {
                                    tracing::warn!(error = %err, "could not apply remote clusters");
                                },
                                Ok(None) => break,
                                Err(err) => { tracing::warn!(error = %err, "remote cluster watch failed"); break }
                            },
                            event = web.next() => match event {
                                Ok(Some(WatchEvent::Put { resource })) => {
                                    if let Ok(record) = serde_json::from_value::<warp_types::WebSession>(resource) {
                                        self.sessions.apply(record).await;
                                    }
                                }
                                Ok(Some(WatchEvent::Delete { name })) => self.sessions.forget(&name).await,
                                Ok(None) => break,
                                Err(err) => { tracing::warn!(error = %err, "web session watch failed"); break }
                            },
                        }
                    }
                }
                (Err(err), ..) | (_, Err(err), ..) | (_, _, Err(err), _) | (_, _, _, Err(err)) => {
                    tracing::warn!(error = %err, "could not open watch");
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    async fn on_user_event(&self, event: WatchEvent) {
        match event {
            WatchEvent::Put { resource } => {
                let Ok(user) = serde_json::from_value::<User>(resource) else { return };
                let name = user.metadata.name.clone();
                let locked = user.spec.disabled;
                self.users.apply(user).await;
                if locked {
                    self.revoke_user(&name, "user locked").await;
                }
            }
            WatchEvent::Delete { name } => {
                self.users.forget(&name).await;
                self.revoke_user(&name, "user deleted").await;
            }
        }
    }

    async fn on_session_event(&self, event: WatchEvent) {
        if let WatchEvent::Delete { name } = event
            && let Some(session) = self.active.abort(&name)
        {
            tracing::info!(session = %name, user = %session.spec.user, "session ended: session killed");
            self.end_session(&session, "session killed").await;
        }
    }

    /// Ends everything `user` has open on this proxy.
    async fn revoke_user(&self, user: &str, reason: &str) {
        let web = self.sessions.revoke_user(user).await;
        let mut ssh = 0;
        for session in self.active.snapshot() {
            if session.spec.user == user && self.active.abort(&session.metadata.name).is_some() {
                self.end_session(&session, reason).await;
                ssh += 1;
            }
        }
        if web + ssh > 0 {
            tracing::info!(%user, reason, web, ssh, "sessions ended");
        }
    }

    /// Ends sessions whose user was locked or deleted, or whose session
    /// resource an administrator removed. Runs forever.
    pub async fn reap_forever(self: Arc<Self>) {
        loop {
            tokio::time::sleep(REAP_INTERVAL).await;
            if let Err(err) = self.reap_once().await {
                tracing::warn!(error = %err, "session check failed");
            }
        }
    }

    pub async fn reap_once(&self) -> Result<usize, ProxyError> {
        let users = self.users.refresh().await?;
        let mut ended = self.sessions.sweep_expired();
        for (name, user) in users.iter() {
            if user.spec.disabled {
                ended += self.sessions.revoke_user(name).await;
            }
        }
        if self.active.is_empty() {
            return Ok(ended);
        }
        let known: std::collections::HashSet<String> = self
            .client()
            .list_resources(Kind::Session)
            .await?
            .into_iter()
            .filter_map(|s| s["metadata"]["name"].as_str().map(str::to_owned))
            .collect();
        for session in self.active.snapshot() {
            let id = &session.metadata.name;
            let reason = match users.get(&session.spec.user) {
                None => "user deleted",
                Some(user) if user.spec.disabled => "user locked",
                Some(_) if !known.contains(id) => "session killed",
                Some(_) => continue,
            };
            if self.active.abort(id).is_some() {
                tracing::info!(session = %id, user = %session.spec.user, reason, "session ended");
                self.end_session(&session, reason).await;
                ended += 1;
            }
        }
        Ok(ended)
    }

    /// Opens a session record for a connection and returns it.
    pub(crate) async fn begin_session(
        &self,
        kind: SessionKind,
        user: &str,
        login: &str,
        target: &str,
    ) -> Result<Session, ProxyError> {
        let session = Session {
            metadata: warp_types::Metadata::new(format!("{:016x}", rand::random::<u64>())),
            spec: SessionSpec {
                session_type: kind,
                user: user.to_owned(),
                login: Some(login.to_owned()),
                target: target.to_owned(),
                proxy: self.identity().hostname.clone(),
                started: Utc::now(),
            },
        };
        let value = serde_json::to_value(&session).map_err(|e| ProxyError::Config(e.to_string()))?;
        self.client().apply_resource(Kind::Session, &value).await?;
        self.audit(
            Event::new("session.start")
                .user(user)
                .detail("session", session.metadata.name.clone())
                .detail("type", if kind == SessionKind::Db { "db" } else { "ssh" })
                .detail("login", login)
                .detail("target", target),
        );
        Ok(session)
    }

    pub(crate) async fn end_session(&self, session: &Session, reason: &str) {
        let secs = (Utc::now() - session.spec.started).num_seconds();
        if let Err(err) = self.client().delete_resource(Kind::Session, &session.metadata.name).await {
            tracing::debug!(error = %err, session = %session.metadata.name, "session record already gone");
        }
        self.audit(
            Event::new("session.end")
                .user(&session.spec.user)
                .detail("session", session.metadata.name.clone())
                .detail("target", session.spec.target.clone())
                .detail("seconds", secs)
                .detail("reason", reason),
        );
    }

    /// A service of this cluster, or a trusted leaf's proxy, which the third
    /// value names.
    async fn service(&self, leaf: &[u8]) -> Result<(Identity, Vec<SystemRole>, Option<String>), ProxyError> {
        let roles_of = |identity: &Identity| -> Vec<SystemRole> {
            identity.roles.iter().filter_map(|r| warp_api::system_role(r)).collect()
        };
        let host_ca = warp_api::pem_to_der(&self.identity().host_ca_pem);
        if let Ok(identity) = warp_ca::tls::verify_user(leaf, &[&host_ca], Utc::now()) {
            let roles = roles_of(&identity);
            return Ok((identity, roles, None));
        }
        let remotes = self.remotes.all().await?;
        for remote in remotes.values().filter(|c| c.spec.role == RemoteRole::Leaf) {
            if let Ok(identity) =
                warp_ca::tls::verify_user(leaf, &[&warp_api::pem_to_der(&remote.spec.host_ca_pem)], Utc::now())
                && identity.cluster == remote.metadata.name
            {
                let roles = roles_of(&identity);
                return Ok((identity, roles, Some(remote.metadata.name.clone())));
            }
        }
        Err(ProxyError::Unauthenticated("certificate not issued by this cluster's host CA or a trusted leaf's".into()))
    }

    /// Forwards a Kubernetes request locally or through an agent's tunnel.
    pub async fn forward_kube(
        &self,
        cluster: &str,
        req: Request,
        path: &str,
        user: &str,
        groups: &[String],
    ) -> Result<Response, ProxyError> {
        let target = format!("kube/{cluster}");
        let route =
            self.route(&target).await?.ok_or_else(|| ProxyError::Upstream(format!("no agent serves {target}")))?;
        let mut extra = vec![(HeaderName::from_static("impersonate-user"), value(user)?)];
        for group in groups {
            extra.push((HeaderName::from_static("impersonate-group"), value(group)?));
        }
        let mut req = req;
        let client_upgrade = take_upgrade(&mut req);
        let mut response = route.request(tunnel_request(req, path, &target, extra)?).await?;
        bridge_upgrade(&mut response, client_upgrade, "kube");
        Ok(response)
    }

    /// Forwards an app request locally or through an agent's tunnel.
    pub async fn forward_app(
        &self,
        app: &App,
        req: Request,
        path: &str,
        caller: &AppCaller,
        host: &str,
    ) -> Result<Response, ProxyError> {
        let name = &app.metadata.name;
        let target = format!("app/{name}");
        let route =
            self.route(&target).await?.ok_or_else(|| ProxyError::Upstream(format!("no agent serves {target}")))?;
        let extra = vec![
            (JWT_HEADER, value(&caller.jwt)?),
            (USER_HEADER, value(&caller.user)?),
            (ROLES_HEADER, value(&caller.roles.join(","))?),
            (HeaderName::from_static("x-forwarded-host"), value(host)?),
        ];
        let mut req = req;
        let client_upgrade = take_upgrade(&mut req);
        let mut response = route.request(tunnel_request(req, path, &target, extra)?).await?;
        bridge_upgrade(&mut response, client_upgrade, "app");
        Ok(response)
    }

    /// Opens a raw stream to a server's SSH port through the tunnel its
    /// `warpd server` keeps open.
    pub async fn open_ssh(&self, server: &Server) -> Result<Box<dyn SshStream>, ProxyError> {
        let target = format!("ssh/{}", server.metadata.name);
        let route = self
            .route(&target)
            .await?
            .ok_or_else(|| ProxyError::Upstream(format!("no agent serves {target}; is warpd server running there?")))?;
        let req = Request::builder()
            .uri("/")
            .header(UPGRADE, SSH_UPGRADE)
            .header(CONNECTION, "upgrade")
            .header(HeaderName::from_static(TARGET_HEADER), value(&target)?)
            .body(Body::empty())
            .expect("static request");
        let response = route.request(req).await?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProxyError::Upstream(format!("agent refused ssh stream: {}", response.status())));
        }
        let upgraded = hyper::upgrade::on(response).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
        Ok(Box::new(TokioIo::new(upgraded)))
    }
}

impl ProxyState {
    /// Whether an agent holding `roles` may tunnel `target`. A target
    /// belongs to the agent that registered its resource; the record says
    /// so in a label only that agent (or an admin) may set.
    async fn may_serve(
        &self,
        target: &str,
        roles: &[SystemRole],
        agent: &str,
        remote: Option<&str>,
    ) -> Result<bool, ProxyError> {
        Ok(match target.split_once('/') {
            Some(("kube", name)) => {
                roles.contains(&SystemRole::Kube)
                    && self.clusters.refresh().await?.get(name).is_some_and(|c| served_by(&c.metadata.labels, agent))
            }
            Some(("app", name)) => {
                roles.contains(&SystemRole::App)
                    && self.apps.refresh().await?.get(name).is_some_and(|a| served_by(&a.metadata.labels, agent))
            }
            Some(("db", name)) => {
                roles.contains(&SystemRole::Db)
                    && self.databases.refresh().await?.get(name).is_some_and(|d| served_by(&d.metadata.labels, agent))
            }
            Some(("ssh", name)) => roles.contains(&SystemRole::Server) && name == agent,
            // A trusted leaf's proxy announces its whole cluster, and only that.
            Some(("cluster", name)) => roles.contains(&SystemRole::Proxy) && remote == Some(name),
            _ => return Err(ProxyError::Upstream(format!("unknown target {target:?}"))),
        })
    }

    /// Opens a raw stream to a database through its agent's tunnel. The
    /// headers tell the agent what was authorised: who, as which database
    /// user, on which database, and whether to create that user first.
    async fn open_db(
        &self,
        database: &Database,
        session: &Session,
        db_name: &str,
        access: &warp_rbac::DbAccess,
    ) -> Result<Box<dyn SshStream>, ProxyError> {
        let target = format!("db/{}", database.metadata.name);
        let route =
            self.route(&target).await?.ok_or_else(|| ProxyError::Upstream(format!("no agent serves {target}")))?;
        let db_user = session.spec.login.as_deref().unwrap_or_default();
        let mut req = Request::builder()
            .uri("/")
            .header(UPGRADE, DB_UPGRADE)
            .header(CONNECTION, "upgrade")
            .header(HeaderName::from_static(TARGET_HEADER), value(&target)?)
            .header(USER_HEADER, value(&session.spec.user)?)
            .header(DB_USER_HEADER, value(db_user)?)
            .header(DB_NAME_HEADER, value(db_name)?)
            .header(crate::db::SESSION_HEADER, value(&session.metadata.name)?);
        if access.create_user.creates() {
            req = req
                .header(crate::db::DB_CREATE_HEADER, access.create_user.as_str())
                .header(crate::db::DB_ROLES_HEADER, value(&access.roles.join(","))?);
        }
        let response = route.request(req.body(Body::empty()).expect("static request")).await?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(ProxyError::Upstream(format!("agent refused the database stream: {}", response.status())));
        }
        let upgraded = hyper::upgrade::on(response).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
        Ok(Box::new(TokioIo::new(upgraded)))
    }
}

pub trait SshStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> SshStream for T {}

fn peer_leaf(req: &Request) -> Result<Vec<u8>, ProxyError> {
    let peer = req.extensions().get::<PeerCerts>().cloned().unwrap_or_default();
    peer.0.first().map(|c| c.to_vec()).ok_or_else(|| ProxyError::Unauthenticated("client certificate required".into()))
}

/// Rewrites a request for the agent: path only in the URI, identity headers
/// replaced by ours, the target named.
/// The user's side of a protocol switch, when the request asks for one:
/// `kubectl exec` and `port-forward`, websockets to an app.
fn take_upgrade(req: &mut Request) -> Option<hyper::upgrade::OnUpgrade> {
    if req.headers().contains_key(UPGRADE) { req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() } else { None }
}

/// Once the agent answered 101, the user's connection and the tunnel
/// stream become one byte stream, bridged here until either side ends.
fn bridge_upgrade(response: &mut Response, client_upgrade: Option<hyper::upgrade::OnUpgrade>, what: &'static str) {
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    let Some(client_upgrade) = client_upgrade else { return };
    let upstream_upgrade = hyper::upgrade::on(response);
    tokio::spawn(async move {
        match tokio::try_join!(client_upgrade, upstream_upgrade) {
            Ok((client, upstream)) => {
                let (mut client, mut upstream) = (TokioIo::new(client), TokioIo::new(upstream));
                if let Err(err) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    tracing::debug!(error = %err, what, "upgraded stream ended");
                }
            }
            Err(err) => tracing::warn!(error = %err, what, "upgrade failed"),
        }
    });
}

fn tunnel_request(
    req: Request,
    path: &str,
    target: &str,
    extra: Vec<(HeaderName, HeaderValue)>,
) -> Result<Request, ProxyError> {
    let (mut parts, body) = req.into_parts();
    let query = parts.uri.query().map_or_default(|q| format!("?{q}"));
    parts.uri = format!("{path}{query}").parse().map_err(|e| ProxyError::Upstream(format!("uri: {e}")))?;
    let names: Vec<HeaderName> = parts
        .headers
        .keys()
        .filter(|n| {
            let name = n.as_str();
            name.starts_with("impersonate-")
                || name.starts_with("warp-")
                || name.starts_with("x-forwarded-")
                || name == "forwarded"
                || **n == AUTHORIZATION
        })
        .cloned()
        .collect();
    for name in names {
        parts.headers.remove(name);
    }
    for (name, v) in extra {
        parts.headers.append(name, v);
    }
    parts.headers.insert(HeaderName::from_static(TARGET_HEADER), value(target)?);
    Ok(Request::from_parts(parts, body))
}

fn value(v: &str) -> Result<HeaderValue, ProxyError> {
    HeaderValue::from_str(v).map_err(|_| ProxyError::Upstream(format!("invalid header value {v:?}")))
}

/// The mutual-TLS listener: Kubernetes and SSH for people, tunnels for
/// agents, browser sessions for `wsh apps login`.
pub fn router(state: Arc<ProxyState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/kube/{cluster}", any(kube))
        .route("/kube/{cluster}/{*rest}", any(kube))
        .route("/ssh/{server}", any(ssh))
        .route("/db/{database}", any(db))
        .route("/v1/tunnel", any(tunnel))
        .route(PEER_PATH, any(peer))
        .route(&format!("{PEER_PATH}/"), any(peer))
        .route(&format!("{PEER_PATH}/{{*rest}}"), any(peer))
        .route("/v1/web/sessions", post(web_session))
        .with_state(state)
}

#[derive(serde::Deserialize)]
struct KubePath {
    cluster: String,
}

async fn kube(
    State(state): State<Arc<ProxyState>>,
    Path(params): Path<KubePath>,
    req: Request,
) -> Result<Response, ProxyError> {
    let started = Instant::now();
    let identity = state.user(&req).await?;
    let cluster =
        state.kube_cluster(&params.cluster).await?.ok_or_else(|| ProxyError::UnknownCluster(params.cluster.clone()))?;
    let checker = state.roles.checker(&identity).await?;
    let kube_identity = match checker.kube_identity(&cluster) {
        Ok(k) => k,
        Err(err) => {
            state.audit(
                Event::new("access.denied")
                    .user(&identity.username)
                    .detail("kind", "kube_cluster")
                    .detail("target", params.cluster.clone())
                    .detail("reason", err.to_string()),
            );
            return Err(err.into());
        }
    };
    let user = kube_identity.users.first().cloned().unwrap_or_else(|| identity.username.clone());

    // The raw path, not the decoded capture: `%2F` must stay `%2F`.
    let raw = req.uri().path().to_owned();
    let path =
        raw.strip_prefix(&format!("/kube/{}", params.cluster)).filter(|p| !p.is_empty()).unwrap_or("/").to_owned();
    let method = req.method().clone();
    let result = state.forward_kube(&params.cluster, req, &path, &user, &kube_identity.groups).await;
    let status = result.as_ref().map_or_else(|e| e.status().as_u16(), |r| r.status().as_u16());
    tracing::info!(
        user = %identity.username,
        cluster = %params.cluster,
        as_user = %user,
        groups = ?kube_identity.groups,
        %method,
        %path,
        status,
        ms = started.elapsed().as_millis(),
        "kube"
    );
    result
}

/// `wsh ssh`: after the user's roles allow `login` on the server, the
/// connection becomes a raw byte stream to the server's SSH port.
async fn ssh(
    State(state): State<Arc<ProxyState>>,
    Path(name): Path<String>,
    mut req: Request,
) -> Result<Response, ProxyError> {
    let identity = state.user(&req).await?;
    let login = req
        .headers()
        .get(SSH_LOGIN_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|l| !l.is_empty())
        .ok_or_else(|| ProxyError::Upstream(format!("{SSH_LOGIN_HEADER} header is required")))?
        .to_owned();
    let server = state.servers.get(&name).await?.ok_or_else(|| ProxyError::UnknownCluster(name.clone()))?;
    if let Err(err) = state.roles.checker(&identity).await?.check_server(&server, &login) {
        state.audit(
            Event::new("access.denied")
                .user(&identity.username)
                .detail("kind", "server")
                .detail("target", name.clone())
                .detail("login", login.clone())
                .detail("reason", err.to_string()),
        );
        return Err(err.into());
    }
    if req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) != Some(SSH_UPGRADE) {
        return Err(ProxyError::Upstream(format!("expected Upgrade: {SSH_UPGRADE}")));
    }
    let upstream = state.open_ssh(&server).await?;
    let session = state.begin_session(SessionKind::Ssh, &identity.username, &login, &name).await?;
    let on_upgrade = hyper::upgrade::on(&mut req);
    let user = identity.username.clone();
    let id = session.metadata.name.clone();
    tracing::info!(user = %user, server = %name, %login, session = %id, "ssh session opened");
    let task_state = state.clone();
    let task_session = session.clone();
    let (go, wait_for_go) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        // The session is in `active` before this runs, so its own cleanup
        // always finds it.
        if wait_for_go.await.is_err() {
            return;
        }
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut client = TokioIo::new(upgraded);
                let mut upstream = upstream;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(err) => tracing::warn!(error = %err, "ssh upgrade failed"),
        }
        if task_state.active.remove(&id).is_some() {
            let secs = (Utc::now() - task_session.spec.started).num_seconds();
            tracing::info!(user = %user, server = %name, %login, session = %id, secs, "ssh session closed");
            task_state.end_session(&task_session, "closed").await;
        }
    });
    state.active.insert(session, task.abort_handle());
    let _ = go.send(());
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, SSH_UPGRADE)
        .header(CONNECTION, "upgrade")
        .body(Body::empty())
        .expect("static response"))
}

/// `wsh db`: after the user's roles allow the database user and the
/// database, the connection becomes a raw stream of the database's own
/// protocol, answered by the agent next to the database.
async fn db(
    State(state): State<Arc<ProxyState>>,
    Path(name): Path<String>,
    mut req: Request,
) -> Result<Response, ProxyError> {
    let identity = state.user(&req).await?;
    let (db_user, db_name) = {
        let header = |header: &str| {
            req.headers()
                .get(header)
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| ProxyError::Upstream(format!("{header} header is required")))
        };
        (header(DB_USER_HEADER)?, header(DB_NAME_HEADER))
    };
    let database = state.databases.get(&name).await?.ok_or_else(|| ProxyError::UnknownCluster(name.clone()))?;
    let db_name = match db_name {
        Ok(db_name) => db_name,
        Err(missing) if database.spec.protocol.names_databases() => return Err(missing),
        Err(_) => String::new(),
    };
    let checked = state.roles.checker(&identity).await?.check_db(&database, &identity.username, &db_user, &db_name);
    let access = match checked {
        Ok(access) => access,
        Err(err) => {
            state.audit(
                Event::new("access.denied")
                    .user(&identity.username)
                    .detail("kind", "database")
                    .detail("target", name.clone())
                    .detail("db_user", db_user.clone())
                    .detail("db_name", db_name.clone())
                    .detail("reason", err.to_string()),
            );
            return Err(err.into());
        }
    };
    if req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) != Some(DB_UPGRADE) {
        return Err(ProxyError::Upstream(format!("expected Upgrade: {DB_UPGRADE}")));
    }
    let session = state.begin_session(SessionKind::Db, &identity.username, &db_user, &name).await?;
    let upstream = match state.open_db(&database, &session, &db_name, &access).await {
        Ok(upstream) => upstream,
        Err(err) => {
            state.end_session(&session, "failed").await;
            return Err(err);
        }
    };
    let on_upgrade = hyper::upgrade::on(&mut req);
    let user = identity.username.clone();
    let id = session.metadata.name.clone();
    tracing::info!(user = %user, database = %name, %db_user, %db_name, session = %id, "database session opened");
    let task_state = state.clone();
    let task_session = session.clone();
    let (go, wait_for_go) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        if wait_for_go.await.is_err() {
            return;
        }
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut client = TokioIo::new(upgraded);
                let mut upstream = upstream;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(err) => tracing::warn!(error = %err, "database upgrade failed"),
        }
        if task_state.active.remove(&id).is_some() {
            let secs = (Utc::now() - task_session.spec.started).num_seconds();
            tracing::info!(user = %user, database = %name, %db_user, session = %id, secs, "database session closed");
            task_state.end_session(&task_session, "closed").await;
        }
    });
    state.active.insert(session, task.abort_handle());
    let _ = go.send(());
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, DB_UPGRADE)
        .header(CONNECTION, "upgrade")
        .body(Body::empty())
        .expect("static response"))
}

/// An agent opening a tunnel. It must hold a service certificate whose
/// roles cover every target it announces.
async fn tunnel(State(state): State<Arc<ProxyState>>, mut req: Request) -> Result<Response, ProxyError> {
    let leaf = peer_leaf(&req)?;
    let (identity, roles, remote) = state.service(&leaf).await?;
    let targets: Vec<String> = req
        .headers()
        .get(TARGETS_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    if targets.is_empty() {
        return Err(ProxyError::Upstream(format!("{TARGETS_HEADER} header is required")));
    }
    let proxies = state.live_proxies().await?.join(",");
    let me = state.peer.as_ref().map(|p| p.name.clone());
    let held = split_list(req.headers().get(HELD_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default());
    if let Some(me) = &me
        && held.contains(me)
    {
        return Ok(Response::builder()
            .status(StatusCode::CONFLICT)
            .header(PROXY_HEADER, value(me)?)
            .header(PROXIES_HEADER, value(&proxies)?)
            .body(Body::empty())
            .expect("static response"));
    }
    for target in &targets {
        let allowed = state.may_serve(target, &roles, &identity.username, remote.as_deref()).await?;
        let allowed = allowed && (remote.is_none() || target.starts_with("cluster/"));
        if !allowed {
            return Err(warp_rbac::Denied(format!("agent {} may not serve {target}", identity.username)).into());
        }
        if let Some(other) = state.tunnels.served_by(target)
            && other != identity.username
        {
            return Err(warp_rbac::Denied(format!("{target} is already served by {other}")).into());
        }
        if let Some(other) = state.served_elsewhere_by(target, &identity.username).await? {
            return Err(warp_rbac::Denied(format!("{target} is already served by {other} on another proxy")).into());
        }
    }
    if req.headers().get(UPGRADE).and_then(|v| v.to_str().ok()) != Some(UPGRADE_PROTOCOL) {
        return Err(ProxyError::Upstream(format!("expected Upgrade: {UPGRADE_PROTOCOL}")));
    }
    let on_upgrade = hyper::upgrade::on(&mut req);
    let hostname = match &remote {
        Some(cluster) => format!("{}@{cluster}", identity.username),
        None => identity.username,
    };
    let state = state.clone();
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                if let Err(err) = state.record_tunnel(&hostname, &targets).await {
                    tracing::warn!(error = %err, agent = %hostname, "could not record the tunnel");
                }
                state.tunnels.serve(TokioIo::new(upgraded), hostname.clone(), targets).await;
                state.drop_tunnel(&hostname).await;
            }
            Err(err) => tracing::warn!(error = %err, "tunnel upgrade failed"),
        }
    });
    let mut response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, UPGRADE_PROTOCOL)
        .header(CONNECTION, "upgrade");
    if let Some(me) = &me {
        response = response.header(PROXY_HEADER, value(me)?).header(PROXIES_HEADER, value(&proxies)?);
    }
    Ok(response.body(Body::empty()).expect("static response"))
}

/// `wsh apps login`: turns a verified user certificate into a one-time code
/// the browser exchanges for a session cookie.
async fn web_session(
    State(state): State<Arc<ProxyState>>,
    req: Request,
) -> Result<Json<WebSessionResponse>, ProxyError> {
    let identity = state.user(&req).await?;
    state.audit(Event::new("web.login").user(&identity.username));
    let code = state.sessions.create(identity).await?;
    Ok(Json(WebSessionResponse {
        code,
        web_url: state.web.as_ref().map(|w| w.url.clone()),
        login_path: crate::web::LOGIN_PATH.to_owned(),
    }))
}

/// A sibling proxy handing over a request for an agent tunnelled here. The
/// sibling already authorised the person and shaped the request for the
/// agent; this side only relays it into the tunnel, never onwards.
async fn peer(State(state): State<Arc<ProxyState>>, mut req: Request) -> Result<Response, ProxyError> {
    let leaf = peer_leaf(&req)?;
    let (identity, roles, remote) = state.service(&leaf).await?;
    if remote.is_some() || !roles.contains(&SystemRole::Proxy) {
        return Err(warp_rbac::Denied(format!("{} is not a proxy of this cluster", identity.username)).into());
    }
    let target = req
        .headers()
        .get(TARGET_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ProxyError::Upstream(format!("{TARGET_HEADER} header is required")))?
        .to_owned();
    let tunnel = state
        .tunnels
        .get(&target)
        .ok_or_else(|| ProxyError::Upstream(format!("no tunnel for {target} on this proxy")))?;
    let raw = req.uri().path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let rest = raw.strip_prefix(PEER_PATH).filter(|p| !p.is_empty()).unwrap_or("/").to_owned();
    let client_upgrade = take_upgrade(&mut req);
    let (mut parts, body) = req.into_parts();
    parts.uri = rest.parse().map_err(|e| ProxyError::Upstream(format!("uri: {e}")))?;
    tracing::debug!(%target, agent = %tunnel.hostname, "relaying for a sibling proxy");
    let mut response = tunnel.request(Request::from_parts(parts, body)).await?;
    bridge_upgrade(&mut response, client_upgrade, "peer");
    Ok(response)
}

/// Label naming the agent (or proxy) that registered a cluster or app.
pub use warp_api::AGENT_LABEL;

fn served_by(labels: &warp_types::Labels, hostname: &str) -> bool {
    labels.get(AGENT_LABEL).is_some_and(|h| h == hostname)
}
