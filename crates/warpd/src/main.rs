//! The Warp server. One binary, one process per role: `warpd auth` holds the
//! certificate authorities, `warpd proxy` is what people connect to, `warpd
//! server` gives SSH access to the host it runs on, and `warpd agent` sits
//! next to private targets and tunnels out to the proxy.
//!
//! The proxy has one port. TLS ALPN and server names sort the connections
//! on it: auth traffic is passed through to the auth service, the proxy's
//! own API is served with the host certificate, and everything else is the
//! browser-facing side. Agents, servers and people need the proxy's address
//! and nothing more. The proxy itself serves nothing but tunnels: every
//! Kubernetes cluster, app and SSH host is announced by an agent or server
//! next to it, which may well run in the same process (`warpd start`).

mod config;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use warp_api::client::Trust;
use warp_api::{ApiState, router, tls};
use warp_auth::AuthService;
use warp_backend::sqlite::Sqlite;
use warp_ca::Key;
use warp_proxy::agent::{Agent, Target};
use warp_proxy::apps::AppUpstream;
use warp_proxy::db::{DbOptions, DbUpstream};
use warp_proxy::kube::KubeUpstream;
use warp_proxy::mux::{self, Mux};
use warp_proxy::{PeerInfo, ProxyState, Renewable, ServiceIdentity, WebInfo, web};
use warp_ssh::{Policy, SshServer, SshServerConfig};
use warp_types::{DatabaseProtocol, JoinMethod, Labels, SystemRole};

#[derive(Parser)]
#[command(name = "warpd", version, about = "Warp server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the auth service.
    Auth(AuthArgs),
    /// Run the proxy.
    Proxy(ProxyArgs),
    /// Run an agent that tunnels private targets out to the proxy.
    Agent(AgentArgs),
    /// Give SSH access to this host through the proxy.
    Server(ServerArgs),
    /// Run every role enabled in a configuration file, in one process.
    Start {
        #[arg(long, env = "WARP_CONFIG", default_value = "/etc/warp/warp.yaml")]
        config: PathBuf,
        /// Validate the file and exit.
        #[arg(long)]
        check: bool,
    },
}

#[derive(Args)]
struct AuthArgs {
    #[arg(long, env = "WARP_DATA_DIR", default_value = "/var/lib/warp")]
    data_dir: PathBuf,
    #[arg(long, env = "WARP_CLUSTER", default_value = "warp")]
    cluster: String,
    #[arg(long, env = "WARP_LISTEN", default_value = "0.0.0.0:3025")]
    listen: SocketAddr,
    /// Name this service presents in its certificate.
    #[arg(long, env = "WARP_HOSTNAME", default_value = "auth")]
    hostname: String,
    /// Extra DNS names or IPs the proxy may connect through.
    #[arg(long = "name", value_delimiter = ',')]
    names: Vec<String>,
    /// `postgres://` URL for the store; SQLite in the data directory otherwise.
    #[arg(long, env = "WARP_DATABASE")]
    database: Option<String>,
    /// Console URL to advertise, e.g. `https://warp.example`, so `wsh login --sso` finds it.
    #[arg(long, env = "WARP_WEB_URL")]
    web_url: Option<String>,
    /// Shortest password users may set.
    #[arg(long, env = "WARP_PASSWORD_MIN_LENGTH")]
    password_min_length: Option<usize>,
    /// In Kubernetes: `ConfigMap` in this pod's namespace to publish the host CA into.
    #[arg(long, env = "WARP_PUBLISH_CA_CONFIGMAP")]
    publish_ca_configmap: Option<String>,
}

/// How a process proves itself on first start; shared by every role that
/// is not the auth service. The proxy joins the auth service directly,
/// agents and servers join through the proxy.
#[derive(Args, Clone)]
struct JoinArgs {
    /// Host CA certificate (PEM) to verify the cluster with on first join.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Its pin instead: `sha256:…` from `wctl ca pin`.
    #[arg(long)]
    ca_pin: Option<String>,
    /// Join token; needed only until the process has joined once. With
    /// `--join-method iam` it is the iam token's name, which is not secret.
    #[arg(long, env = "WARP_TOKEN")]
    token: Option<String>,
    /// How to prove the token: `token` (knowing it), `iam` (AWS credentials)
    /// or `kubernetes` (this pod's service account), the last two checked
    /// against the token's allow rules.
    #[arg(long, default_value = "token", value_parser = parse_join_method)]
    join_method: JoinMethod,
    /// With `--join-method kubernetes`: the service account token projected
    /// for the cluster, its audience the cluster's name.
    #[arg(long, env = "WARP_KUBERNETES_TOKEN_FILE", default_value = warp_auth::kubernetes::JOIN_TOKEN_FILE)]
    kubernetes_token_file: PathBuf,
    /// Extra DNS names or IPs for this service's certificate.
    #[arg(long = "name", value_delimiter = ',')]
    names: Vec<String>,
}

#[derive(Args)]
struct TargetArgs {
    /// Kubernetes cluster to serve: `NAME=KUBECONFIG[@CONTEXT]`. Repeatable.
    #[arg(long = "kube")]
    kube: Vec<String>,
    /// Serve the cluster this process runs in, under NAME.
    #[arg(long)]
    kube_in_cluster: Option<String>,
    /// Labels for a cluster: `NAME:key=value`. Repeatable.
    #[arg(long = "kube-label")]
    kube_labels: Vec<String>,
    /// Web application to serve: `NAME=URI`, e.g. `grafana=http://grafana:3000`. Repeatable.
    #[arg(long = "app")]
    apps: Vec<String>,
    /// Hostname browsers use for an app: `NAME=HOST`. Defaults to `NAME.<web domain>`.
    #[arg(long = "app-public")]
    app_public: Vec<String>,
    /// Labels for an app: `NAME:key=value`. Repeatable.
    #[arg(long = "app-label")]
    app_labels: Vec<String>,
    /// Accept any certificate from `https://` app upstreams.
    #[arg(long)]
    app_insecure_upstream: bool,
    /// Database to serve: `NAME=[PROTOCOL://]HOST[:PORT]`, the protocol one of `postgres` (the default), `clickhouse` and `clickhouse-http`. Repeatable.
    #[arg(long = "db")]
    databases: Vec<String>,
    /// Labels for a database: `NAME:key=value`. Repeatable.
    #[arg(long = "db-label")]
    db_labels: Vec<String>,
    /// Database user that may create roles, for roles with `create_db_user`: `NAME=USER`.
    #[arg(long = "db-admin")]
    db_admins: Vec<String>,
    /// Database the admin user connects to, when not the one asked for: `NAME=DATABASE`.
    #[arg(long = "db-admin-database")]
    db_admin_databases: Vec<String>,
    /// Extra CA certificates (PEM) a database's certificate may come from: `NAME=FILE`.
    #[arg(long = "db-ca")]
    db_cas: Vec<String>,
    /// Accept any certificate from this database: `NAME`. Repeatable.
    #[arg(long = "db-insecure")]
    db_insecure: Vec<String>,
}

#[derive(Args)]
struct ProxyArgs {
    /// Directory where the proxy keeps the identity it joined with.
    #[arg(long, env = "WARP_DATA_DIR", default_value = "/var/lib/warp-proxy")]
    data_dir: PathBuf,
    /// The one port for `wsh`, `kubectl`, agents and browsers.
    #[arg(long, env = "WARP_LISTEN", default_value = "0.0.0.0:3080")]
    listen: SocketAddr,
    #[arg(long, env = "WARP_HOSTNAME", default_value = "proxy")]
    hostname: String,
    /// URL clients are told to connect to, when a load balancer changes the port.
    #[arg(long, env = "WARP_PUBLIC_URL")]
    public_url: Option<String>,
    /// Auth service URL.
    #[arg(long, env = "WARP_AUTH")]
    auth: String,
    #[command(flatten)]
    join: JoinArgs,
    /// Hostname of the console; apps default to `<name>.<domain>`. Without
    /// it there is no browser-facing side.
    #[arg(long, env = "WARP_WEB_DOMAIN")]
    web_domain: Option<String>,
    /// Public URL of the console, when it differs from `https://<domain>[:<port>]`.
    #[arg(long, env = "WARP_WEB_URL")]
    web_url: Option<String>,
    /// Certificate (PEM) browsers see; self-signed if absent.
    #[arg(long)]
    web_cert: Option<PathBuf>,
    #[arg(long)]
    web_key: Option<PathBuf>,
    /// Also answer plain HTTP for the console and apps, behind a load balancer that terminates TLS.
    #[arg(long, env = "WARP_WEB_PLAIN_HTTP")]
    web_plain_http: bool,
    /// With several proxies behind one address: `https://<address>:<port>` the
    /// others reach this one on directly. Without it the proxy runs alone.
    #[arg(long, env = "WARP_PEER_URL")]
    peer_url: Option<String>,
    /// This proxy's name among its siblings; the system hostname unless set.
    #[arg(long, env = "WARP_PEER_NAME")]
    peer_name: Option<String>,
}

#[derive(Args)]
struct AgentArgs {
    #[arg(long, env = "WARP_DATA_DIR", default_value = "/var/lib/warp-agent")]
    data_dir: PathBuf,
    /// Proxy to join through and tunnel to, e.g. `https://warp.example`.
    #[arg(long, env = "WARP_PROXY")]
    proxy: String,
    #[arg(long, env = "WARP_HOSTNAME", default_value = "agent")]
    hostname: String,
    #[command(flatten)]
    join: JoinArgs,
    #[command(flatten)]
    targets: TargetArgs,
    /// Where to join instead of the proxy: `warpd start` points colocated
    /// roles at the auth service in this process.
    #[arg(skip)]
    join_url: Option<String>,
}

#[derive(Args)]
struct ServerArgs {
    #[arg(long, env = "WARP_DATA_DIR", default_value = "/var/lib/warp-server")]
    data_dir: PathBuf,
    /// Proxy to join through and tunnel to, e.g. `https://warp.example`.
    #[arg(long, env = "WARP_PROXY")]
    proxy: String,
    /// Name of this server in `wsh ls`; defaults to the system hostname.
    #[arg(long, env = "WARP_HOSTNAME")]
    hostname: Option<String>,
    /// Address the SSH server listens on; loopback, since the proxy reaches it through the tunnel.
    #[arg(long, env = "WARP_SSH_LISTEN", default_value = "127.0.0.1:3022")]
    ssh_listen: SocketAddr,
    /// Labels for this server: `key=value`. Repeatable.
    #[arg(long = "label")]
    labels: Vec<String>,
    /// Directory for session recordings; off unless set.
    #[arg(long, env = "WARP_RECORDINGS")]
    recordings: Option<PathBuf>,
    #[command(flatten)]
    join: JoinArgs,
    #[arg(skip)]
    join_url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // `RUST_LOG` picks the level and modules; `info` for everything otherwise.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    match Cli::parse().command {
        Command::Auth(args) => run_auth(args).await,
        Command::Proxy(args) => run_proxy(args).await,
        Command::Agent(args) => run_agent(args).await,
        Command::Server(args) => run_server(args).await,
        Command::Start { config, check: true } => {
            let cfg = config::Config::load(&config)?;
            let roles: Vec<&str> = [
                ("auth", cfg.auth.enabled),
                ("proxy", cfg.proxy.enabled),
                ("server", cfg.server.enabled),
                ("agent", cfg.agent.enabled),
            ]
            .into_iter()
            .filter_map(|(r, on)| on.then_some(r))
            .collect();
            println!("{} is valid; roles: {}", config.display(), roles.join(", "));
            Ok(())
        }
        Command::Start { config, check: false } => run_start(&config).await,
    }
}

async fn open_auth(
    data_dir: &Path,
    cluster: &str,
    database: Option<&str>,
    web_url: Option<&str>,
    password_min_length: Option<usize>,
) -> Result<Arc<AuthService>> {
    std::fs::create_dir_all(data_dir).with_context(|| format!("create {}", data_dir.display()))?;
    let backend: Arc<dyn warp_backend::Backend> = match database {
        Some(url) if url.starts_with("postgres://") || url.starts_with("postgresql://") => {
            Arc::new(warp_backend::postgres::Postgres::open(url).await.context("connect to postgres")?)
        }
        Some(other) => bail!("unsupported database {other:?}; use a postgres:// URL or none for SQLite"),
        None => Arc::new(Sqlite::open(data_dir.join("auth.db")).await.context("open database")?),
    };
    let mut service = AuthService::open(backend, cluster).await?;
    if let Some(url) = web_url {
        service = service.with_web_url(url).context("console url for passkeys")?;
    }
    match warp_auth::kubernetes::InCluster::detect() {
        Ok(api) => {
            tracing::info!("running in Kubernetes; service account tokens may join");
            service = service.with_kubernetes(Arc::new(api));
        }
        Err(err) => tracing::debug!(%err, "kubernetes join is off"),
    }
    if let Some(chars) = password_min_length {
        service = service.with_min_password_length(chars);
    }
    Ok(Arc::new(service))
}

async fn run_auth(args: AuthArgs) -> Result<()> {
    let service = open_auth(
        &args.data_dir,
        &args.cluster,
        args.database.as_deref(),
        args.web_url.as_deref(),
        args.password_min_length,
    )
    .await?;
    let listener = tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("bind {}", args.listen))?;
    serve_auth(service, listener, args).await
}

/// Serves the API on a listener that is already bound, so other roles in
/// the process can join as soon as this is called.
async fn serve_auth(service: Arc<AuthService>, listener: tokio::net::TcpListener, args: AuthArgs) -> Result<()> {
    // Root users reach this service through their proxy and ours under the
    // cluster's trust names, so the certificate answers for them too.
    let names = with_cluster_names(&with_loopback(args.names), service.cluster());
    let remotes = Arc::new(warp_api::trust::RemoteClusters::default());
    // Users of the roots that trust us present certificates from their
    // clusters' user CAs; the listener learns those as trust is established.
    let issue = {
        let service = service.clone();
        let hostname = args.hostname.clone();
        move |extra: &[String]| -> Result<Arc<rustls::ServerConfig>, tls::TlsError> {
            let key = Key::generate();
            let certs = service
                .issue_host_certs(&[SystemRole::Auth], &hostname, &names, key.public())
                .map_err(|e| tls::TlsError::Config(e.to_string()))?;
            let chain = format!("{}{}", warp_ca::tls::pem(&certs.tls_cert_der), service.host_ca_tls_pem());
            let (user_ca, host_ca) = (service.user_ca_tls_pem(), service.host_ca_tls_pem());
            let mut cas: Vec<&str> = vec![&user_ca, &host_ca];
            cas.extend(extra.iter().map(String::as_str));
            let key_pem = key.pkcs8_pem().map_err(|e| tls::TlsError::Config(e.to_string()))?;
            tls::server_config(&chain, &key_pem, &cas, warp_api::ALPN_AUTH)
        }
    };
    let config = warp_api::trust::RefreshingTls::new(issue, remotes.clone())?;
    tokio::spawn({
        let config = config.clone();
        async move {
            loop {
                tokio::time::sleep(warp_auth::HOST_CERT_TTL / 2).await;
                if let Err(err) = config.renew() {
                    tracing::warn!(error = %err, "could not renew the auth service certificate");
                }
            }
        }
    });
    tokio::spawn(warp_api::trust::watch_remotes(service.clone(), remotes.clone()));
    tokio::spawn(warp_api::trust::run_leaf(service.clone()));
    if let Some(name) = args.publish_ca_configmap.clone() {
        tokio::spawn(publish_ca(service.host_ca_tls_pem(), name));
    }

    tracing::info!(cluster = %service.cluster(), listen = %args.listen, hostname = %args.hostname, "auth service listening");
    let state = ApiState::new(service).with_web_url(args.web_url).with_remotes(remotes);
    let current = move || config.current();
    tls::serve_with(listener, current, router(Arc::new(state)), shutdown()).await?;
    Ok(())
}

/// Writes the host CA to a `ConfigMap` in this pod's namespace, retrying
/// until it lands: pods joining with service account tokens mount it.
async fn publish_ca(host_ca_pem: String, name: String) {
    let namespace = std::env::var("WARP_NAMESPACE").ok().or_else(|| {
        std::fs::read_to_string(format!("{}/namespace", warp_auth::kubernetes::SERVICE_ACCOUNT_DIR))
            .ok()
            .map(|s| s.trim().to_owned())
    });
    let Some(namespace) = namespace else {
        tracing::warn!("cannot publish the host CA: no namespace (WARP_NAMESPACE unset and not in a pod)");
        return;
    };
    let api = match warp_auth::kubernetes::InCluster::detect() {
        Ok(api) => api,
        Err(err) => {
            tracing::warn!(%err, "cannot publish the host CA");
            return;
        }
    };
    let data = std::collections::BTreeMap::from([("host-ca.pem".to_owned(), host_ca_pem)]);
    loop {
        match api.put_configmap(&namespace, &name, &data).await {
            Ok(()) => {
                tracing::info!(configmap = %name, %namespace, "host CA published");
                return;
            }
            Err(err) => tracing::warn!(error = %err, configmap = %name, "publishing the host CA failed; retrying"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

async fn run_proxy(args: ProxyArgs) -> Result<()> {
    // `kubectl` cannot set ALPN, so it reaches the proxy API under a fixed
    // server name; the certificate has to answer for it.
    let mut join = args.join.clone();
    // Siblings dial the peer address directly, so the certificate must
    // answer for it too.
    if let Some(peer_url) = &args.peer_url {
        let host = host_port(peer_url, 443)?;
        let host = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h).trim_matches(['[', ']']).to_owned();
        if !join.names.contains(&host) {
            join.names.push(host);
        }
    }
    // Root proxies reach this one under the cluster's trust names, so the
    // certificate must answer for them; that takes the cluster's name,
    // which the stored identity or the auth service knows.
    let cluster = match ServiceIdentity::load(&args.data_dir)?.map(|id| id.cluster()) {
        Some(cluster) if !cluster.is_empty() => cluster,
        _ => warp_api::Client::anonymous(&args.auth, &join_trust(&join)?)?.ca().await?.cluster,
    };
    join.names = with_cluster_names(&with_kube_name(&join.names), &cluster);
    let identity = join_or_load(&args.data_dir, &args.auth, &join, &args.hostname, vec![SystemRole::Proxy]).await?;

    let web = args.web_domain.clone().map(|domain| {
        let url = args.web_url.clone().unwrap_or_else(|| public_url(&domain, args.listen.port()));
        WebInfo { url, domain }
    });

    let renewable = Renewable::new(identity, Some(args.data_dir.clone()))?;
    keep_renewed(&renewable);
    let api_url = args.public_url.clone().unwrap_or_else(|| public_url(&args.hostname, args.listen.port()));
    let mut state = ProxyState::new(renewable, web.clone(), &api_url);
    if let Some(url) = &args.peer_url {
        let name = match &args.peer_name {
            Some(name) => name.clone(),
            None => nix::unistd::gethostname()?.to_string_lossy().into_owned(),
        };
        tracing::info!(peer = %name, %url, "peering with other proxies");
        state = state.with_peer(PeerInfo { name, url: url.clone() });
    }
    let state = Arc::new(state);
    tokio::spawn(state.clone().reap_forever());
    tokio::spawn(state.clone().watch_forever());
    tokio::spawn(state.clone().announce_forever());
    tokio::spawn(warp_proxy::uplink::run(state.clone(), warp_proxy::uplink::loopback_of(args.listen)));

    let web_side = match &web {
        Some(info) => {
            let (cert, key) = match (&args.web_cert, &args.web_key) {
                (Some(cert), Some(key)) => (read(cert)?, read(key)?),
                (None, None) => {
                    tracing::warn!(
                        "no --web-cert/--web-key given; using a self-signed certificate browsers will warn about"
                    );
                    let names = vec![info.domain.clone(), format!("*.{}", info.domain), "localhost".into()];
                    web::self_signed(&names)?
                }
                _ => bail!("--web-cert and --web-key go together"),
            };
            if args.web_plain_http {
                tracing::warn!(
                    url = %info.url,
                    "plain HTTP is accepted for the console; only a TLS-terminating load balancer may reach this port"
                );
            }
            Some((web::tls_config(&cert, &key)?, web::router(state.clone())))
        }
        None => None,
    };

    let listener = tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("bind {}", args.listen))?;
    tracing::info!(
        listen = %args.listen,
        hostname = %state.identity().hostname,
        console = web.as_ref().map_or("-", |w| w.url.as_str()),
        "proxy listening"
    );
    let tls_state = state.clone();
    let mux = Mux {
        proxy_tls: Box::new(move || tls_state.tls()),
        state: Some(state.clone()),
        cluster: cluster.clone(),
        proxy: warp_proxy::router(state),
        web: web_side,
        plain_http: args.web_plain_http,
        auth_addr: host_port(&args.auth, 443)?,
    };
    mux::serve(listener, mux, shutdown()).await?;
    Ok(())
}

/// `https://host[:port]` as `host:port`, for a raw TCP connection.
fn host_port(url: &str, default_port: u16) -> Result<String> {
    let rest = url.strip_prefix("https://").with_context(|| format!("{url:?} is not an https:// URL"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    let has_port = authority.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok());
    Ok(if has_port { authority.to_owned() } else { format!("{authority}:{default_port}") })
}

/// The origin browsers use for `domain` on `port`, without `:443`.
fn public_url(domain: &str, port: u16) -> String {
    if port == 443 { format!("https://{domain}") } else { format!("https://{domain}:{port}") }
}

/// The names the auth service's certificate answers for. Clients reach it
/// through the proxy's port under the proxy's names, so when the proxy runs
/// in this process those are added; a remote auth service lists them in
/// `auth.names` itself.
fn auth_names(cfg: &config::Config) -> Vec<String> {
    let mut names = cfg.auth.names.clone();
    if cfg.proxy.enabled {
        let proxy_host = cfg.proxy.hostname.clone().unwrap_or_else(|| "proxy".into());
        for name in std::iter::once(proxy_host).chain(cfg.proxy.join.names.iter().cloned()) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// `names` plus the server names a root proxy uses for this cluster.
fn with_cluster_names(names: &[String], cluster: &str) -> Vec<String> {
    let mut out = names.to_vec();
    for name in [warp_api::cluster_server_name(cluster), warp_api::kube_cluster_server_name(cluster)] {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Renews `renewable` in the background, and exits once its certificate
/// has expired: a restart joins again, where staying up would serve
/// nothing but TLS errors.
fn keep_renewed(renewable: &Arc<Renewable>) {
    let renewable = renewable.clone();
    tokio::spawn(async move {
        renewable.run().await;
        std::process::exit(1);
    });
}

/// `names` plus the server name `kubectl` expects.
fn with_kube_name(names: &[String]) -> Vec<String> {
    let mut out = names.to_vec();
    if !out.iter().any(|n| n == warp_api::KUBE_SERVER_NAME) {
        out.push(warp_api::KUBE_SERVER_NAME.to_owned());
    }
    out
}

async fn run_agent(args: AgentArgs) -> Result<()> {
    let (kube, apps) = build_targets(&args.targets, None)?;
    let targets: Vec<Target> = kube
        .into_iter()
        .map(Target::Kube)
        .chain(apps.into_iter().map(Target::App))
        .chain(build_databases(&args.targets)?.into_iter().map(|db| Target::Db(Arc::new(db))))
        .collect();
    if targets.is_empty() {
        bail!("an agent needs at least one --kube, --app or --db target");
    }
    let roles = Agent::roles_for(&targets);
    let (proxy, join) = match &args.join_url {
        Some(_) => (args.proxy.clone(), args.join.clone()),
        None => discover(&args.proxy, &args.join, &args.data_dir).await?,
    };
    let join_url = args.join_url.as_deref().unwrap_or(&proxy);
    let identity = join_or_load(&args.data_dir, join_url, &join, &args.hostname, roles).await?;
    let renewable = Renewable::new(identity, Some(args.data_dir.clone()))?;
    keep_renewed(&renewable);
    let agent = Arc::new(Agent::new(renewable.clone(), targets));
    tokio::spawn(agent.clone().heartbeat());
    for target in agent.targets() {
        tracing::info!(target, "serving");
    }
    tracing::info!(%proxy, "agent starting");
    tokio::select! {
        () = agent.run(&proxy) => {}
        () = shutdown() => {}
    }
    Ok(())
}

/// The SSH server: joins as `server`, listens on loopback, and tunnels that
/// listener out to the proxy under `ssh/<hostname>`.
async fn run_server(args: ServerArgs) -> Result<()> {
    let hostname = match args.hostname {
        Some(name) => name,
        None => nix::unistd::gethostname()?.to_string_lossy().into_owned(),
    };
    let (proxy, join) = match &args.join_url {
        Some(_) => (args.proxy.clone(), args.join.clone()),
        None => discover(&args.proxy, &args.join, &args.data_dir).await?,
    };
    let join_url = args.join_url.as_deref().unwrap_or(&proxy);
    let identity = join_or_load(&args.data_dir, join_url, &join, &hostname, vec![SystemRole::Server]).await?;
    let renewable = Renewable::new(identity, Some(args.data_dir.clone()))?;
    keep_renewed(&renewable);

    let policy = Policy::detect()?;
    match &policy {
        Policy::AnyUser => tracing::info!("running as root; any local user may be a login"),
        Policy::Only(user) => tracing::info!(%user, "running unprivileged; only this user may be a login"),
        Policy::Process => {}
    }
    let user_ca_ssh = renewable.client().ca().await.context("fetch the user CA")?.user_ssh;
    let user_cas = vec![warp_ca::PublicKey::from_openssh(&user_ca_ssh)?];
    let uploader = renewable.clone();
    let on_recording: warp_ssh::RecordingHook = Arc::new(move |done: warp_ssh::RecordingDone| {
        let client = uploader.client();
        tokio::spawn(async move {
            match upload_recording(&client, &done).await {
                Ok(id) => {
                    tracing::info!(%id, path = %done.path.display(), "recording uploaded");
                    let _ = std::fs::remove_file(&done.path);
                }
                Err(err) => {
                    tracing::warn!(error = %err, path = %done.path.display(), "recording kept locally; upload failed");
                }
            }
        });
    });
    let ssh = Arc::new(SshServer::new(SshServerConfig {
        host_key: host_key(&args.data_dir)?,
        user_cas,
        hostname: hostname.clone(),
        policy,
        recordings: args.recordings.clone(),
        on_recording: Some(on_recording),
    })?);
    let listener =
        tokio::net::TcpListener::bind(args.ssh_listen).await.with_context(|| format!("bind {}", args.ssh_listen))?;
    tokio::spawn(ssh.listen(listener));

    let mut labels = Labels::new();
    for spec in &args.labels {
        let (k, v) = spec.split_once('=').with_context(|| format!("--label {spec:?}: expected key=value"))?;
        labels.insert(k.to_owned(), v.to_owned());
    }
    let target = Target::Ssh { name: hostname.clone(), addr: args.ssh_listen.to_string(), labels };
    let agent = Arc::new(Agent::new(renewable.clone(), vec![target]));
    tokio::spawn(agent.clone().heartbeat());
    tracing::info!(%hostname, ssh = %args.ssh_listen, %proxy, recordings = ?args.recordings, "server starting");
    tokio::select! {
        () = agent.run(&proxy) => {}
        () = shutdown() => {}
    }
    Ok(())
}

/// `warpd start`: the roles a configuration file enables, together.
async fn run_start(path: &Path) -> Result<()> {
    use config::Config;
    let cfg = Config::load(path)?;
    let mut tasks: Vec<tokio::task::JoinHandle<Result<()>>> = Vec::new();

    let mut local_auth: Option<LocalAuth> = None;
    if cfg.auth.enabled {
        let (local, task) = start_local_auth(&cfg).await?;
        local_auth = Some(local);
        tasks.push(task);
    }

    let mint = |local: &Option<LocalAuth>| mint_token(local.as_ref().map(|l| l.service.clone()));
    let joins_locally = |join: &config::Join, remote: Option<&String>| joins_locally(local_auth.as_ref(), join, remote);
    let join_args = |join: &config::Join, remote: Option<&String>, minted: Option<String>| {
        join_args(local_auth.as_ref(), join, remote, minted)
    };
    let local_auth_url = local_auth.as_ref().map(|l| l.url.clone());
    let proxy_listen = cfg.proxy.listen.unwrap_or_else(|| "0.0.0.0:3080".parse().expect("static address"));
    let local_proxy = cfg.proxy.enabled.then(|| format!("https://127.0.0.1:{}", proxy_listen.port()));

    if cfg.proxy.enabled {
        let web = cfg.proxy.web.as_ref();
        let auth = cfg.proxy.auth.clone().or_else(|| local_auth_url.clone()).context("proxy.auth is required")?;
        let args = ProxyArgs {
            data_dir: cfg.data_dir.join("proxy"),
            listen: proxy_listen,
            hostname: cfg.proxy.hostname.clone().unwrap_or_else(|| "proxy".into()),
            public_url: cfg.proxy.public_url.clone(),
            join: join_args(&cfg.proxy.join, cfg.proxy.auth.as_ref(), mint(&local_auth).await?)?,
            auth,
            web_domain: web.map(|w| w.domain.clone()),
            web_url: web.and_then(|w| w.url.clone()),
            web_cert: web.and_then(|w| w.cert_file.clone()),
            web_key: web.and_then(|w| w.key_file.clone()),
            web_plain_http: web.is_some_and(|w| w.plain_http),
            // A pod learns its own address only at run time, so the
            // environment may supply what the file cannot.
            peer_url: cfg
                .proxy
                .peer_url
                .clone()
                .or_else(|| std::env::var("WARP_PEER_URL").ok().filter(|v| !v.is_empty())),
            peer_name: cfg
                .proxy
                .peer_name
                .clone()
                .or_else(|| std::env::var("WARP_PEER_NAME").ok().filter(|v| !v.is_empty())),
        };
        tasks.push(tokio::spawn(run_proxy(args)));
    }
    if cfg.server.enabled {
        let proxy = cfg.server.proxy.clone().or_else(|| local_proxy.clone()).context("server.proxy is required")?;
        let args = ServerArgs {
            data_dir: cfg.data_dir.join("server"),
            proxy,
            hostname: cfg.server.hostname.clone(),
            ssh_listen: cfg.server.ssh_listen.unwrap_or_else(|| "127.0.0.1:3022".parse().expect("static address")),
            labels: cfg.server.labels.iter().map(|(k, v)| format!("{k}={v}")).collect(),
            recordings: cfg.server.recordings.clone(),
            join: join_args(&cfg.server.join, cfg.server.proxy.as_ref(), mint(&local_auth).await?)?,
            join_url: joins_locally(&cfg.server.join, cfg.server.proxy.as_ref())?
                .then(|| local_auth_url.clone())
                .flatten(),
        };
        tasks.push(tokio::spawn(run_server(args)));
    }
    if cfg.agent.enabled {
        let proxy = cfg.agent.proxy.clone().or_else(|| local_proxy.clone()).context("agent.proxy is required")?;
        let args = AgentArgs {
            data_dir: cfg.data_dir.join("agent"),
            proxy,
            hostname: cfg.agent.hostname.clone().unwrap_or_else(|| "agent".into()),
            join: join_args(&cfg.agent.join, cfg.agent.proxy.as_ref(), mint(&local_auth).await?)?,
            targets: targets_from(&cfg.agent.kube, &cfg.agent.apps, &cfg.agent.databases)?,
            join_url: joins_locally(&cfg.agent.join, cfg.agent.proxy.as_ref())?
                .then(|| local_auth_url.clone())
                .flatten(),
        };
        tasks.push(tokio::spawn(run_agent(args)));
    }
    // The first role to stop takes the process down, so an orchestrator
    // restarts it with every role; a dead role is never left unnoticed.
    let mut set = tokio::task::JoinSet::new();
    for task in tasks {
        set.spawn(task);
    }
    let first = set.join_next().await.context("no roles")?.context("role task")?.context("role task")?;
    set.abort_all();
    first
}

/// Tokens are single-use, so each colocated role gets its own.
async fn mint_token(service: Option<Arc<AuthService>>) -> Result<Option<String>> {
    match service {
        Some(service) => {
            let all = vec![SystemRole::Proxy, SystemRole::Server, SystemRole::Kube, SystemRole::App, SystemRole::Db];
            Ok(Some(service.create_token(all, std::time::Duration::from_secs(600)).await?))
        }
        None => Ok(None),
    }
}

/// A role next to the local auth service joins it directly over loopback
/// with a minted token, even when it tunnels to a proxy elsewhere; one
/// given a token of its own, or with no auth service here, joins where its
/// `proxy` (or `auth`, for the proxy) points.
fn joins_locally(local: Option<&LocalAuth>, join: &config::Join, remote: Option<&String>) -> Result<bool> {
    Ok(local.is_some() && (remote.is_none() || (join.token()?.is_none() && join.method == JoinMethod::Token)))
}

fn join_args(
    local: Option<&LocalAuth>,
    join: &config::Join,
    remote: Option<&String>,
    minted: Option<String>,
) -> Result<JoinArgs> {
    let (ca, token) = match (local, joins_locally(local, join, remote)?) {
        (Some(local), true) => (Some(local.ca_path.clone()), minted),
        _ => (join.ca_file.clone(), join.token()?),
    };
    Ok(JoinArgs {
        ca,
        ca_pin: join.ca_pin.clone(),
        token,
        join_method: join.method,
        kubernetes_token_file: join
            .kubernetes_token_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(warp_auth::kubernetes::JOIN_TOKEN_FILE)),
        names: join.names.clone(),
    })
}

/// The auth service running in this process, for colocated roles to join.
struct LocalAuth {
    url: String,
    ca_path: PathBuf,
    service: Arc<AuthService>,
}

/// Opens the store, binds the listener and serves the API; the CA is
/// written next to the data so roles in this process can trust it.
async fn start_local_auth(cfg: &config::Config) -> Result<(LocalAuth, tokio::task::JoinHandle<Result<()>>)> {
    let listen = cfg.auth.listen.unwrap_or_else(|| "0.0.0.0:3025".parse().expect("static address"));
    let data_dir = cfg.data_dir.join("auth");
    let database = std::env::var("WARP_DATABASE").ok().or_else(|| cfg.auth.database.clone());
    let proxy_port = cfg.proxy.listen.map_or(3080, |l| l.port());
    let web_url =
        cfg.auth.web_url.clone().or_else(|| {
            cfg.proxy.web.as_ref().map(|w| w.url.clone().unwrap_or_else(|| public_url(&w.domain, proxy_port)))
        });
    let service =
        open_auth(&data_dir, &cfg.cluster, database.as_deref(), web_url.as_deref(), cfg.auth.password_min_length)
            .await?;
    service
        .seed_tokens(cfg.auth.tokens.iter().map(config::BootstrapToken::to_token).collect())
        .await
        .context("auth.tokens")?;
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("bind {listen}"))?;
    let port = listener.local_addr()?.port();
    let ca_path = cfg.data_dir.join("host-ca.pem");
    std::fs::write(&ca_path, service.host_ca_tls_pem()).with_context(|| format!("write {}", ca_path.display()))?;
    let args = AuthArgs {
        data_dir,
        cluster: cfg.cluster.clone(),
        listen,
        hostname: cfg.auth.hostname.clone().unwrap_or_else(|| "auth".into()),
        names: auth_names(cfg),
        database,
        web_url,
        password_min_length: cfg.auth.password_min_length,
        publish_ca_configmap: cfg.auth.publish_ca_configmap.clone(),
    };
    let local = LocalAuth { url: format!("https://127.0.0.1:{port}"), ca_path, service: service.clone() };
    Ok((local, tokio::spawn(serve_auth(service, listener, args))))
}

/// Kubernetes clusters, apps and databases from the configuration, in the
/// form the flags take, so both paths build targets the same way.
fn targets_from(kube: &[config::Kube], apps: &[config::App], databases: &[config::Database]) -> Result<TargetArgs> {
    let mut args = TargetArgs {
        kube: Vec::new(),
        kube_in_cluster: None,
        kube_labels: Vec::new(),
        apps: Vec::new(),
        app_public: Vec::new(),
        app_labels: Vec::new(),
        app_insecure_upstream: apps.iter().any(|a| a.insecure_upstream),
        databases: Vec::new(),
        db_labels: Vec::new(),
        db_admins: Vec::new(),
        db_admin_databases: Vec::new(),
        db_cas: Vec::new(),
        db_insecure: Vec::new(),
    };
    for d in databases {
        args.databases.push(format!("{}={}://{}", d.name, d.protocol.as_str(), d.uri));
        args.db_labels.extend(config::label_flags(&d.name, &d.labels));
        if let Some(admin) = &d.admin_user {
            args.db_admins.push(format!("{}={admin}", d.name));
        }
        if let Some(database) = &d.admin_db {
            args.db_admin_databases.push(format!("{}={database}", d.name));
        }
        if let Some(ca) = &d.ca_file {
            args.db_cas.push(format!("{}={}", d.name, ca.display()));
        }
        if d.insecure_tls {
            args.db_insecure.push(d.name.clone());
        }
    }
    for k in kube {
        if k.in_cluster {
            args.kube_in_cluster = Some(k.name.clone());
        } else {
            args.kube.push(k.flag()?);
        }
        args.kube_labels.extend(config::label_flags(&k.name, &k.labels));
    }
    for a in apps {
        args.apps.push(format!("{}={}", a.name, a.uri));
        if let Some(public) = &a.public_addr {
            args.app_public.push(format!("{}={public}", a.name));
        }
        args.app_labels.extend(config::label_flags(&a.name, &a.labels));
    }
    Ok(args)
}

/// Hands a finished recording to the auth service under a fresh id.
async fn upload_recording(client: &warp_api::Client, done: &warp_ssh::RecordingDone) -> Result<String> {
    let cast = tokio::fs::read(&done.path).await.with_context(|| format!("read {}", done.path.display()))?;
    let id = format!("{}-{:08x}", done.started.format("%Y%m%dT%H%M%SZ"), rand::random::<u32>());
    let recording = warp_types::Recording {
        metadata: warp_types::Metadata::new(&id),
        spec: warp_types::RecordingSpec {
            user: done.user.clone(),
            login: done.login.clone(),
            server: done.host.clone(),
            started: done.started,
            ended: done.ended,
            cols: done.cols,
            rows: done.rows,
            bytes: cast.len() as u64,
        },
    };
    client.upload_recording(&recording, &cast).await?;
    Ok(id)
}

/// The SSH host key, created on first run and kept so clients can pin it.
fn host_key(data_dir: &Path) -> Result<Key> {
    let path = data_dir.join("ssh_host_key");
    if path.exists() {
        return Ok(Key::from_seed_base64(read(&path)?.trim())?);
    }
    let key = Key::generate();
    let pair = key.to_key_pair();
    write_private(&path, pair.private.as_deref().unwrap_or_default())?;
    Ok(key)
}

fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

/// The identity saved from an earlier join, or a fresh join at `url`: the
/// auth service for the proxy, the proxy for everything else.
async fn join_or_load(
    data_dir: &Path,
    url: &str,
    join: &JoinArgs,
    hostname: &str,
    roles: Vec<SystemRole>,
) -> Result<ServiceIdentity> {
    // A stored identity is reused unless it has expired or was joined with
    // another hostname, fewer roles or fewer names than the configuration
    // now asks for, none of which a renewal can change; then only a new
    // join will do.
    let wanted_names = with_loopback(join.names.clone());
    let covers = |id: &ServiceIdentity| {
        id.hostname == hostname
            && roles.iter().all(|r| id.roles.contains(r))
            && wanted_names.iter().all(|n| id.names.contains(n))
    };
    match ServiceIdentity::load(data_dir)? {
        Some(identity) if !identity.is_expired() && covers(&identity) => Ok(identity),
        existing => {
            let Some(token) = join.token.as_deref() else {
                bail!(match existing {
                    Some(id) if id.is_expired() => "the stored identity has expired; join again with --token",
                    Some(id) => {
                        return Err(anyhow::anyhow!(
                            "the stored identity ({} with roles {:?} and names {:?}) does not cover {hostname} with roles {roles:?} and names {wanted_names:?}; join again with --token",
                            id.hostname,
                            id.roles,
                            id.names
                        ));
                    }
                    None => "no identity yet; join with --token",
                });
            };
            let trust = join_trust(join)?;
            let identity = match join.join_method {
                JoinMethod::Token => ServiceIdentity::join(url, &trust, token, roles, hostname, wanted_names).await?,
                JoinMethod::Iam => ServiceIdentity::join_iam(url, &trust, token, roles, hostname, wanted_names).await?,
                JoinMethod::Kubernetes => {
                    let sa_token = warp_auth::kubernetes::read_token(&join.kubernetes_token_file)?;
                    ServiceIdentity::join_kubernetes(url, &trust, token, roles, hostname, wanted_names, &sa_token)
                        .await?
                }
            };
            identity.save(data_dir)?;
            tracing::info!(hostname = %identity.hostname, roles = ?identity.roles, "joined the cluster");
            Ok(identity)
        }
    }
}

fn build_targets(args: &TargetArgs, web_domain: Option<&str>) -> Result<(Vec<KubeUpstream>, Vec<AppUpstream>)> {
    let kube_labels = parse_labels(&args.kube_labels, "--kube-label")?;
    let mut kube = Vec::new();
    for spec in &args.kube {
        let (name, rest) =
            spec.split_once('=').with_context(|| format!("--kube {spec:?}: expected NAME=KUBECONFIG[@CONTEXT]"))?;
        let (path, context) = rest.rsplit_once('@').map_or((rest, None), |(p, c)| (p, Some(c)));
        let labels = kube_labels.get(name).cloned().unwrap_or_default();
        kube.push(KubeUpstream::from_kubeconfig(name, Path::new(path), context, labels)?);
    }
    if let Some(name) = &args.kube_in_cluster {
        kube.push(KubeUpstream::in_cluster(name, kube_labels.get(name.as_str()).cloned().unwrap_or_default())?);
    }

    let app_labels = parse_labels(&args.app_labels, "--app-label")?;
    let public: HashMap<&str, &str> = args
        .app_public
        .iter()
        .map(|s| s.split_once('=').with_context(|| format!("--app-public {s:?}: expected NAME=HOST")))
        .collect::<Result<_>>()?;
    let mut apps = Vec::new();
    for spec in &args.apps {
        let (name, uri) = spec.split_once('=').with_context(|| format!("--app {spec:?}: expected NAME=URI"))?;
        let public_addr = match (public.get(name), web_domain) {
            (Some(host), _) => Some((*host).to_owned()),
            (None, Some(domain)) => Some(format!("{name}.{domain}")),
            (None, None) => None,
        };
        let labels = app_labels.get(name).cloned().unwrap_or_default();
        apps.push(AppUpstream::new(name, uri, public_addr, labels, args.app_insecure_upstream)?);
    }
    Ok((kube, apps))
}

fn build_databases(args: &TargetArgs) -> Result<Vec<DbUpstream>> {
    let labels = parse_labels(&args.db_labels, "--db-label")?;
    let pairs = |specs: &'_ [String], flag: &str| -> Result<HashMap<String, String>> {
        specs
            .iter()
            .map(|s| {
                let (name, value) = s.split_once('=').with_context(|| format!("{flag} {s:?}: expected NAME=VALUE"))?;
                Ok((name.to_owned(), value.to_owned()))
            })
            .collect()
    };
    let admins = pairs(&args.db_admins, "--db-admin")?;
    let admin_databases = pairs(&args.db_admin_databases, "--db-admin-database")?;
    let cas = pairs(&args.db_cas, "--db-ca")?;
    let mut databases = Vec::new();
    for spec in &args.databases {
        let (name, uri) = spec.split_once('=').with_context(|| format!("--db {spec:?}: expected NAME=HOST[:PORT]"))?;
        let (protocol, uri) = match uri.split_once("://") {
            Some((scheme, rest)) => (scheme.parse().map_err(|e: String| anyhow::anyhow!("--db {spec:?}: {e}"))?, rest),
            None => (DatabaseProtocol::Postgres, uri),
        };
        let options = DbOptions {
            admin_user: admins.get(name).cloned(),
            admin_database: admin_databases.get(name).cloned(),
            ca_pem: cas.get(name).map(|path| read(Path::new(path))).transpose()?,
            insecure: args.db_insecure.iter().any(|n| n == name),
        };
        let labels = labels.get(name).cloned().unwrap_or_default();
        databases.push(DbUpstream::new(name, protocol, uri, labels, options)?);
    }
    Ok(databases)
}

/// How a first join verifies the cluster.
fn join_trust(join: &JoinArgs) -> Result<Trust> {
    Ok(match (&join.ca, &join.ca_pin) {
        (Some(path), _) => Trust::Ca(read(path)?),
        (None, Some(pin)) => Trust::Pin(pin.clone()),
        (None, None) => bail!("first join needs --ca-pin sha256:… (from `wctl ca pin`) or --ca <host-ca.pem>"),
    })
}

fn parse_join_method(s: &str) -> Result<JoinMethod, String> {
    s.parse()
}

/// Where to join and tunnel, and how to trust it. Without a CA or a pin the
/// cluster is found through `url` over its publicly trusted certificate, and
/// the host CA it hands out is what the join trusts.
async fn discover(url: &str, join: &JoinArgs, data_dir: &Path) -> Result<(String, JoinArgs)> {
    if join.ca.is_some() || join.ca_pin.is_some() {
        return Ok((url.to_owned(), join.clone()));
    }
    let found = warp_proxy::discover(url, data_dir).await?;
    Ok((found.api_url, JoinArgs { ca: Some(found.ca_path), ..join.clone() }))
}

fn with_loopback(mut names: Vec<String>) -> Vec<String> {
    for builtin in ["localhost", "127.0.0.1"] {
        if !names.iter().any(|n| n == builtin) {
            names.push(builtin.to_owned());
        }
    }
    names
}

fn parse_labels(specs: &[String], flag: &str) -> Result<HashMap<String, Labels>> {
    let mut out: HashMap<String, Labels> = HashMap::new();
    for spec in specs {
        let (target, pair) =
            spec.split_once(':').with_context(|| format!("{flag} {spec:?}: expected NAME:key=value"))?;
        let (key, value) = pair.split_once('=').with_context(|| format!("{flag} {spec:?}: expected NAME:key=value"))?;
        out.entry(target.to_owned()).or_default().insert(key.to_owned(), value.to_owned());
    }
    Ok(out)
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}

/// SIGINT or SIGTERM: what a terminal and an orchestrator send.
async fn shutdown() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(term) => term,
        Err(err) => {
            tracing::warn!(error = %err, "cannot listen for SIGTERM");
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down");
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_auth_service_answers_for_the_proxy_names_it_shares_a_process_with() {
        let cfg: config::Config = serde_yaml_ng::from_str(
            "auth: {enabled: true, names: [warp-auth]}\nproxy: {enabled: true, hostname: warp.example, names: [warp.example, warp]}\n",
        )
        .unwrap();
        assert_eq!(auth_names(&cfg), ["warp-auth", "warp.example", "warp"]);
        let alone: config::Config = serde_yaml_ng::from_str("auth: {enabled: true, names: [a]}\n").unwrap();
        assert_eq!(auth_names(&alone), ["a"]);
    }

    #[test]
    fn kube_name_is_added_once() {
        let names = with_kube_name(&["warp.example".into()]);
        assert_eq!(names, ["warp.example", "kube.warp.local"]);
        assert_eq!(with_kube_name(&names), names);
    }

    #[test]
    fn host_port_defaults_the_port() {
        assert_eq!(host_port("https://auth.example", 443).unwrap(), "auth.example:443");
        assert_eq!(host_port("https://127.0.0.1:3025/", 443).unwrap(), "127.0.0.1:3025");
        assert!(host_port("http://x", 443).is_err());
        assert_eq!(public_url("warp.example", 443), "https://warp.example");
        assert_eq!(public_url("warp.example", 3080), "https://warp.example:3080");
    }
}
