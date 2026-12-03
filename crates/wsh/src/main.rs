//! What people run: log in, see what they can reach, and connect.

mod db;
mod dev;
mod kube;
mod passkey;
mod profile;
mod ssh;
mod sso;
#[cfg(target_os = "macos")]
mod touchid;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use warp_api::client::Trust;
use warp_api::{Client, DEFAULT_LOGIN_TTL_SECS, LoginRequest};
use warp_ca::Key;
use warp_types::Kind;

use crate::profile::{Last, Method, Profile};

#[derive(Parser)]
#[command(name = "wsh", version, about = "Warp client")]
struct Cli {
    /// The cluster's proxy, e.g. `https://warp.example`; defaults to the profile used last.
    #[arg(long, env = "WARP_PROXY", global = true)]
    proxy: Option<String>,
    /// A trusted cluster to act in, reached through this one's proxy; `wsh clusters` lists them.
    #[arg(long, env = "WARP_CLUSTER", global = true)]
    cluster: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in and store certificates for this session; with no `--user`,
    /// `--sso` or `--web-login`, signs in the way the last login here did.
    Login {
        #[arg(long, default_value = "")]
        user: String,
        /// Host CA certificate (PEM) to verify the cluster with.
        #[arg(long)]
        ca: Option<std::path::PathBuf>,
        /// Pin of the cluster's host CA, `sha256:…` from `wctl ca pin`, for the first login.
        #[arg(long)]
        ca_pin: Option<String>,
        /// Certificate lifetime, e.g. `8h`; capped by your roles.
        #[arg(long, default_value = "8h")]
        ttl: String,
        /// Sign in through the browser with this single sign-on connector.
        #[arg(long)]
        sso: Option<String>,
        /// Sign in through the browser with password and passkey.
        #[arg(long)]
        web_login: bool,
        /// Console URL for the browser, when it is not the proxy itself.
        #[arg(long)]
        web: Option<String>,
    },
    /// Forget the stored certificates.
    Logout,
    /// Show who you are logged in as.
    Status,
    /// Second factors this machine holds: a Touch ID passkey on a Mac.
    #[command(subcommand)]
    Mfa(Mfa),
    /// List servers you may reach.
    Ls,
    /// List this cluster and the ones trust reaches.
    Clusters,
    /// List live sessions, yours and (if your roles allow) everyone's.
    Sessions,
    /// Applications.
    #[command(subcommand)]
    Apps(Apps),
    /// Kubernetes clusters.
    #[command(subcommand)]
    Kube(Kube),
    /// Databases.
    #[command(subcommand)]
    Db(Db),
    /// Open an SSH session to a server through the proxy: `wsh ssh [login@]host [command]`.
    Ssh {
        target: String,
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
        /// Force a terminal even when stdin is not one, as `ssh -tt`.
        #[arg(short = 't', long)]
        tty: bool,
        /// Local port forward, as `ssh -L`: `[bind:]port:host:hostport`. Repeatable.
        #[arg(short = 'L', long = "local-forward")]
        local_forwards: Vec<String>,
        /// Remote port forward, as `ssh -R`: `[bind:]port:host:hostport`. Repeatable.
        #[arg(short = 'R', long = "remote-forward")]
        remote_forwards: Vec<String>,
        /// Forward your SSH agent, as `ssh -A`; your roles must allow it.
        #[arg(short = 'A', long)]
        forward_agent: bool,
    },
    /// Transfer files with OpenSSH's `sftp` through the proxy: `wsh sftp [login@]host [sftp args]`.
    Sftp {
        target: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// `ProxyCommand` used by `wsh ssh`; not meant to be run by hand.
    #[command(hide = true)]
    ProxySsh {
        #[arg(long)]
        host: String,
        #[arg(long)]
        login: String,
    },
}

#[derive(Subcommand)]
enum Apps {
    /// List applications you may open.
    Ls,
    /// Start a browser session; prints the link to open.
    Login {
        /// Open this application directly instead of the portal.
        app: Option<String>,
    },
}

#[derive(Subcommand)]
enum Db {
    /// List databases you may reach.
    Ls,
    /// Remember which database user and database to use on a database.
    Login {
        /// The database, as `wsh db ls` names it.
        name: String,
        /// Database user to sign in as; your own name unless set.
        #[arg(long)]
        db_user: Option<String>,
        /// Database to open on the server; the one named after the user unless set.
        #[arg(long)]
        db_name: Option<String>,
    },
    /// Forget what `login` remembered.
    Logout { name: String },
    /// Open `psql` on a database: `wsh db connect NAME [-- psql args]`.
    Connect {
        name: String,
        #[arg(long)]
        db_user: Option<String>,
        #[arg(long)]
        db_name: Option<String>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Open a local port any client can connect to, until interrupted.
    Proxy {
        name: String,
        /// Local port; any free one unless set.
        #[arg(long, short, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        db_user: Option<String>,
        #[arg(long)]
        db_name: Option<String>,
    },
}

#[derive(Subcommand)]
enum Mfa {
    /// Enrol this Mac's Touch ID as a passkey for the user you are logged in as.
    AddTouchId {
        /// How the passkey is listed; "Touch ID" unless set.
        #[arg(long)]
        name: Option<String>,
    },
    /// Remove this Mac's Touch ID passkey, here and from the cluster.
    RmTouchId,
    /// List your passkeys.
    Ls,
}

#[derive(Subcommand)]
enum Kube {
    /// List Kubernetes clusters you may use.
    Ls,
    /// Write a kubeconfig context that goes through the Warp proxy.
    Login {
        /// The Kubernetes cluster, as `wsh kube ls` names it.
        name: String,
    },
    /// Develop inside a pod: swap a workload's container for your image, sync files both ways, open a shell.
    Up {
        /// The manifest; `.warp.yaml` in the working directory unless set.
        #[arg(short = 'f', long)]
        manifest: Option<std::path::PathBuf>,
    },
    /// Put the workload back the way it was before `up`.
    Down {
        #[arg(short = 'f', long)]
        manifest: Option<std::path::PathBuf>,
    },
    /// Whether the workload is in development mode, and which pod serves it.
    Status {
        #[arg(short = 'f', long)]
        manifest: Option<std::path::PathBuf>,
    },
    /// `ProxyCommand` used to reach a dev pod; not meant to be run by hand.
    #[command(hide = true)]
    DevProxy { name: String },
    /// Credential plugin run by kubectl for contexts `wsh kube login` wrote; not meant to be run by hand.
    #[command(hide = true)]
    Credentials { name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let proxy = cli.proxy.as_deref();
    let cluster = cli.cluster.as_deref();
    match cli.command {
        Command::Login { user, ca, ca_pin, ttl, sso, web_login, web } => {
            let target = resolve(proxy, ca.as_deref(), ca_pin.as_deref()).await?;
            let method = match (sso, web_login) {
                (Some(connector), _) => Method::Sso { connector },
                (None, true) => Method::WebLogin,
                (None, false) if !user.is_empty() => Method::Password,
                (None, false) => last_method(&target.api_url)?,
            };
            match method {
                Method::Sso { connector } => sso::login(target, &connector, web.as_deref(), &ttl).await,
                Method::WebLogin => {
                    let user = user_or_last(&user, &target.api_url)?;
                    sso::login_web(target, web.as_deref(), &ttl, &user).await
                }
                Method::Password => login(target, &user, &ttl).await,
            }
        }
        Command::Logout => {
            Profile::remove(proxy)?;
            println!("logged out");
            Ok(())
        }
        Command::Status => status(proxy).await,
        Command::Mfa(Mfa::AddTouchId { name }) => passkey::add_touch_id(proxy, name).await,
        Command::Mfa(Mfa::RmTouchId) => passkey::rm_touch_id(proxy).await,
        Command::Mfa(Mfa::Ls) => passkey::ls(proxy).await,
        Command::Ls => list(proxy, cluster, Kind::Server).await,
        Command::Clusters => clusters(proxy).await,
        Command::Sessions => list(proxy, cluster, Kind::Session).await,
        Command::Apps(Apps::Ls) => list(proxy, cluster, Kind::App).await,
        Command::Apps(Apps::Login { app }) => apps_login(proxy, app.as_deref()).await,
        Command::Db(Db::Ls) => list(proxy, cluster, Kind::Database).await,
        Command::Db(Db::Login { name, db_user, db_name }) => {
            db::login(proxy, cluster, &name, db_user.as_deref(), db_name.as_deref()).await
        }
        Command::Db(Db::Logout { name }) => db::logout(&name),
        Command::Db(Db::Connect { name, db_user, db_name, args }) => {
            db::connect(proxy, cluster, &name, db_user.as_deref(), db_name.as_deref(), &args).await
        }
        Command::Db(Db::Proxy { name, port, db_user, db_name }) => {
            db::proxy(proxy, cluster, &name, port, db_user.as_deref(), db_name.as_deref()).await
        }
        Command::Kube(Kube::Ls) => list(proxy, cluster, Kind::KubeCluster).await,
        Command::Kube(Kube::Login { name }) => kube::login(proxy, cluster, &name).await,
        Command::Kube(Kube::Credentials { name }) => kube::credentials(proxy, &name),
        Command::Kube(Kube::Up { manifest }) => dev::up(manifest.as_deref()).await,
        Command::Kube(Kube::Down { manifest }) => dev::down(manifest.as_deref()).await,
        Command::Kube(Kube::Status { manifest }) => dev::status(manifest.as_deref()).await,
        Command::Kube(Kube::DevProxy { name }) => match dev::dev_proxy(&name).await {
            // The stdin reader blocks a runtime thread; leave without waiting for it.
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("wsh kube dev-proxy: {err}");
                std::process::exit(1)
            }
        },
        Command::Ssh { target, command, tty, local_forwards, remote_forwards, forward_agent } => ssh::ssh(
            proxy,
            cluster,
            &target,
            &ssh::SshOptions {
                command: &command,
                tty,
                local_forwards: &local_forwards,
                remote_forwards: &remote_forwards,
                forward_agent,
            },
        ),
        Command::Sftp { target, args } => ssh::sftp(proxy, cluster, &target, &args),
        Command::ProxySsh { host, login } => ssh::proxy_ssh(proxy, cluster, &host, &login).await,
    }
}

/// The proxy URL as typed, with the scheme added when left out.
pub fn proxy_url(proxy: Option<&str>) -> Result<String> {
    let Some(url) = proxy else { bail!("--proxy https://<host> is required for login") };
    let url = url.trim_end_matches('/');
    Ok(if url.starts_with("https://") { url.to_owned() } else { format!("https://{url}") })
}

/// Where a login connects and what it trusts.
#[derive(Debug)]
pub struct Target {
    pub api_url: String,
    pub trust: Trust,
    /// The console, when `--proxy` named it or the cluster advertised one.
    pub web_url: Option<String>,
}

/// `--proxy` may be the proxy or the console. A CA file or pin is taken as
/// given; otherwise the CA kept from an earlier login to the same place is
/// reused, and failing that the console is asked, over its publicly trusted
/// certificate, which CA and which address the cluster uses.
pub async fn resolve(proxy: Option<&str>, ca: Option<&std::path::Path>, ca_pin: Option<&str>) -> Result<Target> {
    let last = Last::load()?;
    let url = match (proxy, &last) {
        (Some(_), _) => proxy_url(proxy)?,
        (None, Some(last)) => last.proxy_url.clone(),
        (None, None) => bail!("--proxy https://<host> is required for the first login"),
    };
    if let Some(path) = ca {
        let pem = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        return Ok(Target { api_url: url, trust: Trust::Ca(pem), web_url: None });
    }
    if let Some(pin) = ca_pin {
        return Ok(Target { api_url: url, trust: Trust::Pin(pin.to_owned()), web_url: None });
    }
    if let Ok((profile, _)) = Profile::load(Some(&url)) {
        return Ok(Target {
            api_url: profile.proxy_url,
            trust: Trust::Ca(profile.host_ca_pem),
            web_url: profile.web_url,
        });
    }
    // Logged out, but the same place as last time: its CA is still good.
    if let Some(last) = last
        && (last.proxy_url == url || last.web_url.as_deref() == Some(url.trim_end_matches('/')))
    {
        return Ok(Target { api_url: last.proxy_url, trust: Trust::Ca(last.host_ca_pem), web_url: last.web_url });
    }
    match Client::find(&url).await {
        Ok(found) => {
            Ok(Target { api_url: found.api_url, trust: Trust::Ca(found.host_ca_pem), web_url: Some(found.web_url) })
        }
        Err(err) => bail!(
            "first login to {url}: could not learn the cluster's certificate authority from it ({err}); when its console has no publicly trusted certificate, pass --ca-pin sha256:… (from `wctl ca pin`) or --ca <host-ca.pem> (from `wctl ca export host --format tls`)"
        ),
    }
}

/// `--user`, or who last logged in to this proxy.
fn user_or_last(user: &str, api_url: &str) -> Result<String> {
    if !user.is_empty() {
        return Ok(user.to_owned());
    }
    match Last::load()? {
        Some(last) if last.proxy_url == api_url => Ok(last.username),
        _ => bail!("--user <name> is required, or --sso <connector> to sign in through the browser"),
    }
}

/// How the last login to this proxy signed in.
fn last_method(api_url: &str) -> Result<Method> {
    Ok(Last::load()?.filter(|last| last.proxy_url == api_url).map_or_default(|last| last.method))
}

async fn login(target: Target, user: &str, ttl: &str) -> Result<()> {
    let user = &user_or_last(user, &target.api_url)?;
    let Target { api_url: proxy_url, trust, web_url } = target;
    let ttl_secs = humantime::parse_duration(ttl).context("invalid --ttl")?.as_secs().max(1);
    let client = Client::anonymous(&proxy_url, &trust)?;
    let key = Key::generate();
    let mut request = LoginRequest {
        username: user.to_owned(),
        password: String::new(),
        mfa_code: None,
        webauthn: None,
        public_key: key.public().to_base64(),
        ttl_secs: if ttl_secs == 0 { DEFAULT_LOGIN_TTL_SECS } else { ttl_secs },
    };
    // This machine's own passkey signs in by itself: Touch ID is both factors.
    if passkey::has_any(user)? {
        let options = client.passwordless_challenge(user).await?;
        request.webauthn = passkey::answer(user, &options)?;
    }
    if request.webauthn.is_none() {
        request.password = read_secret(&format!("password for {user}: "))?;
    }
    let certs = match client.login(&request).await {
        Ok(certs) => certs,
        Err(err) if err.is_mfa_required() => {
            let challenge = client.login_challenge(user, &request.password).await?;
            let local = match &challenge.webauthn {
                Some(options) => passkey::answer(user, options)?,
                None => None,
            };
            if local.is_some() {
                request.webauthn = local;
            } else if challenge.totp {
                let code = read_secret("second factor code: ")?;
                request.mfa_code = Some(code.trim().to_owned());
            } else {
                bail!(
                    "your second factor is a passkey this machine does not hold; `wsh mfa add-touch-id` enrols a Mac's Touch ID, or sign in through the browser with `wsh login --web-login`"
                );
            }
            client.login(&request).await?
        }
        Err(err) => return Err(err.into()),
    };
    let profile = Profile::from_login(&proxy_url, certs).with_web_url(web_url).with_method(Method::Password);
    let path = profile.save(&key.pkcs8_pem()?, &key.to_openssh_private()?)?;
    println!("logged in to cluster {} as {} until {}", profile.cluster, profile.username, profile.expires.to_rfc3339());
    println!("profile: {}", path.display());
    Ok(())
}

async fn status(proxy: Option<&str>) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    println!("proxy:    {}", profile.proxy_url);
    if let Some(web) = &profile.web_url {
        println!("console:  {web}");
    }
    println!("cluster:  {}", profile.cluster);
    println!("user:     {}", profile.username);
    println!("valid to: {}{}", profile.expires.to_rfc3339(), if profile.is_expired() { " (expired)" } else { "" });
    if !profile.is_expired() {
        let me = profile.client(&key)?.whoami().await?;
        println!("roles:    {}", me.identity.roles.join(", "));
    }
    Ok(())
}

async fn clusters(proxy: Option<&str>) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED).set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(["name", "role"]);
    for cluster in profile.client(&key)?.clusters().await? {
        let role = if cluster.role == "self" { "this cluster".to_owned() } else { cluster.role };
        table.add_row([cluster.name, role]);
    }
    println!("{table}");
    Ok(())
}

async fn list(proxy: Option<&str>, cluster: Option<&str>, kind: Kind) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let items = profile.client_for(&key, cluster).await?.list_resources(kind).await?;
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED).set_content_arrangement(ContentArrangement::Dynamic);
    match kind {
        Kind::Server => {
            table.set_header(["name", "hostname", "labels"]);
            for item in &items {
                table.add_row([
                    name(item),
                    item["spec"]["hostname"].as_str().unwrap_or_default().to_owned(),
                    labels(item),
                ]);
            }
        }
        Kind::Session => {
            table.set_header(["id", "user", "login", "target", "proxy", "started"]);
            for item in &items {
                let field = |f: &str| item["spec"][f].as_str().unwrap_or_default().to_owned();
                table.add_row([
                    name(item),
                    field("user"),
                    field("login"),
                    field("target"),
                    field("proxy"),
                    field("started"),
                ]);
            }
        }
        Kind::Database => {
            table.set_header(["name", "protocol", "labels"]);
            for item in &items {
                let protocol = item["spec"]["protocol"].as_str().unwrap_or_default().to_owned();
                table.add_row([name(item), protocol, labels(item)]);
            }
        }
        Kind::App => {
            table.set_header(["name", "address", "labels"]);
            for item in &items {
                let addr = item["spec"]["public_addr"].as_str().unwrap_or_default().to_owned();
                table.add_row([name(item), addr, labels(item)]);
            }
        }
        _ => {
            table.set_header(["name", "labels"]);
            for item in &items {
                table.add_row([name(item), labels(item)]);
            }
        }
    }
    println!("{table}");
    Ok(())
}

fn name(item: &serde_json::Value) -> String {
    item["metadata"]["name"].as_str().unwrap_or_default().to_owned()
}

fn labels(item: &serde_json::Value) -> String {
    item["metadata"]["labels"].as_object().map_or_default(|m| {
        m.iter().map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default())).collect::<Vec<_>>().join(", ")
    })
}

/// Prompts on the terminal, or reads one line from standard input when it
/// is not a terminal so scripts can pipe a secret in.
fn read_secret(prompt: &str) -> Result<String> {
    use std::io::{BufRead, IsTerminal};
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).context("read secret");
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).context("read secret from stdin")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// Trades the stored certificate for a browser session on the proxy and
/// prints the one-time link that completes it.
async fn apps_login(proxy: Option<&str>, app: Option<&str>) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let proxy = profile.proxy_url.clone();
    let response = profile
        .proxy_client(&key)?
        .http()
        .post(format!("{proxy}/v1/web/sessions"))
        .send()
        .await
        .context("reach the proxy")?;
    if !response.status().is_success() {
        bail!("proxy refused: {}", response.text().await.unwrap_or_default());
    }
    let session: warp_api::WebSessionResponse = response.json().await?;
    let web_url = session.web_url.clone().context("the proxy has no browser-facing side")?;
    let origin = match app {
        Some(name) => {
            let apps = profile.client(&key)?.list_resources(Kind::App).await?;
            let found = apps
                .iter()
                .find(|a| a["metadata"]["name"] == name)
                .with_context(|| format!("no app named {name:?}"))?;
            // Apps without an address of their own live under the console's host.
            match found["spec"]["public_addr"].as_str() {
                Some(addr) => format!("https://{addr}"),
                None => format!("https://{name}.{}", web_url.trim_start_matches("https://")),
            }
        }
        None => web_url,
    };
    let url = format!("{origin}{}?code={}", session.login_path, session.code);
    println!("open this link within two minutes:\n{url}");
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
        let _ = std::process::Command::new(opener)
            .arg(&url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    Ok(())
}
