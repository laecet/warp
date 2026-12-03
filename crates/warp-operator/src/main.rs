//! The Kubernetes operator: watches `WarpUser`, `WarpRole`,
//! `WarpOidcConnector`, `WarpSamlConnector` and `WarpJoinToken` resources
//! and keeps the auth service in step with them. It joins the cluster as the
//! `operator` service role, with a token or AWS credentials, and renews its
//! certificate like any other service.

mod crds;
mod sync;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use futures::StreamExt;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::finalizer::{Event as Finalizer, finalizer};
use kube::runtime::watcher;
use kube::{Api, Client as KubeClient, ResourceExt};
use serde_json::json;
use warp_api::client::Trust;
use warp_proxy::{Renewable, ServiceIdentity};
use warp_types::{JoinMethod, Kind, SystemRole};

use crate::crds::{
    JoinTokenStatus, SyncStatus, WarpJoinToken, WarpOidcConnector, WarpRole, WarpSamlConnector, WarpUser,
};

const FINALIZER: &str = "warp.dev/cleanup";
const MANAGER: &str = "warp-operator";

#[derive(Parser)]
#[command(name = "warp-operator", version, about = "Reconciles Warp resources declared in Kubernetes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
// `Run` carries every flag; `Crds` none. Boxing them would only move the flags.
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Print the `CustomResourceDefinition`s.
    Crds,
    /// Run the controllers.
    Run {
        #[arg(long, env = "WARP_DATA_DIR", default_value = "/var/lib/warp-operator")]
        data_dir: PathBuf,
        /// The cluster's proxy or console, e.g. `https://warp.example`; the
        /// auth service is reached through it. Without `--ca` or `--ca-pin`
        /// it is asked over its publicly trusted certificate for the host CA
        /// and the API address, the way `wsh login` finds a cluster.
        #[arg(long, env = "WARP_PROXY")]
        proxy: String,
        #[arg(long, env = "WARP_CA_FILE")]
        ca: Option<PathBuf>,
        /// Pin of the cluster's host CA, `sha256:…` from `wctl ca pin`, instead of the file.
        #[arg(long, env = "WARP_CA_PIN")]
        ca_pin: Option<String>,
        /// Join token; with `--join-method iam` the iam token's name, which is not secret.
        #[arg(long, env = "WARP_TOKEN")]
        token: Option<String>,
        #[arg(long, env = "WARP_TOKEN_FILE")]
        token_file: Option<PathBuf>,
        /// How to prove the token: `token` (knowing it), `iam` (AWS credentials)
        /// or `kubernetes` (this pod's service account), the last two checked
        /// against the token's allow rules.
        #[arg(long, env = "WARP_JOIN_METHOD", default_value = "token")]
        join_method: JoinMethod,
        /// With `--join-method kubernetes`: the token projected for the cluster.
        #[arg(long, env = "WARP_KUBERNETES_TOKEN_FILE", default_value = "/var/run/secrets/warp/token")]
        kubernetes_token_file: PathBuf,
        #[arg(long, env = "WARP_HOSTNAME", default_value = "operator")]
        hostname: String,
        /// Namespace whose resources are reconciled. Resources map to Warp
        /// names one to one, so one namespace owns them.
        #[arg(long, env = "WARP_NAMESPACE", required_unless_present = "all_namespaces")]
        namespace: Option<String>,
        /// Watch every namespace; only safe when a single namespace holds Warp resources.
        #[arg(long, env = "WARP_ALL_NAMESPACES")]
        all_namespaces: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).init();
    match Cli::parse().command {
        Command::Crds => {
            print!("{}", crds::crd_yaml()?);
            Ok(())
        }
        Command::Run {
            data_dir,
            proxy,
            ca,
            ca_pin,
            token,
            token_file,
            join_method,
            kubernetes_token_file,
            hostname,
            namespace,
            all_namespaces,
        } => {
            let namespace = if all_namespaces { None } else { namespace };
            let token = match (token, token_file) {
                (Some(t), _) => Some(t),
                (None, Some(path)) => Some(read(&path)?.trim().to_owned()),
                (None, None) => None,
            };
            let identity = match ServiceIdentity::load(&data_dir)? {
                Some(identity) if !identity.is_expired() => identity,
                _ => {
                    let Some(token) = token else { bail!("no identity yet; join with --token or --token-file") };
                    let (url, trust) = match (ca, ca_pin) {
                        (Some(path), _) => (proxy, Trust::Ca(read(&path)?)),
                        (None, Some(pin)) => (proxy, Trust::Pin(pin)),
                        (None, None) => {
                            let found = warp_proxy::discover(&proxy, &data_dir).await?;
                            (found.api_url, Trust::Ca(read(&found.ca_path)?))
                        }
                    };
                    let roles = vec![SystemRole::Operator];
                    let identity = match join_method {
                        JoinMethod::Token => {
                            ServiceIdentity::join(&url, &trust, &token, roles, &hostname, vec![]).await?
                        }
                        JoinMethod::Iam => {
                            ServiceIdentity::join_iam(&url, &trust, &token, roles, &hostname, vec![]).await?
                        }
                        JoinMethod::Kubernetes => {
                            let sa_token = read(&kubernetes_token_file)?.trim().to_owned();
                            if sa_token.is_empty() {
                                bail!("{} is empty", kubernetes_token_file.display());
                            }
                            ServiceIdentity::join_kubernetes(&url, &trust, &token, roles, &hostname, vec![], &sa_token)
                                .await?
                        }
                    };
                    identity.save(&data_dir)?;
                    tracing::info!(hostname = %identity.hostname, "joined the cluster");
                    identity
                }
            };
            let renewable = Renewable::new(identity, Some(data_dir))?;
            // Once its certificate has expired, only a restart joins again.
            let renewing = renewable.clone();
            tokio::spawn(async move {
                renewing.run().await;
                std::process::exit(1);
            });
            run(renewable, namespace).await
        }
    }
}

fn read(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))
}

struct Ctx {
    warp: Arc<Renewable>,
    kube: KubeClient,
}

async fn run(warp: Arc<Renewable>, namespace: Option<String>) -> Result<()> {
    let kube = KubeClient::try_default().await.context("connect to kubernetes")?;
    let ctx = Arc::new(Ctx { warp, kube: kube.clone() });
    let api = |ns: &Option<String>| match ns {
        Some(ns) => (
            Api::<WarpUser>::namespaced(kube.clone(), ns),
            Api::<WarpRole>::namespaced(kube.clone(), ns),
            Api::<WarpOidcConnector>::namespaced(kube.clone(), ns),
            Api::<WarpSamlConnector>::namespaced(kube.clone(), ns),
            Api::<WarpJoinToken>::namespaced(kube.clone(), ns),
        ),
        None => (
            Api::<WarpUser>::all(kube.clone()),
            Api::<WarpRole>::all(kube.clone()),
            Api::<WarpOidcConnector>::all(kube.clone()),
            Api::<WarpSamlConnector>::all(kube.clone()),
            Api::<WarpJoinToken>::all(kube.clone()),
        ),
    };
    let (users, roles, connectors, saml_connectors, tokens) = api(&namespace);
    tracing::info!(namespace = namespace.as_deref().unwrap_or("*"), "operator running");
    let users = Controller::new(users, watcher::Config::default())
        .run(reconcile_user, error_policy, ctx.clone())
        .for_each(log_outcome);
    let roles = Controller::new(roles, watcher::Config::default())
        .run(reconcile_role, error_policy, ctx.clone())
        .for_each(log_outcome);
    let connectors = Controller::new(connectors, watcher::Config::default())
        .run(reconcile_connector, error_policy, ctx.clone())
        .for_each(log_outcome);
    let saml_connectors = Controller::new(saml_connectors, watcher::Config::default())
        .run(reconcile_saml_connector, error_policy, ctx.clone())
        .for_each(log_outcome);
    let tokens = Controller::new(tokens, watcher::Config::default())
        .run(reconcile_token, error_policy, ctx)
        .for_each(log_outcome);
    tokio::select! {
        () = users => {}
        () = roles => {}
        () = connectors => {}
        () = saml_connectors => {}
        () = tokens => {}
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}

async fn log_outcome<T: std::fmt::Debug, E: std::fmt::Display>(outcome: std::result::Result<T, E>) {
    match outcome {
        Ok(done) => tracing::debug!(?done, "reconciled"),
        Err(err) => tracing::warn!(error = %err, "reconcile failed"),
    }
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("warp api: {0}")]
    Warp(#[from] warp_api::ClientError),
    #[error("kubernetes: {0}")]
    Kube(#[from] kube::Error),
    #[error("{0}")]
    Other(String),
}

type ReconcileError = kube::runtime::finalizer::Error<Error>;

fn error_policy<K>(_obj: Arc<K>, err: &ReconcileError, _ctx: Arc<Ctx>) -> Action {
    tracing::warn!(error = %err, "retrying in 30s");
    Action::requeue(Duration::from_secs(30))
}

/// Applies or deletes the Warp resource for `obj` and writes the outcome
/// into its status; a finalizer makes deletion reach the auth service.
async fn reconcile_with<K>(
    api: Api<K>,
    obj: Arc<K>,
    ctx: Arc<Ctx>,
    apply: impl AsyncFn(&K) -> std::result::Result<(), Error>,
    kind: Kind,
) -> std::result::Result<Action, ReconcileError>
where
    K: kube::Resource<DynamicType = ()>
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
{
    let name = obj.name_any();
    finalizer(&api, FINALIZER, obj, |event| async {
        match event {
            Finalizer::Apply(obj) => {
                let result = apply(&obj).await;
                let status = match &result {
                    Ok(()) => SyncStatus { synced: true, last_error: None, observed_generation: obj.meta().generation },
                    Err(err) => SyncStatus {
                        synced: false,
                        last_error: Some(err.to_string()),
                        observed_generation: obj.meta().generation,
                    },
                };
                api.patch_status(&name, &PatchParams::apply(MANAGER), &Patch::Merge(json!({ "status": status })))
                    .await?;
                match result {
                    Ok(()) => {
                        tracing::info!(%kind, %name, "synced");
                        Ok(Action::requeue(Duration::from_secs(600)))
                    }
                    Err(err) => Err(err),
                }
            }
            Finalizer::Cleanup(_) => {
                match ctx.warp.client().delete_resource(kind, &name).await {
                    Ok(()) | Err(warp_api::ClientError::Api { status: axum::http::StatusCode::NOT_FOUND, .. }) => {}
                    Err(err) => return Err(Error::Warp(err)),
                }
                tracing::info!(%kind, %name, "deleted");
                Ok(Action::await_change())
            }
        }
    })
    .await
}

async fn reconcile_user(obj: Arc<WarpUser>, ctx: Arc<Ctx>) -> std::result::Result<Action, ReconcileError> {
    let api = Api::<WarpUser>::namespaced(ctx.kube.clone(), &obj.namespace().unwrap_or_default());
    let warp = ctx.warp.clone();
    reconcile_with(
        api,
        obj,
        ctx.clone(),
        async move |u: &WarpUser| {
            warp.client().apply_resource(Kind::User, &sync::user(&u.name_any(), &u.spec)).await?;
            Ok(())
        },
        Kind::User,
    )
    .await
}

async fn reconcile_role(obj: Arc<WarpRole>, ctx: Arc<Ctx>) -> std::result::Result<Action, ReconcileError> {
    let api = Api::<WarpRole>::namespaced(ctx.kube.clone(), &obj.namespace().unwrap_or_default());
    let warp = ctx.warp.clone();
    reconcile_with(
        api,
        obj,
        ctx.clone(),
        async move |r: &WarpRole| {
            warp.client().apply_resource(Kind::Role, &sync::role(&r.name_any(), &r.spec)).await?;
            Ok(())
        },
        Kind::Role,
    )
    .await
}

async fn reconcile_connector(
    obj: Arc<WarpOidcConnector>,
    ctx: Arc<Ctx>,
) -> std::result::Result<Action, ReconcileError> {
    let ns = obj.namespace().unwrap_or_default();
    let api = Api::<WarpOidcConnector>::namespaced(ctx.kube.clone(), &ns);
    let warp = ctx.warp.clone();
    let kube = ctx.kube.clone();
    reconcile_with(
        api,
        obj,
        ctx.clone(),
        async move |c: &WarpOidcConnector| {
            let secret = match &c.spec.client_secret_ref {
                Some(reference) => {
                    let secret = Api::<Secret>::namespaced(kube.clone(), &ns).get(&reference.name).await?;
                    let bytes = secret.data.and_then(|d| d.get(&reference.key).cloned()).ok_or_else(|| {
                        Error::Other(format!("secret {} has no key {}", reference.name, reference.key))
                    })?;
                    Some(String::from_utf8_lossy(&bytes.0).trim().to_owned())
                }
                None => None,
            };
            warp.client()
                .apply_resource(Kind::OidcConnector, &sync::connector(&c.name_any(), &c.spec, secret.as_deref()))
                .await?;
            Ok(())
        },
        Kind::OidcConnector,
    )
    .await
}

async fn reconcile_saml_connector(
    obj: Arc<WarpSamlConnector>,
    ctx: Arc<Ctx>,
) -> std::result::Result<Action, ReconcileError> {
    let ns = obj.namespace().unwrap_or_default();
    let api = Api::<WarpSamlConnector>::namespaced(ctx.kube.clone(), &ns);
    let warp = ctx.warp.clone();
    reconcile_with(
        api,
        obj,
        ctx.clone(),
        async move |c: &WarpSamlConnector| {
            warp.client().apply_resource(Kind::SamlConnector, &sync::saml_connector(&c.name_any(), &c.spec)).await?;
            Ok(())
        },
        Kind::SamlConnector,
    )
    .await
}

/// Mints a join token into the named Secret when it is missing; the Secret
/// carries the host CA too so joiners can verify the auth service.
async fn reconcile_token(obj: Arc<WarpJoinToken>, ctx: Arc<Ctx>) -> std::result::Result<Action, ReconcileError> {
    let ns = obj.namespace().unwrap_or_default();
    let api = Api::<WarpJoinToken>::namespaced(ctx.kube.clone(), &ns);
    finalizer(&api, FINALIZER, obj, |event| async {
        match event {
            Finalizer::Apply(obj) => mint_token(obj, ctx.clone()).await,
            Finalizer::Cleanup(obj) => {
                // The Secret goes with the owner; the token it holds must
                // be revoked too, or it stays usable until it expires.
                let secrets = Api::<Secret>::namespaced(ctx.kube.clone(), &ns);
                if let Some(secret) = secrets.get_opt(&obj.spec.secret_name).await?
                    && let Some(token) = secret.data.as_ref().and_then(|d| d.get("token"))
                {
                    let token = String::from_utf8_lossy(&token.0).trim().to_owned();
                    match ctx.warp.client().delete_resource(Kind::Token, &token).await {
                        Ok(()) | Err(warp_api::ClientError::Api { status: axum::http::StatusCode::NOT_FOUND, .. }) => {}
                        Err(err) => return Err(Error::Warp(err)),
                    }
                    tracing::info!(name = %obj.name_any(), "join token revoked");
                }
                Ok(Action::await_change())
            }
        }
    })
    .await
}

async fn mint_token(obj: Arc<WarpJoinToken>, ctx: Arc<Ctx>) -> std::result::Result<Action, Error> {
    let ns = obj.namespace().unwrap_or_default();
    let name = obj.name_any();
    let api = Api::<WarpJoinToken>::namespaced(ctx.kube.clone(), &ns);
    let secrets = Api::<Secret>::namespaced(ctx.kube.clone(), &ns);
    let result: std::result::Result<Option<String>, Error> = async {
        if secrets.get_opt(&obj.spec.secret_name).await?.is_some() {
            return Ok(None);
        }
        let roles: Vec<SystemRole> = obj
            .spec
            .roles
            .iter()
            .map(|r| warp_api::system_role(r).ok_or_else(|| Error::Other(format!("unknown role {r:?}"))))
            .collect::<std::result::Result<_, _>>()?;
        let ttl = humantime::parse_duration(&obj.spec.ttl).map_err(|e| Error::Other(format!("ttl: {e}")))?;
        let token = ctx.warp.client().create_token(roles, ttl.as_secs()).await?;
        let identity = ctx.warp.identity();
        let secret = Secret {
            metadata: kube::api::ObjectMeta {
                name: Some(obj.spec.secret_name.clone()),
                namespace: Some(ns.clone()),
                owner_references: Some(vec![k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
                    api_version: "warp.dev/v1alpha1".into(),
                    kind: "WarpJoinToken".into(),
                    name: name.clone(),
                    uid: obj.uid().unwrap_or_default(),
                    ..Default::default()
                }]),
                ..Default::default()
            },
            string_data: Some(
                [("token".to_owned(), token), ("host-ca.pem".to_owned(), identity.host_ca_pem.clone())].into(),
            ),
            ..Default::default()
        };
        secrets.create(&PostParams::default(), &secret).await?;
        Ok(Some((chrono::Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default()).to_rfc3339()))
    }
    .await;
    let status = match &result {
        Ok(Some(expires)) => JoinTokenStatus { synced: true, last_error: None, expires: Some(expires.clone()) },
        Ok(None) => JoinTokenStatus {
            synced: true,
            last_error: None,
            expires: obj.status.as_ref().and_then(|s| s.expires.clone()),
        },
        Err(err) => JoinTokenStatus { synced: false, last_error: Some(err.to_string()), expires: None },
    };
    api.patch_status(&name, &PatchParams::apply(MANAGER), &Patch::Merge(json!({ "status": status }))).await?;
    match result {
        Ok(Some(_)) => {
            tracing::info!(%name, secret = %obj.spec.secret_name, "join token minted");
            Ok(Action::requeue(Duration::from_secs(300)))
        }
        Ok(None) => Ok(Action::requeue(Duration::from_secs(300))),
        Err(err) => Err(err),
    }
}
