//! The cluster as `kubectl` sees it, through whatever the kubeconfig
//! context says (a direct API server, or the Warp proxy after `wsh kube
//! login`), and port-forwards into the dev pod.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::core::v1::Pod;
pub use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, ListParams, LogParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::NAME_ANNOTATION;
use crate::manifest::WorkloadKind;

/// A client for the kubeconfig context `context`, or the current one when
/// `None`, with the context's name.
pub async fn client(context: Option<&str>) -> Result<(String, Client)> {
    // kube's rustls comes with aws-lc-rs too; one provider must be picked.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let kubeconfig = Kubeconfig::read().context("read the kubeconfig")?;
    let name = context
        .map(str::to_owned)
        .or_else(|| kubeconfig.current_context.clone())
        .context("the kubeconfig has no current context; pick one with kubectl or set `context:` in the manifest")?;
    let options = KubeConfigOptions { context: Some(name.clone()), ..KubeConfigOptions::default() };
    let config = kube::Config::from_custom_kubeconfig(kubeconfig, &options)
        .await
        .with_context(|| format!("kubeconfig context {name:?}"))?;
    let client = Client::try_from(config).context("kubernetes client")?;
    Ok((name, client))
}

/// A Deployment or `StatefulSet`, handled as JSON.
#[derive(Debug)]
pub struct Workload {
    api: Api<DynamicObject>,
    pub name: String,
}

impl Workload {
    pub fn new(client: Client, namespace: &str, kind: WorkloadKind, name: &str) -> Self {
        let resource = match kind {
            WorkloadKind::Deployment => ApiResource::erase::<Deployment>(&()),
            WorkloadKind::StatefulSet => ApiResource::erase::<StatefulSet>(&()),
        };
        Self { api: Api::namespaced_with(client, namespace, &resource), name: name.to_owned() }
    }

    pub async fn get(&self) -> Result<Value> {
        let object = self.api.get(&self.name).await.with_context(|| format!("get {}", self.name))?;
        Ok(serde_json::to_value(object)?)
    }

    /// Replaces the whole object; fails if it changed since `get`.
    pub async fn replace(&self, object: Value) -> Result<Value> {
        let object: DynamicObject = serde_json::from_value(object)?;
        let out = self
            .api
            .replace(&self.name, &PostParams::default(), &object)
            .await
            .with_context(|| format!("update {}", self.name))?;
        Ok(serde_json::to_value(out)?)
    }
}

/// What is known about the dev pod right now.
#[derive(Debug)]
pub struct PodState {
    pub name: String,
    pub ready: bool,
    /// Phase, with the reason a container is waiting when one is.
    pub summary: String,
    /// A container that already ran and exited: its name and exit code.
    pub crashed: Option<(String, i32)>,
    /// The SSH user CA the pod trusts.
    pub user_ca: Option<String>,
}

/// The newest pod of the workload (by `selector`) made for dev entry `name`.
pub async fn dev_pod(client: &Client, namespace: &str, selector: &str, name: &str) -> Result<Option<PodState>> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let list = pods.list(&ListParams::default().labels(selector)).await.context("list pods")?;
    let mut candidates: Vec<&Pod> = list
        .items
        .iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter(|p| p.metadata.annotations.as_ref().is_some_and(|a| a.get(NAME_ANNOTATION).is_some_and(|n| n == name)))
        .collect();
    candidates.sort_by_key(|p| std::cmp::Reverse(p.metadata.creation_timestamp.clone().map(|t| t.0)));
    Ok(candidates.first().map(|p| state_of(p)))
}

fn state_of(pod: &Pod) -> PodState {
    let status = pod.status.clone().unwrap_or_default();
    let phase = status.phase.clone().unwrap_or_default();
    let containers = status.container_statuses.clone().unwrap_or_default();
    let ready = phase == "Running" && !containers.is_empty() && containers.iter().all(|c| c.ready);
    let waiting = status
        .init_container_statuses
        .iter()
        .flatten()
        .chain(containers.iter())
        .find_map(|c| c.state.as_ref()?.waiting.as_ref()?.reason.clone());
    let summary = match waiting {
        Some(reason) => format!("{phase} ({reason})"),
        None => phase,
    };
    let crashed = containers.iter().find_map(|c| {
        let exit = c.last_state.as_ref()?.terminated.as_ref()?.exit_code;
        Some((c.name.clone(), exit))
    });
    let user_ca = pod
        .spec
        .iter()
        .flat_map(|s| s.containers.iter())
        .filter_map(|c| c.env.as_ref())
        .flatten()
        .find(|e| e.name == crate::USER_CA_ENV)
        .and_then(|e| e.value.clone());
    PodState {
        name: pod.metadata.name.clone().unwrap_or_default(),
        ready: ready && crashed.is_none(),
        summary,
        crashed,
        user_ca,
    }
}

/// The name of the dev pod trusting `user_ca` once it is running,
/// reporting what it is doing meanwhile; a pod from before a re-roll is
/// skipped.
pub async fn wait_for_dev_pod(
    client: &Client,
    namespace: &str,
    selector: &str,
    name: &str,
    user_ca: &str,
    mut report: impl FnMut(&str),
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    let mut last = String::new();
    loop {
        let line = match dev_pod(client, namespace, selector, name).await? {
            Some(pod) if pod.user_ca.as_deref() != Some(user_ca) => format!("{}: being replaced", pod.name),
            Some(pod) if pod.ready => return Ok(pod.name),
            Some(PodState { name: pod, crashed: Some((container, code)), .. }) => {
                let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
                let params = LogParams {
                    container: Some(container.clone()),
                    previous: true,
                    tail_lines: Some(5),
                    ..LogParams::default()
                };
                let logs = pods.logs(&pod, &params).await.unwrap_or_default();
                bail!("the dev container {container:?} in {pod} exited with status {code}:\n{}", logs.trim());
            }
            Some(pod) => format!("{}: {}", pod.name, pod.summary),
            None => "waiting for the pod to be created".to_owned(),
        };
        if line != last {
            report(&line);
            last = line;
        }
        if tokio::time::Instant::now() > deadline {
            bail!("the dev pod did not become ready in ten minutes");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

pub async fn pod(client: &Client, namespace: &str, name: &str) -> Result<Value> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    Ok(serde_json::to_value(pods.get(name).await.with_context(|| format!("get pod {name}"))?)?)
}

/// One connection to `port` inside `pod`.
pub async fn open(
    client: &Client,
    namespace: &str,
    pod: &str,
    port: u16,
) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let mut forwarder =
        pods.portforward(pod, &[port]).await.with_context(|| format!("port-forward {port} into {pod}"))?;
    let stream = forwarder.take_stream(port).context("port-forward stream")?;
    tokio::spawn(async move {
        if let Err(err) = forwarder.join().await {
            tracing::debug!(error = %err, port, "port-forward ended");
        }
    });
    Ok(stream)
}

/// A local port whose every connection becomes one into the pod.
#[derive(Debug)]
pub struct Listener {
    pub port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn listen(client: Client, namespace: String, pod: String, port: u16) -> Result<Listener> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let local = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else { break };
            let (client, namespace, pod) = (client.clone(), namespace.clone(), pod.clone());
            tokio::spawn(async move {
                match open(&client, &namespace, &pod, port).await {
                    Ok(mut stream) => {
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                    }
                    Err(err) => tracing::warn!(error = %err, port, "port-forward failed"),
                }
            });
        }
    });
    Ok(Listener { port: local, task })
}

/// Pipes standard input and output to `port` inside `pod`: an OpenSSH
/// `ProxyCommand`.
pub async fn pipe_stdio(client: &Client, namespace: &str, pod: &str, port: u16) -> Result<()> {
    let stream = open(client, namespace, pod, port).await?;
    let (mut from_pod, mut to_pod) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let up = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stdin.read(&mut buf).await?;
            if n == 0 {
                to_pod.shutdown().await?;
                return Ok::<_, std::io::Error>(());
            }
            to_pod.write_all(&buf[..n]).await?;
        }
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = from_pod.read(&mut buf).await?;
            if n == 0 {
                return Ok::<_, std::io::Error>(());
            }
            stdout.write_all(&buf[..n]).await?;
            stdout.flush().await?;
        }
    };
    tokio::select! {
        r = up => r?,
        r = down => r?,
    }
    Ok(())
}
