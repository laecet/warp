//! `.warp.yaml`: which workload to develop in and how.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// The file as written, next to the code it describes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Name of this entry; the workload's name unless set.
    pub name: Option<String>,
    /// Kubeconfig context; the current one unless set.
    pub context: Option<String>,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    /// `deployment/<name>` or `statefulset/<name>`; a bare name is a deployment.
    pub workload: String,
    /// Container to replace; the first one unless set.
    pub container: Option<String>,
    /// Development image; the container's own image unless set.
    pub image: Option<String>,
    /// What `wsh kube up` runs in the container; a login shell unless set.
    #[serde(default)]
    pub command: Vec<String>,
    /// Working directory of the container and of every session in it.
    pub workdir: Option<String>,
    /// `local:remote` pairs kept in sync both ways; local paths are
    /// relative to this file.
    #[serde(default)]
    pub sync: Vec<String>,
    /// Patterns left out of the sync, in syncthing's `.stignore` syntax.
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Ports to forward from this machine into the container, `local:remote`.
    #[serde(default)]
    pub forward: Vec<String>,
    /// Ports to forward from the container back here, `remote:local`.
    #[serde(default)]
    pub reverse: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    /// Unix login for the session; `root` if your certificate allows it,
    /// else its first login.
    pub login: Option<String>,
    /// Image the `warp-dev-remote` and `syncthing` binaries are copied
    /// from; this release of Warp unless set.
    pub tools_image: Option<String>,
}

fn default_namespace() -> String {
    "default".into()
}

/// The manifest with every default applied and paths made absolute.
#[derive(Clone, Debug)]
pub struct Dev {
    pub name: String,
    pub context: Option<String>,
    pub namespace: String,
    pub kind: WorkloadKind,
    pub workload: String,
    pub container: Option<String>,
    pub image: Option<String>,
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub sync: Vec<SyncPath>,
    pub ignore: Vec<String>,
    /// `ssh -L` specifications.
    pub forward: Vec<String>,
    /// `ssh -R` specifications.
    pub reverse: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub login: Option<String>,
    pub tools_image: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPath {
    /// Syncthing folder id, unique per entry.
    pub id: String,
    pub local: PathBuf,
    pub remote: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadKind {
    Deployment,
    StatefulSet,
}

impl FromStr for WorkloadKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "deployment" | "deploy" | "deployments" => Ok(Self::Deployment),
            "statefulset" | "sts" | "statefulsets" => Ok(Self::StatefulSet),
            other => bail!("unknown workload kind {other:?}; use deployment or statefulset"),
        }
    }
}

impl std::fmt::Display for WorkloadKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Deployment => "deployment",
            Self::StatefulSet => "statefulset",
        })
    }
}

/// Where the default image comes from: this repository's release.
pub fn default_tools_image() -> String {
    format!("ghcr.io/laecet/warp:{}", env!("CARGO_PKG_VERSION"))
}

impl Manifest {
    pub const FILE: &'static str = ".warp.yaml";

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parse {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        Ok(serde_yaml_ng::from_str(text)?)
    }

    /// Resolves relative paths against `base`, the manifest's directory.
    pub fn resolve(self, base: &Path) -> Result<Dev> {
        let (kind, workload) = match self.workload.split_once('/') {
            Some((kind, name)) => (kind.parse()?, name.to_owned()),
            None => (WorkloadKind::Deployment, self.workload.clone()),
        };
        if workload.is_empty() {
            bail!("workload: a name is required");
        }
        let name = self.name.unwrap_or_else(|| workload.clone());
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            bail!("name {name:?}: letters, digits, '-' and '.' only, since it names files and hosts");
        }
        let mut sync = Vec::new();
        for (i, spec) in self.sync.iter().enumerate() {
            let (local, remote) =
                spec.split_once(':').with_context(|| format!("sync {spec:?}: expected local:remote"))?;
            if !remote.starts_with('/') {
                bail!("sync {spec:?}: the remote path must be absolute");
            }
            let local = base.join(local);
            let local = local.canonicalize().with_context(|| format!("sync {spec:?}: {}", local.display()))?;
            if !local.is_dir() {
                bail!("sync {spec:?}: {} is not a directory", local.display());
            }
            sync.push(SyncPath { id: format!("{name}-{i}"), local, remote: remote.trim_end_matches('/').to_owned() });
        }
        let forward = self.forward.iter().map(|s| forward_spec(s, "forward")).collect::<Result<_>>()?;
        let reverse = self.reverse.iter().map(|s| forward_spec(s, "reverse")).collect::<Result<_>>()?;
        Ok(Dev {
            name,
            context: self.context,
            namespace: self.namespace,
            kind,
            workload,
            container: self.container,
            image: self.image,
            command: self.command,
            workdir: self.workdir,
            sync,
            ignore: self.ignore,
            forward,
            reverse,
            environment: self.environment,
            login: self.login,
            tools_image: self.tools_image.unwrap_or_else(default_tools_image),
        })
    }
}

/// `a:b` becomes OpenSSH's `a:localhost:b`; three-part specifications
/// pass through.
fn forward_spec(spec: &str, field: &str) -> Result<String> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [from, to] if from.parse::<u16>().is_ok() && to.parse::<u16>().is_ok() => Ok(format!("{from}:localhost:{to}")),
        [_, _, _] | [_, _, _, _] => Ok(spec.to_owned()),
        _ => bail!("{field} {spec:?}: expected port:port"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_paths() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        let manifest = Manifest::parse(
            "context: dev\nworkload: statefulset/api\nsync: ['src:/app/src']\nforward: ['8080:8080', '5432:db:5432']\n",
        )
        .unwrap();
        let dev = manifest.resolve(dir.path()).unwrap();
        assert_eq!(dev.name, "api");
        assert_eq!(dev.context.as_deref(), Some("dev"));
        assert_eq!(dev.namespace, "default");
        assert_eq!(dev.kind, WorkloadKind::StatefulSet);
        assert_eq!(dev.sync[0].id, "api-0");
        assert_eq!(dev.sync[0].local, dir.path().join("src").canonicalize().unwrap());
        assert_eq!(dev.sync[0].remote, "/app/src");
        assert_eq!(dev.forward, vec!["8080:localhost:8080", "5432:db:5432"]);
        assert!(dev.tools_image.ends_with(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn mistakes_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let bad = |text: &str| Manifest::parse(text).unwrap().resolve(dir.path()).unwrap_err().to_string();
        assert!(bad("workload: job/x\n").contains("unknown workload kind"));
        assert!(bad("workload: x\nsync: ['.:app']\n").contains("must be absolute"));
        assert!(bad("workload: x\nsync: ['missing:/app']\n").contains("missing"));
        assert!(bad("workload: x\nforward: ['web']\n").contains("port:port"));
        assert!(bad("workload: x\nname: 'a b'\n").contains("letters"));
        assert!(Manifest::parse("workload: x\nunknown: 1\n").is_err());
    }
}
