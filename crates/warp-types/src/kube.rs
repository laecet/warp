use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A Kubernetes cluster reachable through a Warp kube service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "kube_cluster")]
pub struct KubeCluster {
    pub metadata: Metadata,
    #[serde(default)]
    pub spec: KubeClusterSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeClusterSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl KubeClusterSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

resource!(KubeCluster, Kind::KubeCluster);
