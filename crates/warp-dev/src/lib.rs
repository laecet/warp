//! Developing inside a pod. `wsh kube up` swaps one container of a
//! workload for the person's development image, running a Warp SSH server
//! and syncthing that an init container copies in; the proxy's Kubernetes
//! tunnel port-forwards to both, so the shell, the file sync and any
//! editor's remote mode go through the one port with the person's
//! certificate. `wsh kube down` puts the original container back.

#[cfg(feature = "client")]
pub mod kube;
pub mod manifest;
#[cfg(feature = "client")]
pub mod sshconfig;
pub mod syncthing;
pub mod workload;

pub use manifest::{Dev, Manifest, SyncPath, WorkloadKind};

/// Where the init container leaves `warp-dev-remote` and `syncthing`,
/// mounted into the dev container as well.
pub const TOOLS_DIR: &str = "/warp-dev";
/// Name of the init container and of the volume it fills.
pub const TOOLS_NAME: &str = "warp-dev";
/// The SSH server inside the dev container; loopback, reached by port-forward.
pub const SSH_PORT: u16 = 2222;
/// Syncthing's API inside the dev container.
pub const SYNC_API_PORT: u16 = 8384;
/// Syncthing's transfer port inside the dev container.
pub const SYNC_PORT: u16 = 22000;
/// Workload annotation holding the replicas and pod template to restore.
pub const ORIGINAL_ANNOTATION: &str = "dev.warp/original";
/// Pod template annotation naming the dev entry a pod was made for.
pub const NAME_ANNOTATION: &str = "dev.warp/name";
/// Environment of the dev container: the SSH user CA to trust.
pub const USER_CA_ENV: &str = "WARP_DEV_USER_CA";
/// Environment of the dev container: syncthing's API key.
pub const SYNC_KEY_ENV: &str = "WARP_DEV_SYNC_KEY";
