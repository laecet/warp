//! The proxy: the one service people connect to. It terminates TLS with the
//! user's certificate, decides what the request may do, and forwards it,
//! directly or through an agent's tunnel. Kubernetes and web applications
//! and SSH are the protocols so far. It also records what people do and
//! ends sessions of users who are locked or deleted.

pub mod active;
pub mod agent;
pub mod apps;
pub mod cache;
pub mod db;
pub mod downloads;
pub mod error;
pub mod identity;
pub mod kube;
pub mod mux;
pub mod peer;
pub mod server;
pub mod sessions;
pub mod terminal;
pub mod tunnel;
pub mod ui;
pub mod uplink;
pub mod web;

pub use cache::{ResourceCache, RoleCache};
pub use error::ProxyError;
pub use identity::{Discovered, Renewable, ServiceIdentity, discover};
pub use peer::PeerInfo;
pub use server::{ProxyState, WebInfo, router};
