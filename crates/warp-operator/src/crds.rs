//! The custom resources: Warp users, roles, sign-in connectors and join
//! tokens declared in Kubernetes and reconciled into the auth service.

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Status every Warp resource reports back.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    pub synced: bool,
    /// Serialised even when empty so a merge patch clears the last error.
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub observed_generation: Option<i64>,
}

#[derive(CustomResource, Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "warp.dev",
    version = "v1alpha1",
    kind = "WarpUser",
    namespaced,
    status = "SyncStatus",
    shortname = "wuser"
)]
#[kube(printcolumn = r#"{"name":"Roles","type":"string","jsonPath":".spec.roles"}"#)]
#[kube(printcolumn = r#"{"name":"Synced","type":"boolean","jsonPath":".status.synced"}"#)]
#[serde(rename_all = "camelCase")]
pub struct WarpUserSpec {
    pub roles: Vec<String>,
    #[serde(default)]
    pub traits: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(CustomResource, Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "warp.dev",
    version = "v1alpha1",
    kind = "WarpRole",
    namespaced,
    status = "SyncStatus",
    shortname = "wrole"
)]
#[kube(printcolumn = r#"{"name":"Synced","type":"boolean","jsonPath":".status.synced"}"#)]
#[serde(rename_all = "camelCase")]
pub struct WarpRoleSpec {
    /// `options`, `allow` and `deny` exactly as in a Warp role document.
    #[serde(default)]
    #[schemars(with = "AnyObject")]
    pub options: serde_json::Value,
    #[serde(default)]
    #[schemars(with = "AnyObject")]
    pub allow: serde_json::Value,
    #[serde(default)]
    #[schemars(with = "AnyObject")]
    pub deny: serde_json::Value,
}

/// A free-form object, kept whole by the API server.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-kubernetes-preserve-unknown-fields" = true))]
pub struct AnyObject {}

#[derive(CustomResource, Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "warp.dev",
    version = "v1alpha1",
    kind = "WarpOidcConnector",
    namespaced,
    status = "SyncStatus",
    shortname = "woidc"
)]
#[kube(printcolumn = r#"{"name":"Issuer","type":"string","jsonPath":".spec.issuer"}"#)]
#[kube(printcolumn = r#"{"name":"Synced","type":"boolean","jsonPath":".status.synced"}"#)]
#[serde(rename_all = "camelCase")]
pub struct WarpOidcConnectorSpec {
    pub issuer: String,
    pub client_id: String,
    /// Secret and key holding the client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<SecretKeyRef>,
    pub redirect_url: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_claim: Option<String>,
    #[serde(default)]
    pub claims_to_roles: Vec<ClaimMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

/// A SAML 2.0 provider, mirrored as a `saml_connector`.
#[derive(CustomResource, Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "warp.dev",
    version = "v1alpha1",
    kind = "WarpSamlConnector",
    namespaced,
    status = "SyncStatus",
    shortname = "wsaml"
)]
#[kube(printcolumn = r#"{"name":"ACS","type":"string","jsonPath":".spec.acsUrl"}"#)]
#[kube(printcolumn = r#"{"name":"Synced","type":"boolean","jsonPath":".status.synced"}"#)]
#[serde(rename_all = "camelCase")]
pub struct WarpSamlConnectorSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp_metadata_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp_metadata: Option<String>,
    pub acs_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_attribute: Option<String>,
    #[serde(default)]
    pub attributes_to_roles: Vec<AttributeMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AttributeMapping {
    pub name: String,
    pub value: String,
    pub roles: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SecretKeyRef {
    pub name: String,
    pub key: String,
}

/// A join token the operator mints and writes into a Secret, so agents
/// and servers in the cluster can join without anyone running `wctl`.
#[derive(CustomResource, Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "warp.dev",
    version = "v1alpha1",
    kind = "WarpJoinToken",
    namespaced,
    status = "JoinTokenStatus",
    shortname = "wtoken"
)]
#[kube(printcolumn = r#"{"name":"Roles","type":"string","jsonPath":".spec.roles"}"#)]
#[kube(printcolumn = r#"{"name":"Secret","type":"string","jsonPath":".spec.secretName"}"#)]
#[serde(rename_all = "camelCase")]
pub struct WarpJoinTokenSpec {
    /// Service roles the token grants: proxy, server, kube, app, db.
    pub roles: Vec<String>,
    /// Secret to write `token` (and `host-ca.pem`) into.
    pub secret_name: String,
    /// Token lifetime, e.g. `24h`; the token is minted again when the
    /// Secret is deleted.
    #[serde(default = "default_ttl")]
    pub ttl: String,
}

fn default_ttl() -> String {
    "24h".into()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct JoinTokenStatus {
    pub synced: bool,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
}

/// The CRDs as YAML documents, for `warp-operator crds`.
pub fn crd_yaml() -> anyhow::Result<String> {
    use kube::CustomResourceExt;
    let crds =
        [WarpUser::crd(), WarpRole::crd(), WarpOidcConnector::crd(), WarpSamlConnector::crd(), WarpJoinToken::crd()];
    let mut out = String::new();
    for crd in crds {
        out.push_str("---\n");
        out.push_str(&serde_yaml_ng::to_string(&crd)?);
    }
    Ok(out)
}
