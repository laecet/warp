//! Turns custom resources into Warp resources and applies them.

use serde_json::{Value, json};

use crate::crds::{WarpOidcConnectorSpec, WarpRoleSpec, WarpSamlConnectorSpec, WarpUserSpec};

pub fn user(name: &str, spec: &WarpUserSpec) -> Value {
    json!({
        "kind": "user",
        "metadata": { "name": name, "labels": { "warp.dev/managed-by": "operator" } },
        "spec": { "roles": spec.roles, "traits": spec.traits, "disabled": spec.disabled },
    })
}

pub fn role(name: &str, spec: &WarpRoleSpec) -> Value {
    let mut body = serde_json::Map::new();
    for (key, value) in [("options", &spec.options), ("allow", &spec.allow), ("deny", &spec.deny)] {
        if !value.is_null() {
            body.insert(key.into(), value.clone());
        }
    }
    json!({
        "kind": "role",
        "metadata": { "name": name, "labels": { "warp.dev/managed-by": "operator" } },
        "spec": Value::Object(body),
    })
}

pub fn connector(name: &str, spec: &WarpOidcConnectorSpec, client_secret: Option<&str>) -> Value {
    let mut body = json!({
        "issuer": spec.issuer,
        "client_id": spec.client_id,
        "redirect_url": spec.redirect_url,
        "claims_to_roles": spec.claims_to_roles,
    });
    if !spec.scopes.is_empty() {
        body["scopes"] = json!(spec.scopes);
    }
    if let Some(claim) = &spec.username_claim {
        body["username_claim"] = json!(claim);
    }
    if let Some(display) = &spec.display {
        body["display"] = json!(display);
    }
    // Always sent: the auth service keeps a stored secret when the field is
    // absent, and an empty one is how a dropped reference clears it.
    body["client_secret"] = json!(client_secret.unwrap_or(""));
    json!({
        "kind": "oidc_connector",
        "metadata": { "name": name, "labels": { "warp.dev/managed-by": "operator" } },
        "spec": body,
    })
}

pub fn saml_connector(name: &str, spec: &WarpSamlConnectorSpec) -> Value {
    let mut body = json!({
        "acs_url": spec.acs_url,
        "attributes_to_roles": spec.attributes_to_roles,
    });
    for (key, value) in [
        ("idp_metadata_url", &spec.idp_metadata_url),
        ("idp_metadata", &spec.idp_metadata),
        ("entity_id", &spec.entity_id),
        ("username_attribute", &spec.username_attribute),
        ("display", &spec.display),
    ] {
        if let Some(value) = value {
            body[key] = json!(value);
        }
    }
    json!({
        "kind": "saml_connector",
        "metadata": { "name": name, "labels": { "warp.dev/managed-by": "operator" } },
        "spec": body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_and_roles_become_warp_documents() {
        let u = user(
            "alice",
            &WarpUserSpec { roles: vec!["dev".into()], traits: std::collections::BTreeMap::default(), disabled: false },
        );
        assert_eq!(u["kind"], "user");
        assert_eq!(u["spec"]["roles"], json!(["dev"]));
        assert_eq!(u["metadata"]["labels"]["warp.dev/managed-by"], "operator");
        let r = role(
            "dev",
            &WarpRoleSpec { options: Value::Null, allow: json!({"logins": ["ubuntu"]}), deny: Value::Null },
        );
        assert_eq!(r["spec"], json!({"allow": {"logins": ["ubuntu"]}}));
        let spec = WarpOidcConnectorSpec {
            issuer: "https://idp".into(),
            client_id: "id".into(),
            client_secret_ref: None,
            redirect_url: "https://warp/cb".into(),
            scopes: vec![],
            username_claim: None,
            claims_to_roles: vec![],
            display: None,
        };
        let c = connector("okta", &spec, Some("shh"));
        assert_eq!(c["spec"]["client_secret"], "shh");
        assert!(c["spec"].get("scopes").is_none(), "defaults stay with the auth service");
        let public = connector("okta", &spec, None);
        assert_eq!(public["spec"]["client_secret"], "", "no reference clears a stored secret rather than keeping it");
    }
}
