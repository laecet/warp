//! Resources as JSON, dispatched by kind. Shared by the API handlers and by
//! `wctl` in local mode so both validate the same way.

use serde_json::Value;
use warp_auth::{Error, Result, Store};
use warp_types::{
    App, CertAuthority, Database, Event, Kind, KubeCluster, OidcConnector, Proxy, Recording, RemoteCluster, Resource,
    Role, SamlConnector, Server, Session, Token, TrustedCluster, Tunnel, User, WebSession,
};

pub async fn list(store: &Store, kind: Kind) -> Result<Vec<Value>> {
    match kind {
        Kind::User => typed_list::<User>(store).await,
        Kind::Role => typed_list::<Role>(store).await,
        Kind::Server => typed_list::<Server>(store).await,
        Kind::App => typed_list::<App>(store).await,
        Kind::KubeCluster => typed_list::<KubeCluster>(store).await,
        Kind::Database => typed_list::<Database>(store).await,
        Kind::Token => typed_list::<Token>(store).await,
        Kind::Session => typed_list::<Session>(store).await,
        Kind::Event => typed_list::<Event>(store).await,
        Kind::Recording => typed_list::<Recording>(store).await,
        Kind::RemoteCluster => typed_list::<RemoteCluster>(store).await,
        Kind::SamlConnector => typed_list::<SamlConnector>(store).await,
        Kind::WebSession => typed_list::<WebSession>(store).await,
        Kind::Proxy => typed_list::<Proxy>(store).await,
        Kind::Tunnel => typed_list::<Tunnel>(store).await,
        Kind::TrustedCluster => {
            let trusted: Vec<TrustedCluster> = store.list().await?;
            trusted.iter().map(TrustedCluster::without_token).map(|t| to_value(&t)).collect()
        }
        Kind::OidcConnector => {
            let connectors: Vec<OidcConnector> = store.list().await?;
            connectors.iter().map(OidcConnector::without_secret).map(|c| to_value(&c)).collect()
        }
        Kind::CertAuthority => {
            let cas: Vec<CertAuthority> = store.list().await?;
            cas.iter().map(CertAuthority::without_private_keys).map(|ca| to_value(&ca)).collect()
        }
    }
}

pub async fn get(store: &Store, kind: Kind, name: &str) -> Result<Value> {
    match kind {
        Kind::User => typed_get::<User>(store, name).await,
        Kind::Role => typed_get::<Role>(store, name).await,
        Kind::Server => typed_get::<Server>(store, name).await,
        Kind::App => typed_get::<App>(store, name).await,
        Kind::KubeCluster => typed_get::<KubeCluster>(store, name).await,
        Kind::Database => typed_get::<Database>(store, name).await,
        Kind::Token => typed_get::<Token>(store, name).await,
        Kind::Session => typed_get::<Session>(store, name).await,
        Kind::Event => typed_get::<Event>(store, name).await,
        Kind::Recording => typed_get::<Recording>(store, name).await,
        Kind::RemoteCluster => typed_get::<RemoteCluster>(store, name).await,
        Kind::SamlConnector => typed_get::<SamlConnector>(store, name).await,
        Kind::WebSession => typed_get::<WebSession>(store, name).await,
        Kind::Proxy => typed_get::<Proxy>(store, name).await,
        Kind::Tunnel => typed_get::<Tunnel>(store, name).await,
        Kind::TrustedCluster => to_value(&store.expect::<TrustedCluster>(name).await?.without_token()),
        Kind::OidcConnector => to_value(&store.expect::<OidcConnector>(name).await?.without_secret()),
        Kind::CertAuthority => to_value(&store.expect::<CertAuthority>(name).await?.without_private_keys()),
    }
}

/// Creates or updates the resource and returns its name. A document with a
/// `metadata.revision` is updated only if that revision is still current.
pub async fn put(store: &Store, kind: Kind, value: Value) -> Result<String> {
    match kind {
        Kind::User => typed_put::<User>(store, value).await,
        Kind::Role => typed_put::<Role>(store, value).await,
        Kind::Server => typed_put::<Server>(store, value).await,
        Kind::App => typed_put::<App>(store, value).await,
        Kind::KubeCluster => typed_put::<KubeCluster>(store, value).await,
        Kind::Database => typed_put::<Database>(store, value).await,
        Kind::Session => typed_put::<Session>(store, value).await,
        Kind::WebSession => typed_put::<WebSession>(store, value).await,
        Kind::Proxy => typed_put::<Proxy>(store, value).await,
        Kind::Tunnel => typed_put::<Tunnel>(store, value).await,
        Kind::TrustedCluster => {
            // Applied again without the token, it keeps the stored one.
            let mut trusted: TrustedCluster = serde_json::from_value(value)
                .map_err(|e| Error::Invalid { kind: Kind::TrustedCluster, reason: e.to_string() })?;
            trusted.validate().map_err(|e| Error::Invalid { kind: Kind::TrustedCluster, reason: e.to_string() })?;
            if trusted.spec.token.is_none()
                && let Some(existing) = store.get::<TrustedCluster>(trusted.name()).await?
            {
                trusted.spec.token = existing.spec.token;
            }
            store.upsert(&trusted).await?;
            Ok(trusted.name().to_owned())
        }
        Kind::Token => {
            // Only rule tokens (iam, kubernetes): their name is public, not a secret to mint.
            let token: Token = serde_json::from_value(value)
                .map_err(|e| Error::Invalid { kind: Kind::Token, reason: e.to_string() })?;
            if token.spec.join_method.is_token() {
                return Err(unsupported(Kind::Token));
            }
            token.spec.validate().map_err(|e| Error::Invalid { kind: Kind::Token, reason: e.to_string() })?;
            if store.get::<Token>(token.name()).await?.is_some_and(|t| t.spec.join_method.is_token()) {
                return Err(Error::Invalid { kind: Kind::Token, reason: "a secret token has that name".into() });
            }
            store.upsert(&token).await?;
            Ok(token.name().to_owned())
        }
        Kind::OidcConnector => {
            // A connector applied without a secret keeps the stored one, so a
            // redacted export re-applies; an empty one clears it (a public client).
            let mut connector: OidcConnector = serde_json::from_value(value)
                .map_err(|e| Error::Invalid { kind: Kind::OidcConnector, reason: e.to_string() })?;
            match connector.spec.client_secret.as_deref() {
                None => {
                    if let Some(existing) = store.get::<OidcConnector>(connector.name()).await? {
                        connector.spec.client_secret = existing.spec.client_secret;
                    }
                }
                Some("") => connector.spec.client_secret = None,
                Some(_) => {}
            }
            // Sign-in providers are picked by name alone, across both kinds.
            if store.get::<SamlConnector>(connector.name()).await?.is_some() {
                return Err(Error::Invalid {
                    kind: Kind::OidcConnector,
                    reason: "a saml_connector has that name".into(),
                });
            }
            store.update(&connector).await?;
            Ok(connector.name().to_owned())
        }
        Kind::SamlConnector => {
            let connector: SamlConnector = serde_json::from_value(value)
                .map_err(|e| Error::Invalid { kind: Kind::SamlConnector, reason: e.to_string() })?;
            if store.get::<OidcConnector>(connector.name()).await?.is_some() {
                return Err(Error::Invalid {
                    kind: Kind::SamlConnector,
                    reason: "an oidc_connector has that name".into(),
                });
            }
            store.update(&connector).await?;
            Ok(connector.name().to_owned())
        }
        other => Err(unsupported(other)),
    }
}

pub fn kind_of(value: &Value) -> Result<Kind> {
    value
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid { kind: Kind::User, reason: "document has no kind".into() })?
        .parse()
        .map_err(|e: warp_types::UnknownKind| Error::Invalid { kind: Kind::User, reason: e.to_string() })
}

async fn typed_list<R: Resource>(store: &Store) -> Result<Vec<Value>> {
    store.list::<R>().await?.iter().map(to_value).collect()
}

async fn typed_get<R: Resource>(store: &Store, name: &str) -> Result<Value> {
    to_value(&store.expect::<R>(name).await?)
}

async fn typed_put<R: Resource>(store: &Store, value: Value) -> Result<String> {
    let resource: R =
        serde_json::from_value(value).map_err(|e| Error::Invalid { kind: R::KIND, reason: e.to_string() })?;
    store.update(&resource).await?;
    Ok(resource.name().to_owned())
}

fn to_value<R: serde::Serialize>(resource: &R) -> Result<Value> {
    Ok(serde_json::to_value(resource)?)
}

fn unsupported(kind: Kind) -> Error {
    Error::Invalid {
        kind,
        reason: match kind {
            Kind::Token => "secret tokens are minted with POST /v1/tokens; only iam tokens are applied".to_owned(),
            Kind::RemoteCluster => {
                "remote clusters are written by the trust handshake; apply a trusted_cluster on the leaf".to_owned()
            }
            Kind::Event => "events are recorded through POST /v1/events".to_owned(),
            Kind::Recording => "recordings are uploaded through POST /v1/recordings".to_owned(),
            other => format!("{other} is not written through the resources API"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use warp_backend::memory::Memory;
    use warp_types::SystemRole;

    #[tokio::test]
    async fn round_trips_and_validates() {
        let store = Store::new(Arc::new(Memory::new()));
        let role = serde_json::json!({"kind": "role", "metadata": {"name": "dev"}, "spec": {}});
        assert_eq!(kind_of(&role).unwrap(), Kind::Role);
        assert_eq!(put(&store, Kind::Role, role).await.unwrap(), "dev");
        let listed = list(&store, Kind::Role).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["metadata"]["name"], "dev");
        assert!(listed[0]["metadata"]["revision"].is_u64());

        let bad = serde_json::json!({"kind": "role", "metadata": {"name": "bad name"}, "spec": {}});
        assert!(matches!(put(&store, Kind::Role, bad).await, Err(Error::Invalid { .. })));
        let wrong_shape = serde_json::json!({"kind": "role", "metadata": {"name": "x"}, "spec": {"options": 5}});
        assert!(matches!(put(&store, Kind::Role, wrong_shape).await, Err(Error::Invalid { .. })));
        assert!(matches!(get(&store, Kind::Role, "missing").await, Err(Error::NotFound { .. })));
        assert!(list(&store, Kind::Session).await.unwrap().is_empty());
        let event = serde_json::json!({"kind": "event", "metadata": {"name": "e"}, "spec": {"time": "2026-01-01T00:00:00Z", "type": "x"}});
        assert!(put(&store, Kind::Event, event).await.is_err(), "events are recorded, not applied");
        let token =
            serde_json::json!({"kind": "token", "metadata": {"name": "hunter2"}, "spec": {"roles": ["server"]}});
        assert!(put(&store, Kind::Token, token).await.is_err(), "secret tokens are minted, never applied");
    }

    #[tokio::test]
    async fn iam_tokens_are_applied() {
        let store = Store::new(Arc::new(Memory::new()));
        let iam = serde_json::json!({"kind": "token", "metadata": {"name": "aws-agents"}, "spec": {
            "roles": ["kube"], "join_method": "iam", "allow": [{"aws_account": "123456789012"}]}});
        assert_eq!(put(&store, Kind::Token, iam.clone()).await.unwrap(), "aws-agents");
        assert_eq!(put(&store, Kind::Token, iam).await.unwrap(), "aws-agents", "applied again, it updates");
        let no_rules = serde_json::json!({"kind": "token", "metadata": {"name": "open"}, "spec": {
            "roles": ["kube"], "join_method": "iam"}});
        assert!(put(&store, Kind::Token, no_rules).await.is_err());

        store.create(&Token::new("s3cret", [SystemRole::Kube])).await.unwrap();
        let over_secret = serde_json::json!({"kind": "token", "metadata": {"name": "s3cret"}, "spec": {
            "roles": ["kube"], "join_method": "iam", "allow": [{"aws_account": "123456789012"}]}});
        assert!(put(&store, Kind::Token, over_secret).await.is_err(), "a secret token is never turned public");
    }

    #[tokio::test]
    async fn stale_revision_is_rejected() {
        let store = Store::new(Arc::new(Memory::new()));
        put(&store, Kind::Role, serde_json::json!({"kind": "role", "metadata": {"name": "dev"}, "spec": {}}))
            .await
            .unwrap();
        let current = get(&store, Kind::Role, "dev").await.unwrap();
        let mut stale = current.clone();
        stale["metadata"]["revision"] = serde_json::json!(1);
        put(&store, Kind::Role, current).await.unwrap();
        assert!(matches!(put(&store, Kind::Role, stale).await, Err(Error::Conflict { .. })));
    }
}
