//! Who may do what through the API.
//!
//! People are checked against the rules in their roles, loaded fresh from
//! the store so a role change applies immediately. Services get a fixed
//! policy from their system roles: they may read what a proxy or agent
//! needs and write only the resource kinds they announce themselves as.

use warp_auth::{AuthService, Result};
use warp_types::{Kind, SystemRole, Verb};

use crate::server::{Caller, CallerKind};

pub async fn authorize(service: &AuthService, caller: &Caller, kind: Kind, verb: Verb) -> Result<()> {
    match &caller.kind {
        CallerKind::User => {
            let checker = service.checker_for(&caller.identity.username).await?;
            Ok(checker.check_rule(kind, verb)?)
        }
        // A root cluster's user: the roles are the mapped ones, and only
        // reading is theirs here; what they change, they change at home.
        CallerKind::RemoteUser { .. } => {
            if !matches!(verb, Verb::Read | Verb::List) {
                return Err(warp_rbac::Denied(format!(
                    "{} is a user of another cluster and may not {verb:?} here",
                    caller.identity.username
                ))
                .into());
            }
            let checker = service.checker_from_roles(&caller.identity.roles, caller.identity.traits.clone()).await?;
            Ok(checker.check_rule(kind, verb)?)
        }
        CallerKind::Service(roles) => {
            if service_allows(roles, kind, verb) {
                Ok(())
            } else {
                let names: Vec<&str> = roles.iter().map(|r| r.as_str()).collect();
                Err(warp_rbac::Denied(format!("service roles {} may not {verb:?} {kind}", names.join(","))).into())
            }
        }
    }
}

pub fn service_allows(roles: &[SystemRole], kind: Kind, verb: Verb) -> bool {
    roles.iter().any(|&role| role_allows(role, kind, verb))
}

fn role_allows(role: SystemRole, kind: Kind, verb: Verb) -> bool {
    if role == SystemRole::Auth {
        return true;
    }
    match verb {
        Verb::Read | Verb::List => readable_by(role).contains(&kind),
        Verb::Create | Verb::Update | Verb::Delete => {
            owned_kind(role) == Some(kind)
                || (role == SystemRole::Proxy && proxy_writes(kind))
                || (role == SystemRole::Server && kind == Kind::Recording && verb == Verb::Create)
                || (role == SystemRole::Operator && operator_manages(kind, verb))
        }
    }
}

/// What a service may read. The proxy authorises people, so it needs
/// almost everything; the operator reads what it manages; other services
/// read only the certificate authorities.
fn readable_by(role: SystemRole) -> &'static [Kind] {
    match role {
        SystemRole::Proxy => &[
            Kind::User,
            Kind::Role,
            Kind::CertAuthority,
            Kind::Server,
            Kind::App,
            Kind::KubeCluster,
            Kind::Database,
            Kind::Session,
            Kind::OidcConnector,
            Kind::SamlConnector,
            Kind::RemoteCluster,
            Kind::WebSession,
            Kind::Proxy,
            Kind::Tunnel,
        ],
        SystemRole::Operator => {
            &[Kind::User, Kind::Role, Kind::OidcConnector, Kind::SamlConnector, Kind::CertAuthority]
        }
        SystemRole::Server | SystemRole::Kube | SystemRole::App | SystemRole::Db | SystemRole::TrustedCluster => {
            &[Kind::CertAuthority]
        }
        SystemRole::Auth => Kind::ALL.as_slice(),
    }
}

/// Roles a token may grant and what a person must be able to do to grant
/// them: creating the kinds that role writes. `token:create` alone grants
/// nothing beyond that.
pub fn token_grant_requires(role: SystemRole) -> &'static [Kind] {
    match role {
        SystemRole::Server => &[Kind::Server],
        SystemRole::Kube => &[Kind::KubeCluster],
        SystemRole::App => &[Kind::App],
        SystemRole::Db => &[Kind::Database],
        SystemRole::Proxy => &[Kind::Session],
        SystemRole::Operator => &[Kind::User, Kind::Role, Kind::OidcConnector, Kind::SamlConnector],
        SystemRole::TrustedCluster => &[Kind::RemoteCluster],
        SystemRole::Auth => Kind::ALL.as_slice(),
    }
}

/// What proxies write about the traffic they carry: the sessions, the
/// browser sessions they share, and where each agent's tunnel is.
fn proxy_writes(kind: Kind) -> bool {
    matches!(kind, Kind::Session | Kind::WebSession | Kind::Proxy | Kind::Tunnel)
}

/// What the Kubernetes operator may write: the resources it has CRDs for,
/// and join tokens it mints into Secrets.
fn operator_manages(kind: Kind, verb: Verb) -> bool {
    matches!(kind, Kind::User | Kind::Role | Kind::OidcConnector | Kind::SamlConnector)
        || (kind == Kind::Token && matches!(verb, Verb::Create | Verb::Delete))
}

/// The resource kind a service registers as.
pub fn owned_kind(role: SystemRole) -> Option<Kind> {
    match role {
        SystemRole::Server => Some(Kind::Server),
        SystemRole::Kube => Some(Kind::KubeCluster),
        SystemRole::App => Some(Kind::App),
        SystemRole::Db => Some(Kind::Database),
        SystemRole::Proxy | SystemRole::Auth | SystemRole::Operator | SystemRole::TrustedCluster => None,
    }
}

/// Agents may announce many clusters, apps or databases, but each record
/// must carry the agent's own label, and one agent cannot touch another's.
pub fn must_label_as_self(roles: &[SystemRole], kind: Kind) -> bool {
    matches!(kind, Kind::KubeCluster | Kind::App | Kind::Database)
        && !roles.contains(&SystemRole::Auth)
        && !roles.contains(&SystemRole::Operator)
}

/// A server registers exactly one resource, itself. Kube and app services
/// announce every cluster or application they front, so their names are
/// free; the trust there is the join token.
pub fn must_register_as_self(roles: &[SystemRole], kind: Kind) -> bool {
    kind == Kind::Server && !roles.contains(&SystemRole::Auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_read_widely_and_write_narrowly() {
        let proxy = [SystemRole::Proxy];
        assert!(service_allows(&proxy, Kind::Role, Verb::List));
        assert!(service_allows(&proxy, Kind::CertAuthority, Verb::Read));
        assert!(!service_allows(&proxy, Kind::Token, Verb::List));
        assert!(!service_allows(&proxy, Kind::Event, Verb::List), "proxies report events; people read them");
        assert!(!service_allows(&proxy, Kind::Recording, Verb::Read));
        assert!(!service_allows(&[SystemRole::Server], Kind::User, Verb::List), "a node sees no users");
        assert!(!service_allows(&[SystemRole::Kube], Kind::Event, Verb::List));
        assert!(service_allows(&[SystemRole::Server], Kind::CertAuthority, Verb::Read));
        assert!(!service_allows(&proxy, Kind::Server, Verb::Create));
        assert!(service_allows(&proxy, Kind::Session, Verb::Delete), "proxies own the sessions they carry");
        assert!(service_allows(&proxy, Kind::WebSession, Verb::Create), "browser sessions are shared by proxies");
        assert!(service_allows(&proxy, Kind::Tunnel, Verb::Update) && service_allows(&proxy, Kind::Proxy, Verb::List));
        assert!(!service_allows(&[SystemRole::Kube], Kind::WebSession, Verb::List), "agents never see sessions");
        assert!(!service_allows(&[SystemRole::Operator], Kind::Tunnel, Verb::Create));
        assert!(!service_allows(&[SystemRole::Server], Kind::Session, Verb::Create));
        assert!(!service_allows(&proxy, Kind::Event, Verb::Create), "events go through /v1/events");
        assert!(service_allows(&[SystemRole::Server], Kind::Recording, Verb::Create), "servers upload recordings");
        let operator = [SystemRole::Operator];
        assert!(service_allows(&operator, Kind::User, Verb::Delete));
        assert!(service_allows(&operator, Kind::OidcConnector, Verb::Update));
        assert!(service_allows(&operator, Kind::Token, Verb::Create));
        assert!(!service_allows(&operator, Kind::Token, Verb::List), "tokens stay unlistable for the operator");
        assert!(service_allows(&operator, Kind::Token, Verb::Delete), "the operator revokes tokens it minted");
        assert!(!service_allows(&operator, Kind::Event, Verb::List));
        assert!(!service_allows(&operator, Kind::Server, Verb::Create));
        assert!(!service_allows(&[SystemRole::Server], Kind::Recording, Verb::Delete));
        assert!(service_allows(&[SystemRole::Server], Kind::Server, Verb::Update));
        assert!(!service_allows(&[SystemRole::Server], Kind::App, Verb::Update));
        assert!(service_allows(&[SystemRole::Proxy, SystemRole::Kube], Kind::KubeCluster, Verb::Delete));
        assert!(service_allows(&[SystemRole::Db], Kind::Database, Verb::Update));
        assert!(!service_allows(&[SystemRole::Db], Kind::App, Verb::Create));
        assert!(!service_allows(&[SystemRole::App], Kind::Database, Verb::Create));
        assert!(service_allows(&proxy, Kind::Database, Verb::List));
        assert!(must_label_as_self(&[SystemRole::Db], Kind::Database));
        assert!(service_allows(&[SystemRole::Auth], Kind::Token, Verb::Create));
        assert!(!service_allows(&[], Kind::Role, Verb::Read));
    }

    #[test]
    fn only_servers_are_pinned_to_their_own_name() {
        assert!(must_register_as_self(&[SystemRole::Server], Kind::Server));
        assert!(!must_register_as_self(&[SystemRole::Kube], Kind::KubeCluster));
        assert!(!must_register_as_self(&[SystemRole::Auth, SystemRole::Server], Kind::Server));
    }
}
