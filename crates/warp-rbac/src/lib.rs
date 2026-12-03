//! Access decisions.
//!
//! An [`AccessChecker`] holds a user's roles and traits and answers every
//! authorisation question the proxy or auth service asks. The rule is the
//! same everywhere: a request is allowed when at least one role allows it and
//! no role denies it.

mod template;

pub use template::expand;

use std::collections::BTreeSet;
use std::time::Duration;

use warp_types::role::MAX_SESSION_TTL;
use warp_types::{
    App, CreateDbUserMode, Database, Kind, KubeCluster, Labels, Role, RoleConditions, RoleSpec, Server, Traits, Verb,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("access denied: {0}")]
pub struct Denied(pub String);

pub type Result<T> = std::result::Result<T, Denied>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KubeIdentity {
    pub groups: Vec<String>,
    pub users: Vec<String>,
}

/// How a person is signed in to a database once access is granted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbAccess {
    /// Whether the database user is created first, and what becomes of
    /// it afterwards.
    pub create_user: CreateDbUserMode,
    /// Database roles a created user is granted.
    pub roles: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AccessChecker {
    roles: Vec<Role>,
    traits: Traits,
}

impl AccessChecker {
    pub fn new(roles: impl IntoIterator<Item = Role>, traits: Traits) -> Self {
        Self { roles: roles.into_iter().collect(), traits }
    }

    pub fn role_names(&self) -> impl Iterator<Item = &str> {
        self.roles.iter().map(|r| r.metadata.name.as_str())
    }

    pub fn traits(&self) -> &Traits {
        &self.traits
    }

    /// The shortest `max_session_ttl` across the roles; the strictest role
    /// wins. A user with no roles gets the global maximum, which only matters
    /// for certificates that grant nothing.
    pub fn max_session_ttl(&self) -> Duration {
        self.roles.iter().map(|r| r.spec.options.max_session_ttl).min().unwrap_or(MAX_SESSION_TTL)
    }

    pub fn can_forward_agent(&self) -> bool {
        self.roles.iter().any(|r| r.spec.options.forward_agent)
    }

    pub fn can_port_forward(&self) -> bool {
        self.roles.iter().any(|r| r.spec.options.port_forwarding)
    }

    /// Unix logins the user may use on servers, before label checks: every
    /// allowed login minus those a deny without server labels forbids
    /// everywhere. `*` means "any login" to [`check_server`] but cannot be
    /// a certificate principal, so it is left out here.
    ///
    /// [`check_server`]: Self::check_server
    pub fn logins(&self) -> Vec<String> {
        let denied: BTreeSet<String> = self
            .roles
            .iter()
            .filter(|r| r.spec.deny.server_labels.is_empty())
            .flat_map(|r| r.spec.deny.logins.iter())
            .flat_map(|value| expand(value, &self.traits))
            .collect();
        let deny_all = denied.contains("*");
        let mut allowed: BTreeSet<String> = self.expanded(|c| &c.allow.logins).collect();
        allowed.remove("*");
        allowed.into_iter().filter(|login| !deny_all && !denied.contains(login)).collect()
    }

    pub fn check_server(&self, server: &Server, login: &str) -> Result<()> {
        let labels = &server.metadata.labels;
        for role in &self.roles {
            let deny = &role.spec.deny;
            // A deny with no labels covers every server; one with no logins
            // covers every login; one with neither denies nothing.
            let has_terms = !deny.server_labels.is_empty() || !deny.logins.is_empty();
            if has_terms
                && (deny.server_labels.is_empty() || deny.server_labels.matches(labels))
                && self.login_listed(&deny.logins, login, true)
            {
                return Err(Denied(format!(
                    "role {} denies login {login} on {}",
                    role.metadata.name, server.metadata.name
                )));
            }
        }
        let allowed = self.roles.iter().any(|role| {
            let allow = &role.spec.allow;
            allow.server_labels.matches(labels) && self.login_listed(&allow.logins, login, false)
        });
        if allowed { Ok(()) } else { Err(Denied(format!("no role allows login {login} on {}", server.metadata.name))) }
    }

    pub fn check_app(&self, app: &App) -> Result<()> {
        self.check_labels(&app.metadata.labels, &app.metadata.name, |c| &c.app_labels)
    }

    pub fn check_kube(&self, cluster: &KubeCluster) -> Result<()> {
        self.check_labels(&cluster.metadata.labels, &cluster.metadata.name, |c| &c.kube_labels)
    }

    /// Whether `username` may open `db_name` on `db` as `db_user`. The
    /// database must match a role's `db_labels`, and roles that match must
    /// list the user and the name; a deny on either wins. Someone whose
    /// roles set `create_db_user` signs in under their own name without it
    /// being listed, on databases that can create users.
    pub fn check_db(&self, db: &Database, username: &str, db_user: &str, db_name: &str) -> Result<DbAccess> {
        let name = db.metadata.name.as_str();
        let labels = &db.metadata.labels;
        self.check_labels(labels, name, |c| &c.db_labels)?;
        let granting: Vec<&Role> = self.roles.iter().filter(|r| r.spec.allow.db_labels.matches(labels)).collect();
        let listed = |values: &[String], wanted: &str| {
            values.iter().flat_map(|v| expand(v, &self.traits)).any(|v| v == "*" || v == wanted)
        };
        if db.spec.protocol.names_databases() {
            if let Some(role) = self.roles.iter().find(|r| listed(&r.spec.deny.db_names, db_name)) {
                return Err(Denied(format!("role {} denies database {db_name} on {name}", role.metadata.name)));
            }
            if !granting.iter().any(|r| listed(&r.spec.allow.db_names, db_name)) {
                return Err(Denied(format!("no role allows database {db_name} on {name}")));
            }
        }
        if let Some(role) = self.roles.iter().find(|r| listed(&r.spec.deny.db_users, db_user)) {
            return Err(Denied(format!("role {} denies database user {db_user} on {name}", role.metadata.name)));
        }
        // One role that keeps the user outweighs another that would drop it.
        let modes: Vec<CreateDbUserMode> = granting.iter().map(|r| r.spec.options.db_user_mode()).collect();
        let mode = [CreateDbUserMode::Keep, CreateDbUserMode::BestEffortDrop]
            .into_iter()
            .find(|mode| modes.contains(mode))
            .filter(|_| db.spec.admin_user.is_some() && db.spec.protocol.creates_users())
            .unwrap_or_default();
        if mode.creates() && db_user == username {
            let denied: BTreeSet<String> = self.expanded(|c| &c.deny.db_roles).collect();
            let roles: BTreeSet<String> = granting
                .iter()
                .flat_map(|r| r.spec.allow.db_roles.iter())
                .flat_map(|v| expand(v, &self.traits))
                .filter(|v| !denied.contains(v))
                .collect();
            return Ok(DbAccess { create_user: mode, roles: roles.into_iter().collect() });
        }
        if granting.iter().any(|r| listed(&r.spec.allow.db_users, db_user)) {
            Ok(DbAccess::default())
        } else {
            Err(Denied(format!("no role allows database user {db_user} on {name}")))
        }
    }

    /// Kubernetes groups and users the proxy impersonates on `cluster`:
    /// the union over roles that allow the cluster, minus anything denied.
    pub fn kube_identity(&self, cluster: &KubeCluster) -> Result<KubeIdentity> {
        self.check_kube(cluster)?;
        let labels = &cluster.metadata.labels;
        let granting: Vec<&Role> = self.roles.iter().filter(|r| r.spec.allow.kube_labels.matches(labels)).collect();
        let denied_groups: BTreeSet<String> = self.expanded(|c| &c.deny.kube_groups).collect();
        let denied_users: BTreeSet<String> = self.expanded(|c| &c.deny.kube_users).collect();
        let collect = |pick: fn(&RoleConditions) -> &Vec<String>, denied: &BTreeSet<String>| -> Vec<String> {
            let mut out = BTreeSet::new();
            for role in &granting {
                for value in pick(&role.spec.allow) {
                    out.extend(expand(value, &self.traits));
                }
            }
            out.into_iter().filter(|v| !denied.contains(v)).collect()
        };
        Ok(KubeIdentity {
            groups: collect(|c| &c.kube_groups, &denied_groups),
            users: collect(|c| &c.kube_users, &denied_users),
        })
    }

    /// Whether the user may `verb` resources of `kind` through the API.
    pub fn check_rule(&self, kind: Kind, verb: Verb) -> Result<()> {
        let covers = |conditions: &RoleConditions| {
            conditions.rules.iter().any(|rule| rule.resources.contains(&kind) && rule.verbs.contains(&verb))
        };
        if let Some(role) = self.roles.iter().find(|r| covers(&r.spec.deny)) {
            return Err(Denied(format!("role {} denies {verb:?} on {kind}", role.metadata.name)));
        }
        if self.roles.iter().any(|r| covers(&r.spec.allow)) {
            Ok(())
        } else {
            Err(Denied(format!("no role allows {verb:?} on {kind}")))
        }
    }

    fn check_labels(
        &self,
        labels: &Labels,
        name: &str,
        pick: fn(&RoleConditions) -> &warp_types::LabelSelector,
    ) -> Result<()> {
        if let Some(role) = self.roles.iter().find(|r| pick(&r.spec.deny).matches(labels)) {
            return Err(Denied(format!("role {} denies access to {name}", role.metadata.name)));
        }
        if self.roles.iter().any(|r| pick(&r.spec.allow).matches(labels)) {
            Ok(())
        } else {
            Err(Denied(format!("no role allows access to {name}")))
        }
    }

    /// In allow lists an empty list grants nothing; in deny lists an empty
    /// list denies every login once the labels match.
    fn login_listed(&self, logins: &[String], login: &str, empty_means_all: bool) -> bool {
        if logins.is_empty() {
            return empty_means_all;
        }
        logins.iter().flat_map(|l| expand(l, &self.traits)).any(|l| l == "*" || l == login)
    }

    fn expanded<'a>(&'a self, pick: fn(&'a RoleSpec) -> &'a Vec<String>) -> impl Iterator<Item = String> + 'a {
        self.roles.iter().flat_map(move |r| pick(&r.spec).iter()).flat_map(|value| expand(value, &self.traits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_types::labels::labels;
    use warp_types::{LabelSelector, Metadata, RoleSpec, Rule};

    fn role(name: &str, allow: RoleConditions, deny: RoleConditions) -> Role {
        Role::new(name, RoleSpec { allow, deny, ..RoleSpec::default() })
    }

    fn server(name: &str, labels: Labels) -> Server {
        Server {
            metadata: Metadata::new(name).with_labels(labels),
            spec: warp_types::ServerSpec { hostname: name.into(), ..Default::default() },
        }
    }

    fn kube(name: &str, labels: Labels) -> KubeCluster {
        KubeCluster { metadata: Metadata::new(name).with_labels(labels), spec: warp_types::KubeClusterSpec::default() }
    }

    fn app(name: &str, labels: Labels) -> App {
        App {
            metadata: Metadata::new(name).with_labels(labels),
            spec: warp_types::AppSpec { uri: "http://x".into(), ..Default::default() },
        }
    }

    fn database(name: &str, labels: Labels, admin: Option<&str>) -> Database {
        Database {
            metadata: Metadata::new(name).with_labels(labels),
            spec: warp_types::DatabaseSpec {
                uri: "db:5432".into(),
                admin_user: admin.map(Into::into),
                ..Default::default()
            },
        }
    }

    #[test]
    fn databases_need_labels_a_user_and_a_name() {
        let analyst = role(
            "analyst",
            RoleConditions {
                db_labels: LabelSelector::from([("env", vec!["dev"])]),
                db_users: vec!["reader".into(), "{{trait.logins}}".into()],
                db_names: vec!["orders".into()],
                ..Default::default()
            },
            RoleConditions { db_users: vec!["deploy".into()], ..Default::default() },
        );
        let checker = AccessChecker::new([analyst.clone()], traits());
        let dev_db = database("orders-dev", labels([("env", "dev")]), None);
        assert_eq!(checker.check_db(&dev_db, "alice", "reader", "orders"), Ok(DbAccess::default()));
        assert!(checker.check_db(&dev_db, "alice", "alice", "orders").is_ok(), "a trait names the user");
        assert!(checker.check_db(&dev_db, "alice", "deploy", "orders").unwrap_err().0.contains("denies"));
        assert!(checker.check_db(&dev_db, "alice", "postgres", "orders").is_err());
        assert!(checker.check_db(&dev_db, "alice", "reader", "billing").is_err());
        let prod = database("orders-prod", labels([("env", "prod")]), None);
        assert!(checker.check_db(&prod, "alice", "reader", "orders").is_err());

        // Another role's users do not carry over to a database it does not match.
        let prod_admin = role(
            "prod-admin",
            RoleConditions {
                db_labels: LabelSelector::from([("env", vec!["prod"])]),
                db_users: vec!["postgres".into()],
                db_names: vec!["*".into()],
                ..Default::default()
            },
            RoleConditions::default(),
        );
        let both = AccessChecker::new([analyst, prod_admin], traits());
        assert!(both.check_db(&prod, "alice", "postgres", "anything").is_ok());
        assert!(both.check_db(&dev_db, "alice", "postgres", "orders").is_err());
    }

    #[test]
    fn created_database_users_carry_the_persons_name() {
        let mut maker = role(
            "maker",
            RoleConditions {
                db_labels: LabelSelector::any(),
                db_names: vec!["*".into()],
                db_roles: vec!["readonly".into(), "writer".into()],
                ..Default::default()
            },
            RoleConditions { db_roles: vec!["writer".into()], ..Default::default() },
        );
        maker.spec.options.create_db_user = true;
        let checker = AccessChecker::new([maker], Traits::new());
        let managed = database("orders", Labels::new(), Some("warp-admin"));
        let access = checker.check_db(&managed, "alice", "alice", "orders").unwrap();
        assert_eq!(access, DbAccess { create_user: CreateDbUserMode::Keep, roles: vec!["readonly".into()] });
        assert!(checker.check_db(&managed, "alice", "bob", "orders").is_err(), "only under their own name");
        let unmanaged = database("legacy", Labels::new(), None);
        assert!(checker.check_db(&unmanaged, "alice", "alice", "orders").is_err(), "no admin user, nothing created");
    }

    fn dev() -> Role {
        role(
            "dev",
            RoleConditions {
                logins: vec!["{{trait.logins}}".into(), "ubuntu".into()],
                server_labels: LabelSelector::from([("env", vec!["dev", "staging"])]),
                app_labels: LabelSelector::from([("team", vec!["*"])]),
                kube_labels: LabelSelector::from([("env", vec!["dev"])]),
                kube_groups: vec!["developers".into(), "{{trait.teams}}".into()],
                rules: vec![Rule { resources: vec![Kind::Server, Kind::App], verbs: vec![Verb::Read, Verb::List] }],
                ..Default::default()
            },
            RoleConditions::default(),
        )
    }

    fn traits() -> Traits {
        Traits::from([
            ("logins".to_string(), vec!["alice".to_string(), "deploy".to_string()]),
            ("teams".to_string(), vec!["payments".to_string()]),
        ])
    }

    #[test]
    fn logins_expand_traits_and_apply_denies() {
        let checker = AccessChecker::new([dev()], traits());
        assert_eq!(checker.logins(), ["alice", "deploy", "ubuntu"]);

        let no_root = role(
            "no-deploy",
            RoleConditions::default(),
            RoleConditions { logins: vec!["deploy".into()], ..Default::default() },
        );
        let checker = AccessChecker::new([dev(), no_root], traits());
        assert_eq!(checker.logins(), ["alice", "ubuntu"]);
    }

    #[test]
    fn server_access_needs_matching_labels_and_login() {
        let checker = AccessChecker::new([dev()], traits());
        let staging = server("web", labels([("env", "staging")]));
        assert!(checker.check_server(&staging, "alice").is_ok());
        assert!(checker.check_server(&staging, "ubuntu").is_ok());
        assert!(checker.check_server(&staging, "root").is_err());
        assert!(checker.check_server(&server("db", labels([("env", "prod")])), "alice").is_err());
        assert!(checker.check_server(&server("bare", Labels::new()), "alice").is_err());
    }

    #[test]
    fn deny_wins_over_allow() {
        let lockdown = role(
            "lockdown",
            RoleConditions::default(),
            RoleConditions { server_labels: LabelSelector::from([("tier", vec!["db"])]), ..Default::default() },
        );
        let checker = AccessChecker::new([dev(), lockdown], traits());
        let db = server("db", labels([("env", "dev"), ("tier", "db")]));
        let err = checker.check_server(&db, "alice").unwrap_err();
        assert!(err.0.contains("lockdown"), "{err}");
        assert!(checker.check_server(&server("web", labels([("env", "dev"), ("tier", "web")])), "alice").is_ok());

        let deny_login = role(
            "no-ubuntu",
            RoleConditions::default(),
            RoleConditions { server_labels: LabelSelector::any(), logins: vec!["ubuntu".into()], ..Default::default() },
        );
        let checker = AccessChecker::new([dev(), deny_login], traits());
        let web = server("web", labels([("env", "dev")]));
        assert!(checker.check_server(&web, "ubuntu").is_err());
        assert!(checker.check_server(&web, "alice").is_ok());
    }

    #[test]
    fn apps_and_kube_clusters_by_labels() {
        let checker = AccessChecker::new([dev()], traits());
        assert!(checker.check_app(&app("grafana", labels([("team", "infra")]))).is_ok());
        assert!(checker.check_app(&app("hr", Labels::new())).is_err());
        assert!(checker.check_kube(&kube("dev", labels([("env", "dev")]))).is_ok());
        assert!(checker.check_kube(&kube("prod", labels([("env", "prod")]))).is_err());
    }

    #[test]
    fn kube_identity_unions_granting_roles() {
        let ops = role(
            "ops",
            RoleConditions {
                kube_labels: LabelSelector::any(),
                kube_groups: vec!["system:masters".into()],
                kube_users: vec!["ops-bot".into()],
                ..Default::default()
            },
            RoleConditions { kube_groups: vec!["developers".into()], ..Default::default() },
        );
        let checker = AccessChecker::new([dev(), ops], traits());
        let identity = checker.kube_identity(&kube("dev", labels([("env", "dev")]))).unwrap();
        assert_eq!(identity.groups, ["payments", "system:masters"]);
        assert_eq!(identity.users, ["ops-bot"]);

        let prod = checker.kube_identity(&kube("prod", labels([("env", "prod")]))).unwrap();
        assert_eq!(prod.groups, ["system:masters"]);
        assert!(AccessChecker::new([dev()], traits()).kube_identity(&kube("prod", labels([("env", "prod")]))).is_err());
    }

    #[test]
    fn rules_gate_the_api() {
        let checker = AccessChecker::new([dev()], traits());
        assert!(checker.check_rule(Kind::Server, Verb::List).is_ok());
        assert!(checker.check_rule(Kind::Server, Verb::Delete).is_err());
        assert!(checker.check_rule(Kind::Role, Verb::Read).is_err());

        let auditor = role(
            "auditor",
            RoleConditions {
                rules: vec![Rule { resources: Kind::ALL.to_vec(), verbs: vec![Verb::Read] }],
                ..Default::default()
            },
            RoleConditions {
                rules: vec![Rule { resources: vec![Kind::Token], verbs: vec![Verb::Read] }],
                ..Default::default()
            },
        );
        let checker = AccessChecker::new([auditor], Traits::new());
        assert!(checker.check_rule(Kind::Role, Verb::Read).is_ok());
        assert!(checker.check_rule(Kind::Token, Verb::Read).is_err());
    }

    #[test]
    fn options_take_the_strictest_ttl_and_any_permission() {
        let mut short = dev();
        short.spec.options.max_session_ttl = Duration::from_secs(3600);
        short.spec.options.forward_agent = true;
        short.spec.options.port_forwarding = false;
        let mut long = role("long", RoleConditions::default(), RoleConditions::default());
        long.spec.options.max_session_ttl = Duration::from_secs(36_000);
        let checker = AccessChecker::new([short, long], Traits::new());
        assert_eq!(checker.max_session_ttl(), Duration::from_secs(3600));
        assert!(checker.can_forward_agent());
        assert!(checker.can_port_forward());
        assert_eq!(AccessChecker::new([], Traits::new()).max_session_ttl(), MAX_SESSION_TTL);
    }
}
