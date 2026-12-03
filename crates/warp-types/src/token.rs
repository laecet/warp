use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// Permission for a new service to join the cluster. With the `token` join
/// method the name is a secret, spent on first use; with `iam` or
/// `kubernetes` it is a public rule matched against the caller's AWS or
/// Kubernetes identity, and stays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "token")]
pub struct Token {
    pub metadata: Metadata,
    pub spec: TokenSpec,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSpec {
    /// Services the holder may join as.
    pub roles: Vec<SystemRole>,
    #[serde(default, skip_serializing_if = "JoinMethod::is_token")]
    pub join_method: JoinMethod,
    /// Who may join with an `iam` or `kubernetes` token; any rule matching
    /// is enough.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<TokenRule>,
    /// For a `kubernetes` token admitting service accounts of another
    /// cluster: the OIDC issuer of that cluster's service account tokens.
    /// Set, the auth service checks a joining token's signature against the
    /// keys the issuer publishes instead of asking its own API server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_issuer: Option<String>,
}

/// How a joining service proves it may use a token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinMethod {
    /// It knows the token's name, which is a secret.
    #[default]
    Token,
    /// It presents a `sts:GetCallerIdentity` request signed with its AWS
    /// credentials; the auth service sends it to STS and matches the answer.
    Iam,
    /// It presents its Kubernetes service account token; the auth service
    /// asks the API server it runs in who that is, or verifies the token
    /// against its issuer's keys when the token names one, and matches the
    /// answer.
    Kubernetes,
}

impl JoinMethod {
    pub fn is_token(&self) -> bool {
        *self == JoinMethod::Token
    }

    pub fn as_str(self) -> &'static str {
        match self {
            JoinMethod::Token => "token",
            JoinMethod::Iam => "iam",
            JoinMethod::Kubernetes => "kubernetes",
        }
    }
}

impl std::str::FromStr for JoinMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "token" => Ok(JoinMethod::Token),
            "iam" => Ok(JoinMethod::Iam),
            "kubernetes" => Ok(JoinMethod::Kubernetes),
            other => Err(format!("unknown join method {other:?}: expected token, iam or kubernetes")),
        }
    }
}

/// One identity a rule-based token admits: an AWS principal for `iam`, a
/// service account for `kubernetes`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRule {
    /// The 12-digit account the caller's credentials belong to.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aws_account: String,
    /// The caller's ARN as STS reports it, `*` matching any run of
    /// characters: `arn:aws:sts::123456789012:assumed-role/warp-agent-*`.
    /// Any identity in the account when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_arn: Option<String>,
    /// The namespace of the service account, for `kubernetes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// The service account's name, `*` matching any run of characters; any
    /// account in the namespace when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
}

impl TokenRule {
    pub fn matches(&self, account: &str, arn: &str) -> bool {
        !self.aws_account.is_empty()
            && self.aws_account == account
            && self.aws_arn.as_deref().is_none_or(|pattern| glob(pattern, arn))
    }

    /// Whether a service account `namespace:name` is admitted.
    pub fn matches_service_account(&self, namespace: &str, name: &str) -> bool {
        self.namespace.as_deref() == Some(namespace)
            && self.service_account.as_deref().is_none_or(|pattern| glob(pattern, name))
    }

    fn validate(&self, method: JoinMethod) -> Result<(), ValidationError> {
        match method {
            JoinMethod::Iam => {
                if self.aws_account.len() != 12 || !self.aws_account.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ValidationError::invalid(format!(
                        "aws_account {:?} is not a 12-digit account ID",
                        self.aws_account
                    )));
                }
                if self.namespace.is_some() || self.service_account.is_some() {
                    return Err(ValidationError::invalid("namespace and service_account apply to kubernetes tokens"));
                }
            }
            JoinMethod::Kubernetes => {
                if self.namespace.as_deref().is_none_or(str::is_empty) {
                    return Err(ValidationError::invalid("a kubernetes rule needs a namespace"));
                }
                if !self.aws_account.is_empty() || self.aws_arn.is_some() {
                    return Err(ValidationError::invalid("aws_account and aws_arn apply to iam tokens"));
                }
            }
            JoinMethod::Token => {
                return Err(ValidationError::invalid("allow rules apply to iam and kubernetes tokens"));
            }
        }
        Ok(())
    }
}

/// `*` matches any run of characters, everything else itself.
fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else { return false };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else { return rest.is_empty() };
    for part in middle {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// Roles a Warp process can run, as opposed to roles granted to people.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemRole {
    Auth,
    Proxy,
    Server,
    Kube,
    App,
    /// A database agent: announces databases and signs in to them for people.
    Db,
    /// The Kubernetes operator: manages users, roles, connectors and tokens.
    Operator,
    /// A leaf cluster establishing trust with this root.
    TrustedCluster,
}

impl SystemRole {
    pub const ALL: [SystemRole; 8] = [
        SystemRole::Auth,
        SystemRole::Proxy,
        SystemRole::Server,
        SystemRole::Kube,
        SystemRole::App,
        SystemRole::Db,
        SystemRole::Operator,
        SystemRole::TrustedCluster,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            SystemRole::Auth => "auth",
            SystemRole::Proxy => "proxy",
            SystemRole::Server => "server",
            SystemRole::Kube => "kube",
            SystemRole::App => "app",
            SystemRole::Db => "db",
            SystemRole::Operator => "operator",
            SystemRole::TrustedCluster => "trusted_cluster",
        }
    }
}

impl Token {
    pub fn new(secret: impl Into<String>, roles: impl IntoIterator<Item = SystemRole>) -> Self {
        Self {
            metadata: Metadata::new(secret),
            spec: TokenSpec { roles: roles.into_iter().collect(), ..TokenSpec::default() },
        }
    }
}

impl TokenSpec {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.roles.is_empty() {
            return Err(ValidationError::invalid("token must grant at least one role"));
        }
        if self.roles.contains(&SystemRole::Auth) {
            return Err(ValidationError::invalid("join tokens may not grant the auth role"));
        }
        if let Some(issuer) = &self.kubernetes_issuer {
            if self.join_method != JoinMethod::Kubernetes {
                return Err(ValidationError::invalid("kubernetes_issuer applies to kubernetes tokens"));
            }
            let host = issuer.strip_prefix("https://").and_then(|rest| rest.split('/').next()).unwrap_or_default();
            if host.is_empty() || issuer.chars().any(char::is_whitespace) {
                return Err(ValidationError::invalid(format!("kubernetes_issuer {issuer:?} must be an https URL")));
            }
        }
        match self.join_method {
            JoinMethod::Token if !self.allow.is_empty() => {
                Err(ValidationError::invalid("allow rules apply to the iam and kubernetes join methods only"))
            }
            JoinMethod::Token => Ok(()),
            method if self.allow.is_empty() => {
                Err(ValidationError::invalid(format!("a {} token needs at least one allow rule", method.as_str())))
            }
            method => self.allow.iter().try_for_each(|rule| rule.validate(method)),
        }
    }
}

resource!(Token, Kind::Token);

#[cfg(test)]
mod tests {
    use super::*;

    fn iam(rules: Vec<TokenRule>) -> TokenSpec {
        TokenSpec { roles: vec![SystemRole::Kube], join_method: JoinMethod::Iam, allow: rules, kubernetes_issuer: None }
    }

    fn rule(account: &str, arn: Option<&str>) -> TokenRule {
        TokenRule { aws_account: account.into(), aws_arn: arn.map(Into::into), ..TokenRule::default() }
    }

    fn sa(namespace: &str, name: Option<&str>) -> TokenRule {
        TokenRule { namespace: Some(namespace.into()), service_account: name.map(Into::into), ..TokenRule::default() }
    }

    #[test]
    fn kubernetes_rules_match_service_accounts() {
        let spec = TokenSpec {
            roles: vec![SystemRole::Proxy],
            join_method: JoinMethod::Kubernetes,
            allow: vec![sa("warp", Some("warp-hub-*"))],
            kubernetes_issuer: None,
        };
        spec.validate().unwrap();
        assert!(spec.allow[0].matches_service_account("warp", "warp-hub-proxy"));
        assert!(!spec.allow[0].matches_service_account("warp", "other"));
        assert!(!spec.allow[0].matches_service_account("default", "warp-hub-proxy"));
        assert!(!spec.allow[0].matches("123456789012", "arn"), "a kubernetes rule admits no AWS identity");
        assert!(sa("warp", None).matches_service_account("warp", "anything"));
        let mixed = TokenSpec {
            allow: vec![TokenRule { aws_account: "123456789012".into(), ..sa("warp", None) }],
            ..spec.clone()
        };
        assert!(mixed.validate().is_err());
        let empty_ns = TokenSpec { allow: vec![sa("", None)], ..spec.clone() };
        assert!(empty_ns.validate().is_err());
        let none = TokenSpec { allow: vec![], ..spec };
        assert!(none.validate().is_err());
        let json = serde_json::to_value(sa("warp", Some("x"))).unwrap();
        assert_eq!(json, serde_json::json!({"namespace": "warp", "service_account": "x"}));
        assert_eq!("kubernetes".parse::<JoinMethod>(), Ok(JoinMethod::Kubernetes));
    }

    #[test]
    fn kubernetes_issuer_needs_https_and_a_kubernetes_token() {
        let spec = TokenSpec {
            roles: vec![SystemRole::Kube],
            join_method: JoinMethod::Kubernetes,
            allow: vec![sa("warp", Some("warp-agent"))],
            kubernetes_issuer: Some("https://issuer.example.com/tenant/cluster/".into()),
        };
        spec.validate().unwrap();
        for bad in ["http://issuer.example.com/", "https://", "https:///path", "https://a b/", "issuer.example.com"] {
            let spec = TokenSpec { kubernetes_issuer: Some(bad.into()), ..spec.clone() };
            assert!(spec.validate().is_err(), "{bad:?} accepted");
        }
        let iam = TokenSpec { join_method: JoinMethod::Iam, allow: vec![rule("123456789012", None)], ..spec.clone() };
        assert!(iam.validate().is_err(), "an issuer on an iam token");
        let json = serde_json::to_value(&spec).unwrap();
        assert_eq!(json["kubernetes_issuer"], "https://issuer.example.com/tenant/cluster/");
        let without = TokenSpec { kubernetes_issuer: None, ..spec };
        assert!(serde_json::to_value(&without).unwrap().get("kubernetes_issuer").is_none());
    }

    #[test]
    fn glob_matches_runs() {
        assert!(glob(
            "arn:*:role/warp-*",
            "arn:aws:sts::1:assumed-role/warp-agent/s1".replace("assumed-role", "role").as_str()
        ));
        assert!(glob("abc", "abc"));
        assert!(!glob("abc", "abcd"));
        assert!(glob("a*", "a"));
        assert!(glob("*", ""));
        assert!(glob("*b*", "abc"));
        assert!(!glob("a*c", "ab"));
        assert!(!glob("a*bc*bc", "abc"));
        assert!(glob("a*bc*bc", "abcbc"));
    }

    #[test]
    fn rule_needs_account_and_arn() {
        let r = rule("123456789012", Some("arn:aws:sts::123456789012:assumed-role/warp-agent-*"));
        assert!(r.matches("123456789012", "arn:aws:sts::123456789012:assumed-role/warp-agent-eu/eks-1"));
        assert!(!r.matches("123456789012", "arn:aws:sts::123456789012:assumed-role/admin/eks-1"));
        assert!(!r.matches("210987654321", "arn:aws:sts::123456789012:assumed-role/warp-agent-eu/eks-1"));
        assert!(rule("123456789012", None).matches("123456789012", "anything"));
    }

    #[test]
    fn validation() {
        assert!(iam(vec![rule("123456789012", None)]).validate().is_ok());
        assert!(iam(vec![]).validate().is_err());
        assert!(iam(vec![rule("1234", None)]).validate().is_err());
        assert!(iam(vec![rule("12345678901x", None)]).validate().is_err());
        let mut token = iam(vec![rule("123456789012", None)]);
        token.join_method = JoinMethod::Token;
        assert!(token.validate().is_err());
    }

    #[test]
    fn plain_tokens_serialise_as_before() {
        let token = Token::new("s", [SystemRole::Kube]);
        let json = serde_json::to_value(&token.spec).unwrap();
        assert_eq!(json, serde_json::json!({"roles": ["kube"]}));
    }
}
