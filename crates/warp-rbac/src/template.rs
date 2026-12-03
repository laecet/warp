use warp_types::Traits;

const OPEN: &str = "{{trait.";
const CLOSE: &str = "}}";

/// Expands every `{{trait.<name>}}` in `value` from the user's traits.
///
/// A value with no template is returned unchanged. A template with no
/// matching trait expands to nothing, so a role written for traits the user
/// lacks grants nothing rather than granting the literal text. Several
/// templates in one value expand to the cartesian product. Trait values
/// are inserted literally: a value that itself looks like a template is
/// text, never expanded, since traits can come from an identity provider.
pub fn expand(value: &str, traits: &Traits) -> Vec<String> {
    let mut outputs = vec![String::new()];
    let mut rest = value;
    loop {
        let Some(start) = rest.find(OPEN) else {
            for out in &mut outputs {
                out.push_str(rest);
            }
            return outputs;
        };
        let after_open = start + OPEN.len();
        let Some(len) = rest[after_open..].find(CLOSE) else {
            for out in &mut outputs {
                out.push_str(rest);
            }
            return outputs;
        };
        let literal = &rest[..start];
        let name = &rest[after_open..after_open + len];
        rest = &rest[after_open + len + CLOSE.len()..];
        let Some(values) = traits.get(name) else {
            return Vec::new();
        };
        let values: Vec<&String> = values.iter().filter(|v| !v.is_empty()).collect();
        outputs =
            outputs.iter().flat_map(|prefix| values.iter().map(move |v| format!("{prefix}{literal}{v}"))).collect();
        if outputs.is_empty() {
            return outputs;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn traits() -> Traits {
        Traits::from([
            ("logins".to_string(), vec!["alice".to_string(), "deploy".to_string()]),
            ("team".to_string(), vec!["payments".to_string()]),
            ("empty".to_string(), vec![String::new()]),
        ])
    }

    #[test]
    fn literals_pass_through() {
        assert_eq!(expand("root", &traits()), ["root"]);
        assert_eq!(expand("{{trait.logins", &traits()), ["{{trait.logins"]);
    }

    #[test]
    fn expands_to_every_value() {
        assert_eq!(expand("{{trait.logins}}", &traits()), ["alice", "deploy"]);
        assert_eq!(expand("{{trait.logins}}-admin", &traits()), ["alice-admin", "deploy-admin"]);
        assert_eq!(expand("{{trait.team}}:{{trait.logins}}", &traits()), ["payments:alice", "payments:deploy"]);
    }

    #[test]
    fn missing_or_empty_traits_grant_nothing() {
        assert!(expand("{{trait.missing}}", &traits()).is_empty());
        assert!(expand("{{trait.empty}}", &traits()).is_empty());
        assert!(expand("{{trait.missing}}", &Traits::new()).is_empty());
    }

    #[test]
    fn trait_values_are_text_not_templates() {
        let hostile = Traits::from([
            ("name".to_string(), vec!["{{trait.name}}".to_string()]),
            ("groups".to_string(), vec!["{{trait.logins}}".to_string(), "ops".to_string()]),
            ("logins".to_string(), vec!["alice".to_string()]),
        ]);
        assert_eq!(expand("{{trait.name}}", &hostile), ["{{trait.name}}"]);
        assert_eq!(expand("g-{{trait.groups}}", &hostile), ["g-{{trait.logins}}", "g-ops"]);
        assert_eq!(expand("{{trait.logins}}@{{trait.groups}}", &hostile), ["alice@{{trait.logins}}", "alice@ops"]);
    }
}
