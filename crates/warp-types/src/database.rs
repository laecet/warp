use serde::{Deserialize, Serialize};

use crate::{Kind, Metadata, ValidationError, resource};

/// A database reached through an agent that runs next to it. People
/// connect with their usual client; the agent signs in to the database
/// with a short-lived certificate for the database user their roles allow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename = "database")]
pub struct Database {
    pub metadata: Metadata,
    pub spec: DatabaseSpec,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseProtocol {
    #[default]
    Postgres,
    /// ClickHouse's native protocol, over TLS.
    Clickhouse,
    /// ClickHouse's HTTPS interface.
    #[serde(rename = "clickhouse-http")]
    ClickhouseHttp,
}

impl DatabaseProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            DatabaseProtocol::Postgres => "postgres",
            DatabaseProtocol::Clickhouse => "clickhouse",
            DatabaseProtocol::ClickhouseHttp => "clickhouse-http",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            DatabaseProtocol::Postgres => 5432,
            DatabaseProtocol::Clickhouse => 9440,
            DatabaseProtocol::ClickhouseHttp => 8443,
        }
    }

    /// Whether a connection is for one named database that roles must
    /// list in `db_names`. A ClickHouse connection is not: its user's own
    /// grants decide which databases it reads.
    pub fn names_databases(self) -> bool {
        self == DatabaseProtocol::Postgres
    }

    /// Whether the agent can create database users on demand.
    pub fn creates_users(self) -> bool {
        self == DatabaseProtocol::Postgres
    }
}

impl std::str::FromStr for DatabaseProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "postgres" | "postgresql" => Ok(DatabaseProtocol::Postgres),
            "clickhouse" => Ok(DatabaseProtocol::Clickhouse),
            "clickhouse-http" => Ok(DatabaseProtocol::ClickhouseHttp),
            other => {
                Err(format!("unknown database protocol {other:?}: expected postgres, clickhouse or clickhouse-http"))
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSpec {
    #[serde(default)]
    pub protocol: DatabaseProtocol,
    /// Where the agent reaches the database: `host[:port]`.
    pub uri: String,
    /// Set when the agent may create database users on demand; roles with
    /// `create_db_user` then sign people in under their own name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_user: Option<String>,
}

impl DatabaseSpec {
    /// The host and port of `uri`, the port defaulting to the protocol's.
    pub fn host_port(&self) -> Result<(String, u16), ValidationError> {
        let uri = self.uri.as_str();
        let bad = || ValidationError::invalid(format!("uri {uri:?} must be host[:port]"));
        if uri.is_empty() || uri.contains("://") || uri.contains('/') || uri.contains(char::is_whitespace) {
            return Err(bad());
        }
        let (host, port) = match uri.strip_prefix('[') {
            // An IPv6 literal: `[::1]:5432`.
            Some(rest) => {
                let (host, tail) = rest.split_once(']').ok_or_else(bad)?;
                (host, tail.strip_prefix(':'))
            }
            None => match uri.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (uri, None),
            },
        };
        let port = match port {
            Some(port) => port.parse().map_err(|_| bad())?,
            None => self.protocol.default_port(),
        };
        if host.is_empty() {
            return Err(bad());
        }
        Ok((host.to_owned(), port))
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.host_port()?;
        if self.admin_user.as_deref().is_some_and(str::is_empty) {
            return Err(ValidationError::invalid("admin_user must not be empty"));
        }
        Ok(())
    }
}

resource!(Database, Kind::Database);

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(uri: &str) -> DatabaseSpec {
        DatabaseSpec { uri: uri.into(), ..DatabaseSpec::default() }
    }

    #[test]
    fn uri_is_host_and_optional_port() {
        assert_eq!(spec("db.internal").host_port().unwrap(), ("db.internal".into(), 5432));
        assert_eq!(spec("10.0.0.5:6432").host_port().unwrap(), ("10.0.0.5".into(), 6432));
        assert_eq!(spec("[::1]:5433").host_port().unwrap(), ("::1".into(), 5433));
        assert_eq!(spec("[::1]").host_port().unwrap(), ("::1".into(), 5432));
        for bad in ["", "postgres://db", "db:port", ":5432", "db/x", "a b"] {
            assert!(spec(bad).validate().is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn serialises_plainly() {
        let db = Database { metadata: Metadata::new("orders"), spec: spec("db:5432") };
        let json = serde_json::to_value(&db).unwrap();
        assert_eq!(json["kind"], "database");
        assert_eq!(json["spec"], serde_json::json!({"protocol": "postgres", "uri": "db:5432"}));
        assert_eq!("postgresql".parse::<DatabaseProtocol>(), Ok(DatabaseProtocol::Postgres));
        assert!("oracle".parse::<DatabaseProtocol>().is_err());
    }
}
