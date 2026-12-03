//! Minimal JSON Web Tokens: `EdDSA` only, compact serialisation, no header options.
//! Used to tell an application behind the proxy who the user is.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use warp_types::Traits;

use crate::{Error, Key, PublicKey, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Username.
    pub sub: String,
    /// Cluster name.
    pub iss: String,
    /// Application the token is for.
    pub aud: String,
    #[serde(with = "chrono::serde::ts_seconds")]
    pub iat: DateTime<Utc>,
    #[serde(with = "chrono::serde::ts_seconds")]
    pub exp: DateTime<Utc>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Traits::is_empty")]
    pub traits: Traits,
}

#[derive(Serialize, Deserialize)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

const ALG: &str = "EdDSA";

pub fn sign(key: &Key, claims: &Claims) -> Result<String> {
    let header = Header { alg: ALG.into(), typ: "JWT".into(), kid: key.public().to_base64() };
    let signing_input =
        format!("{}.{}", B64.encode(serde_json::to_vec(&header)?), B64.encode(serde_json::to_vec(claims)?));
    let signature = key.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", B64.encode(signature)))
}

/// Verifies `token` against `trusted` keys and checks its validity window.
pub fn verify(token: &str, trusted: &[PublicKey], now: DateTime<Utc>) -> Result<Claims> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(Error::InvalidToken("expected three segments".into()));
    };
    let header: Header = serde_json::from_slice(&decode(h)?)?;
    if header.alg != ALG {
        return Err(Error::InvalidToken(format!("unsupported algorithm {}", header.alg)));
    }
    let signature = decode(s)?;
    let signing_input = &token[..h.len() + 1 + p.len()];
    let candidates = trusted.iter().filter(|k| k.to_base64() == header.kid);
    let mut verified = false;
    for key in candidates {
        if key.verify(signing_input.as_bytes(), &signature).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(Error::Untrusted);
    }
    let claims: Claims = serde_json::from_slice(&decode(p)?)?;
    if claims.exp <= now {
        return Err(Error::Expired);
    }
    Ok(claims)
}

fn decode(segment: &str) -> Result<Vec<u8>> {
    B64.decode(segment).map_err(|e| Error::InvalidToken(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(key: &Key) -> Claims {
        let _ = key;
        Claims {
            sub: "alice".into(),
            iss: "main".into(),
            aud: "grafana".into(),
            iat: Utc::now(),
            exp: Utc::now() + chrono::Duration::minutes(5),
            roles: vec!["dev".into()],
            traits: Traits::new(),
        }
    }

    #[test]
    fn round_trip() {
        let key = Key::generate();
        let token = sign(&key, &claims(&key)).unwrap();
        assert_eq!(token.matches('.').count(), 2);
        let got = verify(&token, &[Key::generate().public(), key.public()], Utc::now()).unwrap();
        assert_eq!(got.sub, "alice");
        assert_eq!(got.aud, "grafana");
    }

    #[test]
    fn rejects_tampering_wrong_keys_and_expiry() {
        let key = Key::generate();
        let token = sign(&key, &claims(&key)).unwrap();
        assert!(matches!(verify(&token, &[Key::generate().public()], Utc::now()), Err(Error::Untrusted)));
        assert!(matches!(
            verify(&token, &[key.public()], Utc::now() + chrono::Duration::hours(1)),
            Err(Error::Expired)
        ));

        let mut parts: Vec<String> = token.split('.').map(String::from).collect();
        let mut forged = serde_json::from_slice::<Claims>(&B64.decode(&parts[1]).unwrap()).unwrap();
        forged.sub = "mallory".into();
        parts[1] = B64.encode(serde_json::to_vec(&forged).unwrap());
        assert!(matches!(verify(&parts.join("."), &[key.public()], Utc::now()), Err(Error::Untrusted)));

        let none = format!("{}.{}.", B64.encode(br#"{"alg":"none","typ":"JWT","kid":"x"}"#), parts[1]);
        assert!(matches!(verify(&none, &[key.public()], Utc::now()), Err(Error::InvalidToken(_))));
    }
}
