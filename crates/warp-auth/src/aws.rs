//! Joining with AWS credentials. The joining service signs an
//! `sts:GetCallerIdentity` request but does not send it; the auth service
//! checks it is exactly that request, bound to a challenge it issued, sends
//! it to STS itself and trusts the identity STS answers with. The service
//! never hands over its credentials, only one signature over one request.

use std::fmt::Write as _;
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Signed into every request, so a signature made for one challenge cannot
/// be replayed against another.
pub const CHALLENGE_HEADER: &str = "x-warp-challenge";

const BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";
const CONTENT_TYPE: &str = "application/x-www-form-urlencoded; charset=utf-8";
const GLOBAL_HOST: &str = "sts.amazonaws.com";

#[derive(Debug, thiserror::Error)]
pub enum AwsError {
    #[error("no AWS credentials: {0}")]
    Credentials(String),
    #[error("rejected STS request: {0}")]
    Rejected(String),
    #[error("STS: {0}")]
    Sts(String),
}

/// A `GetCallerIdentity` request as the joining service signed it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedStsRequest {
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Who STS says signed the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwsIdentity {
    pub account: String,
    pub arn: String,
}

#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").field("access_key_id", &self.access_key_id).finish_non_exhaustive()
    }
}

impl Credentials {
    /// The environment's credentials: `AWS_ACCESS_KEY_ID` and friends, or
    /// the container credentials endpoint ECS and EKS Pod Identity provide.
    pub async fn load() -> Result<Self, AwsError> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        if let (Some(id), Some(secret)) = (env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY")) {
            return Ok(Self { access_key_id: id, secret_access_key: secret, session_token: env("AWS_SESSION_TOKEN") });
        }
        let url = match (env("AWS_CONTAINER_CREDENTIALS_FULL_URI"), env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")) {
            (Some(full), _) => full,
            (None, Some(relative)) => format!("http://169.254.170.2{relative}"),
            (None, None) => {
                return Err(AwsError::Credentials(
                    "set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or run with a container credentials endpoint \
                     (EKS Pod Identity, ECS)"
                        .into(),
                ));
            }
        };
        let token = match (env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"), env("AWS_CONTAINER_AUTHORIZATION_TOKEN")) {
            (Some(path), _) => Some(
                std::fs::read_to_string(&path)
                    .map_err(|e| AwsError::Credentials(format!("{path}: {e}")))?
                    .trim()
                    .to_owned(),
            ),
            (None, token) => token,
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| AwsError::Credentials(e.to_string()))?;
        let mut request = http.get(&url);
        if let Some(token) = token {
            request = request.header("Authorization", token);
        }
        let response = request.send().await.map_err(|e| AwsError::Credentials(format!("{url}: {e}")))?;
        if !response.status().is_success() {
            return Err(AwsError::Credentials(format!("{url}: {}", response.status())));
        }
        let c: Container = response.json().await.map_err(|e| AwsError::Credentials(format!("{url}: {e}")))?;
        Ok(Self { access_key_id: c.access_key_id, secret_access_key: c.secret_access_key, session_token: c.token })
    }
}

/// The STS endpoint for `region`, or the global one.
pub fn sts_host(region: Option<&str>) -> String {
    region.filter(|r| !r.is_empty()).map_or_else(|| GLOBAL_HOST.to_owned(), |r| format!("sts.{r}.amazonaws.com"))
}

/// Signs `GetCallerIdentity` for `host`, carrying `challenge`.
pub fn sign_get_caller_identity(
    credentials: &Credentials,
    host: &str,
    challenge: &str,
    now: DateTime<Utc>,
) -> SignedStsRequest {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let mut headers = vec![
        ("content-type".to_owned(), CONTENT_TYPE.to_owned()),
        ("host".to_owned(), host.to_owned()),
        ("x-amz-date".to_owned(), amz_date),
        (CHALLENGE_HEADER.to_owned(), challenge.to_owned()),
    ];
    if let Some(token) = &credentials.session_token {
        headers.push(("x-amz-security-token".to_owned(), token.clone()));
    }
    let authorization = sigv4(credentials, "POST", "/", "", &headers, BODY, region_of(host), "sts");
    headers.push(("authorization".to_owned(), authorization));
    headers.retain(|(name, _)| name != "host");
    SignedStsRequest { host: host.to_owned(), headers, body: BODY.to_owned() }
}

/// The `SigV4` `Authorization` header for one request. `headers` are signed in
/// full; names must be lowercase.
#[allow(clippy::too_many_arguments)]
fn sigv4(
    credentials: &Credentials,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: &str,
    region: &str,
    service: &str,
) -> String {
    let date_time = &headers.iter().find(|(n, _)| n == "x-amz-date").expect("x-amz-date is signed").1;
    let date = &date_time[..8];
    let mut sorted: Vec<&(String, String)> = headers.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = sorted.iter().fold(String::new(), |mut out, (n, v)| {
        let _ = writeln!(out, "{n}:{}", v.trim());
        out
    });
    let signed_headers = sorted.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(";");
    let canonical_request =
        format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{}", hex(&Sha256::digest(body)));
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}", hex(&Sha256::digest(canonical_request.as_bytes())));
    let key = [date, region, service, "aws4_request"]
        .iter()
        .fold(format!("AWS4{}", credentials.secret_access_key).into_bytes(), |key, part| hmac(&key, part.as_bytes()));
    let signature = hex(&hmac(&key, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    )
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The signing region an STS host implies; the global endpoint signs as us-east-1.
fn region_of(host: &str) -> &str {
    host.strip_prefix("sts.").and_then(|h| h.strip_suffix(".amazonaws.com")).unwrap_or("us-east-1")
}

/// Refuses anything but `GetCallerIdentity` to an STS endpoint, signed
/// over `challenge`. Only this request reaches STS, so a joining service
/// cannot make the auth service call anywhere else or do anything else.
pub fn check(request: &SignedStsRequest, challenge: &str) -> Result<(), AwsError> {
    let host = request.host.as_str();
    let regional = host
        .strip_prefix("sts.")
        .and_then(|h| h.strip_suffix(".amazonaws.com"))
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    if host != GLOBAL_HOST && !regional {
        return Err(AwsError::Rejected(format!("{host:?} is not an STS endpoint")));
    }
    if request.body != BODY {
        return Err(AwsError::Rejected("the body is not GetCallerIdentity".into()));
    }
    let header = |name: &str| -> Result<&str, AwsError> {
        let mut values = request.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
        match (values.next(), values.next()) {
            (Some((_, v)), None) => Ok(v.as_str()),
            (None, _) => Err(AwsError::Rejected(format!("missing {name}"))),
            (Some(_), Some(_)) => Err(AwsError::Rejected(format!("{name} given twice"))),
        }
    };
    if header(CHALLENGE_HEADER)? != challenge {
        return Err(AwsError::Rejected("the challenge does not match".into()));
    }
    let authorization = header("authorization")?;
    let signed = authorization
        .split(", ")
        .find_map(|part| part.strip_prefix("SignedHeaders="))
        .ok_or_else(|| AwsError::Rejected("authorization lists no signed headers".into()))?;
    for required in ["host", CHALLENGE_HEADER] {
        if !signed.split(';').any(|h| h == required) {
            return Err(AwsError::Rejected(format!("{required} is not signed")));
        }
    }
    Ok(())
}

/// Sends a request [`check`] accepted to STS and returns who signed it.
pub async fn identify(http: &reqwest::Client, request: &SignedStsRequest) -> Result<AwsIdentity, AwsError> {
    let mut call = http.post(format!("https://{}/", request.host)).header("accept", "application/json");
    for (name, value) in &request.headers {
        call = call.header(name.as_str(), value.as_str());
    }
    let response = call.body(request.body.clone()).send().await.map_err(|e| AwsError::Sts(e.to_string()))?;
    let status = response.status();
    let text = response.text().await.map_err(|e| AwsError::Sts(e.to_string()))?;
    if !status.is_success() {
        return Err(AwsError::Sts(format!("{status}: {}", text.chars().take(300).collect::<String>())));
    }
    let envelope: Envelope =
        serde_json::from_str(&text).map_err(|e| AwsError::Sts(format!("unexpected answer: {e}")))?;
    let id = envelope.get_caller_identity_response.get_caller_identity_result;
    Ok(AwsIdentity { account: id.account, arn: id.arn })
}

/// The container credentials endpoint's answer.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Container {
    access_key_id: String,
    secret_access_key: String,
    token: Option<String>,
}

/// STS's JSON answer to `GetCallerIdentity`.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Envelope {
    get_caller_identity_response: StsResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StsResponse {
    get_caller_identity_result: StsIdentity,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StsIdentity {
    account: String,
    arn: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Credentials {
        Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    // AWS's published example: IAM ListUsers, 2015-08-30T12:36:00Z.
    #[test]
    fn matches_the_aws_example() {
        let headers = vec![
            ("content-type".to_owned(), CONTENT_TYPE.to_owned()),
            ("host".to_owned(), "iam.amazonaws.com".to_owned()),
            ("x-amz-date".to_owned(), "20150830T123600Z".to_owned()),
        ];
        let auth =
            sigv4(&example(), "GET", "/", "Action=ListUsers&Version=2010-05-08", &headers, "", "us-east-1", "iam");
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    fn signed(host: &str, challenge: &str) -> SignedStsRequest {
        let mut credentials = example();
        credentials.session_token = Some("session".into());
        sign_get_caller_identity(&credentials, host, challenge, Utc::now())
    }

    #[test]
    fn signs_the_challenge_and_host() {
        let request = signed("sts.eu-central-1.amazonaws.com", "c1");
        let auth = &request.headers.iter().find(|(n, _)| n == "authorization").unwrap().1;
        assert!(auth.contains("/eu-central-1/sts/aws4_request"));
        assert!(auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-warp-challenge"));
        check(&request, "c1").unwrap();
        assert_eq!(region_of(GLOBAL_HOST), "us-east-1");
    }

    #[test]
    fn check_refuses_anything_else() {
        assert!(check(&signed("sts.eu-central-1.amazonaws.com", "c1"), "c2").is_err());
        assert!(check(&signed("evil.example.com", "c1"), "c1").is_err());
        assert!(check(&signed("sts.amazonaws.com.evil.com", "c1"), "c1").is_err());
        assert!(check(&signed("sts..amazonaws.com", "c1"), "c1").is_err());
        check(&signed(GLOBAL_HOST, "c1"), "c1").unwrap();

        let mut other_action = signed(GLOBAL_HOST, "c1");
        other_action.body = "Action=AssumeRole&Version=2011-06-15".into();
        assert!(check(&other_action, "c1").is_err());

        let mut twice = signed(GLOBAL_HOST, "c1");
        twice.headers.push((CHALLENGE_HEADER.into(), "c1".into()));
        assert!(check(&twice, "c1").is_err());

        let mut unsigned = signed(GLOBAL_HOST, "c1");
        for (name, value) in &mut unsigned.headers {
            if name == "authorization" {
                *value = value.replace(";x-warp-challenge", "");
            }
        }
        assert!(check(&unsigned, "c1").is_err());
    }
}
