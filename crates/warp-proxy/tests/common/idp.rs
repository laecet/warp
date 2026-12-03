//! A tiny `OpenID` Connect provider for tests: discovery, a key set, an
//! authorize endpoint that signs the user in at once, and a token endpoint
//! that issues an ES256 ID token with whatever claims the test chose.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;

#[derive(Clone)]
pub struct Idp {
    pub issuer: String,
    inner: Arc<Inner>,
}

struct Inner {
    signing_pem: String,
    jwk: serde_json::Value,
    /// Claims the next sign-in gets; `sub` and `nonce` are added.
    pub claims: Mutex<serde_json::Map<String, serde_json::Value>>,
    codes: Mutex<HashMap<String, (String, String)>>,
    pub token_requests: Mutex<Vec<HashMap<String, String>>>,
}

impl Idp {
    pub async fn start() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let raw = key.public_key_raw();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "kid": "test-1", "use": "sig", "alg": "ES256",
            "x": b64.encode(&raw[1..33]), "y": b64.encode(&raw[33..65]),
        });
        let inner = Arc::new(Inner {
            signing_pem: key.serialize_pem(),
            jwk,
            claims: Mutex::new(serde_json::Map::new()),
            codes: Mutex::new(HashMap::new()),
            token_requests: Mutex::new(Vec::new()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let idp = Self { issuer: issuer.clone(), inner };
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(idp.clone());
        tokio::spawn(axum::serve(listener, router).into_future());
        idp
    }

    pub fn inner_token_requests(&self) -> Vec<HashMap<String, String>> {
        self.inner.token_requests.lock().unwrap().clone()
    }

    pub fn set_claims(&self, claims: &serde_json::Value) {
        *self.inner.claims.lock().unwrap() = claims.as_object().cloned().unwrap_or_default();
    }
}

async fn discovery(State(idp): State<Idp>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "issuer": idp.issuer,
        "authorization_endpoint": format!("{}/authorize", idp.issuer),
        "token_endpoint": format!("{}/token", idp.issuer),
        "jwks_uri": format!("{}/jwks", idp.issuer),
    }))
}

async fn jwks(State(idp): State<Idp>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "keys": [idp.inner.jwk] }))
}

/// No login page: the user is whoever the test configured.
async fn authorize(State(idp): State<Idp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let code = format!("code-{}", rand::random::<u32>());
    idp.inner.codes.lock().unwrap().insert(code.clone(), (q["nonce"].clone(), q["code_challenge"].clone()));
    Redirect::to(&format!("{}?code={code}&state={}", q["redirect_uri"], q["state"])).into_response()
}

async fn token(State(idp): State<Idp>, Form(form): Form<HashMap<String, String>>) -> Response {
    idp.inner.token_requests.lock().unwrap().push(form.clone());
    let Some((nonce, challenge)) = idp.inner.codes.lock().unwrap().remove(form.get("code").map_or("", String::as_str))
    else {
        return (axum::http::StatusCode::BAD_REQUEST, "unknown code").into_response();
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes()));
    if expected != challenge {
        return (axum::http::StatusCode::BAD_REQUEST, "pkce mismatch").into_response();
    }
    let now = chrono::Utc::now().timestamp();
    let mut claims = idp.inner.claims.lock().unwrap().clone();
    claims.insert("iss".into(), idp.issuer.clone().into());
    claims.insert("aud".into(), form.get("client_id").cloned().unwrap_or_default().into());
    claims.insert("sub".into(), "subject-1".into());
    claims.insert("iat".into(), now.into());
    claims.insert("exp".into(), (now + 300).into());
    claims.insert("nonce".into(), nonce.into());
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("test-1".into());
    let key = jsonwebtoken::EncodingKey::from_ec_pem(idp.inner.signing_pem.as_bytes()).unwrap();
    let id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
    Json(serde_json::json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token })).into_response()
}
