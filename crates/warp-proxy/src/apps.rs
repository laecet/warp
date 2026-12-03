//! Application access: forward HTTP to an internal web app with the user's
//! identity attached.

use std::sync::Arc;

use axum::body::Body;
use http::header::{AUTHORIZATION, CONNECTION, COOKIE, HOST, HeaderName, HeaderValue, UPGRADE};
use http::{Request, Response, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use warp_types::{App, AppSpec, Labels, Metadata};

use crate::ProxyError;

/// Headers the proxy sets on every request it forwards to an app.
pub const JWT_HEADER: HeaderName = HeaderName::from_static("warp-jwt");
pub const USER_HEADER: HeaderName = HeaderName::from_static("warp-user");
pub const ROLES_HEADER: HeaderName = HeaderName::from_static("warp-roles");
pub const SESSION_COOKIE: &str = "warp_session";

const HOP_BY_HOP: [HeaderName; 7] = [
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
    HeaderName::from_static("proxy-connection"),
];

/// Who the request is for, as the app should see it.
#[derive(Clone, Debug)]
pub struct AppCaller {
    pub user: String,
    pub roles: Vec<String>,
    pub jwt: String,
}

#[derive(Debug)]
pub struct AppUpstream {
    name: String,
    labels: Labels,
    uri: String,
    public_addr: Option<String>,
    http: Client<HttpsConnector<HttpConnector>, Body>,
}

impl AppUpstream {
    pub fn new(
        name: &str,
        uri: &str,
        public_addr: Option<String>,
        labels: Labels,
        insecure: bool,
    ) -> Result<Self, ProxyError> {
        let parsed: Uri = uri.parse().map_err(|e| ProxyError::Config(format!("app {name}: uri: {e}")))?;
        if !matches!(parsed.scheme_str(), Some("http" | "https")) {
            return Err(ProxyError::Config(format!("app {name}: uri must be http:// or https://")));
        }
        warp_api::tls::init_crypto();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(cfg)?;
        let tls = if insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(warp_api::client::accept_any_server(provider))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        let connector = HttpsConnectorBuilder::new().with_tls_config(tls).https_or_http().enable_http1().build();
        Ok(Self {
            name: name.to_owned(),
            labels,
            uri: uri.trim_end_matches('/').to_owned(),
            public_addr,
            http: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn public_addr(&self) -> Option<&str> {
        self.public_addr.as_deref()
    }

    pub fn resource(&self) -> App {
        App {
            metadata: Metadata::new(&self.name).with_labels(self.labels.clone()),
            spec: AppSpec { uri: self.uri.clone(), public_addr: self.public_addr.clone(), insecure_skip_verify: false },
        }
    }

    /// Forwards `req` to `path` on the app as `caller`.
    pub async fn forward(
        &self,
        req: Request<Body>,
        path: &str,
        caller: &AppCaller,
        forwarded_host: &str,
    ) -> Result<Response<Body>, ProxyError> {
        let (mut parts, body) = req.into_parts();
        let upgrading = parts.headers.contains_key(UPGRADE);
        let client_upgrade = if upgrading { parts.extensions.remove::<hyper::upgrade::OnUpgrade>() } else { None };

        let query = parts.uri.query().map_or_default(|q| format!("?{q}"));
        let uri: Uri =
            format!("{}{path}{query}", self.uri).parse().map_err(|e| ProxyError::Upstream(format!("uri: {e}")))?;
        let mut out = Request::builder().method(parts.method).uri(&uri);
        let headers = out.headers_mut().expect("fresh request");
        for (name, value) in &parts.headers {
            let skip = HOP_BY_HOP.contains(name)
                || *name == HOST
                || *name == AUTHORIZATION
                || *name == COOKIE
                || name.as_str().starts_with("warp-")
                || (!upgrading && (*name == CONNECTION || *name == UPGRADE));
            if !skip {
                headers.append(name, value.clone());
            }
        }
        if let Some(cookies) = parts.headers.get(COOKIE).and_then(|v| v.to_str().ok()) {
            let kept: Vec<&str> =
                cookies.split(';').map(str::trim).filter(|c| !c.starts_with(&format!("{SESSION_COOKIE}="))).collect();
            if !kept.is_empty() {
                headers.insert(COOKIE, value(&kept.join("; "))?);
            }
        }
        if let Some(authority) = uri.authority() {
            headers.insert(HOST, value(authority.as_str())?);
        }
        headers.insert(JWT_HEADER, value(&caller.jwt)?);
        headers.insert(USER_HEADER, value(&caller.user)?);
        headers.insert(ROLES_HEADER, value(&caller.roles.join(","))?);
        headers.insert(HeaderName::from_static("x-forwarded-host"), value(forwarded_host)?);
        headers.insert(HeaderName::from_static("x-forwarded-proto"), HeaderValue::from_static("https"));

        let out = out.body(body).map_err(|e| ProxyError::Upstream(e.to_string()))?;
        let mut response = self.http.request(out).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(client_upgrade) = client_upgrade
        {
            let upstream_upgrade = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                if let Ok((client, upstream)) = tokio::try_join!(client_upgrade, upstream_upgrade) {
                    let mut client = TokioIo::new(client);
                    let mut upstream = TokioIo::new(upstream);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
        Ok(response.map(Body::new))
    }
}

fn value(v: &str) -> Result<HeaderValue, ProxyError> {
    HeaderValue::from_str(v).map_err(|_| ProxyError::Upstream(format!("invalid header value {v:?}")))
}

fn cfg(err: impl std::fmt::Display) -> ProxyError {
    ProxyError::Config(err.to_string())
}
