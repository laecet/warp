//! Kubernetes access: forward API requests to a cluster with the user's
//! identity impersonated, including `exec`, `attach` and `port-forward`
//! upgrades.

pub mod exec;
pub mod kubeconfig;

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use http::header::{AUTHORIZATION, CONNECTION, HOST, HeaderName, HeaderValue, UPGRADE};
use http::{Request, Response, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use warp_types::{KubeCluster, KubeClusterSpec, Labels, Metadata};

use self::exec::ExecTokens;
use self::kubeconfig::{Upstream, UpstreamAuth};
use crate::ProxyError;

const IMPERSONATE_USER: HeaderName = HeaderName::from_static("impersonate-user");
const IMPERSONATE_GROUP: HeaderName = HeaderName::from_static("impersonate-group");

/// Headers that describe one hop, never forwarded.
const HOP_BY_HOP: [HeaderName; 7] = [
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
    HeaderName::from_static("proxy-connection"),
];

#[derive(Debug)]
enum Tokens {
    None,
    Static(String),
    File(std::path::PathBuf),
    Exec(ExecTokens),
}

/// One Kubernetes cluster the proxy can reach.
#[derive(Debug)]
pub struct KubeUpstream {
    name: String,
    labels: Labels,
    server: String,
    tokens: Tokens,
    http: Client<HttpsConnector<HttpConnector>, Body>,
}

impl KubeUpstream {
    pub fn from_kubeconfig(name: &str, path: &Path, context: Option<&str>, labels: Labels) -> Result<Self, ProxyError> {
        Self::new(name, kubeconfig::load(path, context)?, labels)
    }

    pub fn in_cluster(name: &str, labels: Labels) -> Result<Self, ProxyError> {
        Self::new(name, kubeconfig::in_cluster()?, labels)
    }

    fn new(name: &str, upstream: Upstream, labels: Labels) -> Result<Self, ProxyError> {
        warp_api::tls::init_crypto();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(cfg)?;
        let builder = if upstream.insecure {
            builder.dangerous().with_custom_certificate_verifier(warp_api::client::accept_any_server(provider))
        } else {
            let mut roots = RootCertStore::empty();
            match &upstream.ca_pem {
                Some(pem) => {
                    for cert in CertificateDer::pem_slice_iter(pem) {
                        roots.add(cert.map_err(cfg)?).map_err(cfg)?;
                    }
                }
                None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            }
            builder.with_root_certificates(roots)
        };
        let (tls, tokens) = match upstream.auth {
            UpstreamAuth::ClientCert { cert_pem, key_pem } => {
                let chain: Vec<CertificateDer<'static>> =
                    CertificateDer::pem_slice_iter(&cert_pem).collect::<Result<_, _>>().map_err(cfg)?;
                let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(cfg)?;
                (builder.with_client_auth_cert(chain, key).map_err(cfg)?, Tokens::None)
            }
            UpstreamAuth::None => (builder.with_no_client_auth(), Tokens::None),
            UpstreamAuth::Bearer(token) => (builder.with_no_client_auth(), Tokens::Static(token)),
            UpstreamAuth::TokenFile(path) => (builder.with_no_client_auth(), Tokens::File(path)),
            UpstreamAuth::Exec(exec) => (builder.with_no_client_auth(), Tokens::Exec(ExecTokens::new(exec))),
        };
        let connector = HttpsConnectorBuilder::new().with_tls_config(tls).https_or_http().enable_http1().build();
        let http = Client::builder(TokioExecutor::new()).build(connector);
        Ok(Self {
            name: name.to_owned(),
            labels,
            server: upstream.server.trim_end_matches('/').to_owned(),
            tokens,
            http,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The resource this cluster appears as.
    pub fn resource(&self) -> KubeCluster {
        KubeCluster {
            metadata: Metadata::new(&self.name).with_labels(self.labels.clone()),
            spec: KubeClusterSpec::default(),
        }
    }

    async fn token(&self) -> Result<Option<String>, ProxyError> {
        Ok(match &self.tokens {
            Tokens::None => None,
            Tokens::Static(token) => Some(token.clone()),
            Tokens::File(path) => Some(tokio::fs::read_to_string(path).await?.trim().to_owned()),
            Tokens::Exec(exec) => Some(exec.token().await?),
        })
    }

    /// Forwards `req` to `path` on the API server as `user` in `groups`.
    pub async fn forward(
        &self,
        req: Request<Body>,
        path: &str,
        user: &str,
        groups: &[String],
    ) -> Result<Response<Body>, ProxyError> {
        let (mut parts, body) = req.into_parts();
        let upgrading = parts.headers.contains_key(UPGRADE);
        let client_upgrade = if upgrading { parts.extensions.remove::<hyper::upgrade::OnUpgrade>() } else { None };

        let query = parts.uri.query().map_or_default(|q| format!("?{q}"));
        let uri: Uri =
            format!("{}{path}{query}", self.server).parse().map_err(|e| ProxyError::Upstream(format!("uri: {e}")))?;
        let mut out = Request::builder().method(parts.method).uri(&uri);
        let headers = out.headers_mut().expect("fresh request");
        for (name, value) in &parts.headers {
            let skip = HOP_BY_HOP.contains(name)
                || *name == HOST
                || *name == AUTHORIZATION
                || name.as_str().starts_with("impersonate-")
                || name.as_str().starts_with("warp-")
                || (!upgrading && (*name == CONNECTION || *name == UPGRADE));
            if !skip {
                headers.append(name, value.clone());
            }
        }
        if let Some(authority) = uri.authority() {
            headers.insert(
                HOST,
                HeaderValue::from_str(authority.as_str()).map_err(|e| ProxyError::Upstream(e.to_string()))?,
            );
        }
        headers.insert(IMPERSONATE_USER, header_value(user)?);
        for group in groups {
            headers.append(IMPERSONATE_GROUP, header_value(group)?);
        }
        if let Some(token) = self.token().await? {
            headers.insert(AUTHORIZATION, header_value(&format!("Bearer {token}"))?);
        }
        let out = out.body(body).map_err(|e| ProxyError::Upstream(e.to_string()))?;
        let mut response = self.http.request(out).await.map_err(|e| ProxyError::Upstream(e.to_string()))?;

        if response.status() == StatusCode::SWITCHING_PROTOCOLS
            && let Some(client_upgrade) = client_upgrade
        {
            let upstream_upgrade = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok((client, upstream)) => {
                        let mut client = TokioIo::new(client);
                        let mut upstream = TokioIo::new(upstream);
                        if let Err(err) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                            tracing::debug!(error = %err, "upgraded stream ended");
                        }
                    }
                    Err(err) => tracing::warn!(error = %err, "upgrade failed"),
                }
            });
        }
        Ok(response.map(Body::new))
    }
}

fn header_value(value: &str) -> Result<HeaderValue, ProxyError> {
    HeaderValue::from_str(value).map_err(|_| ProxyError::Upstream(format!("invalid header value {value:?}")))
}

fn cfg(err: impl std::fmt::Display) -> ProxyError {
    ProxyError::Config(err.to_string())
}
