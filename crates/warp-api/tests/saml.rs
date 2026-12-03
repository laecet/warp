//! Single sign-on against a SAML provider played by the test: it reads the
//! `AuthnRequest` the auth service built and answers it with an assertion
//! signed by the key in its metadata.

mod common;

use std::fmt::Write;
use std::io::Read;
use std::sync::Arc;

use base64::Engine;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use warp_api::client::Trust;
use warp_api::{ApiState, Client, RegisterRequest, SsoCallbackRequest, SsoProtocol, SsoStartRequest, router, tls};
use warp_auth::AuthService;
use warp_auth::xml::{Canonicalization, canonicalize, parse};
use warp_backend::memory::Memory;
use warp_ca::Key;
use warp_types::{
    AttributeMapping, ClaimMapping, Kind, Metadata, OidcConnector, OidcConnectorSpec, Role, SamlConnector,
    SamlConnectorSpec, SystemRole,
};

const IDP_METADATA: &str = include_str!("../../warp-auth/tests/xml/idp-metadata.xml");
const IDP_KEY: &str = include_str!("../../warp-auth/tests/xml/idp-key.pem");
const IDP: &str = "https://idp.test/metadata";
const ACS: &str = "https://console.test/-/warp/sso/saml/acs";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

struct Cluster {
    service: Arc<AuthService>,
    url: String,
    host_ca: String,
}

async fn start() -> Cluster {
    let service = Arc::new(AuthService::open(Arc::new(Memory::new()), "saml").await.unwrap());
    for name in ["dev", "admin"] {
        service.store().create(&Role::new(name, warp_types::RoleSpec::default())).await.unwrap();
    }
    let key = Key::generate();
    let certs =
        service.issue_host_certs(&[SystemRole::Auth], "localhost", &["127.0.0.1".into()], key.public()).unwrap();
    let chain = format!("{}{}", warp_ca::tls::pem(&certs.tls_cert_der), service.host_ca_tls_pem());
    let config = tls::server_config(
        &chain,
        &key.pkcs8_pem().unwrap(),
        &[&service.user_ca_tls_pem(), &service.host_ca_tls_pem()],
        warp_api::ALPN_AUTH,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(tls::serve(
        listener,
        config,
        router(Arc::new(ApiState::new(service.clone()))),
        std::future::pending(),
    ));
    Cluster { host_ca: service.host_ca_tls_pem(), service, url }
}

async fn proxy_client(cluster: &Cluster) -> Client {
    let token =
        cluster.service.create_token(vec![SystemRole::Proxy], std::time::Duration::from_secs(60)).await.unwrap();
    let key = Key::generate();
    let anonymous = Client::anonymous(&cluster.url, &Trust::Ca(cluster.host_ca.clone())).unwrap();
    let certs = anonymous
        .register(&RegisterRequest {
            token,
            roles: vec![SystemRole::Proxy],
            hostname: "proxy".into(),
            names: vec![],
            public_key: key.public().to_base64(),
        })
        .await
        .unwrap();
    Client::with_identity(&cluster.url, &Trust::Ca(certs.host_ca_pem), &certs.tls_cert_pem, &key.pkcs8_pem().unwrap())
        .unwrap()
}

fn connector() -> SamlConnector {
    SamlConnector {
        metadata: Metadata::new("aws"),
        spec: SamlConnectorSpec {
            idp_metadata: Some(IDP_METADATA.into()),
            acs_url: ACS.into(),
            display: Some("AWS".into()),
            attributes_to_roles: vec![
                AttributeMapping { name: "groups".into(), value: "platform".into(), roles: vec!["admin".into()] },
                AttributeMapping { name: "email".into(), value: "*".into(), roles: vec!["dev".into()] },
            ],
            ..Default::default()
        },
    }
}

/// The `AuthnRequest` ID in a redirect URL, as the provider would read it.
fn request_id(redirect: &str) -> String {
    let url = url::Url::parse(redirect).unwrap();
    assert_eq!(url.host_str(), Some("idp.test"));
    let encoded = url.query_pairs().find(|(k, _)| k == "SAMLRequest").map(|(_, v)| v.into_owned()).unwrap();
    let compressed = B64.decode(encoded).unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(&compressed[..]).read_to_string(&mut xml).unwrap();
    let doc = parse(&xml).unwrap();
    let request = doc.root_element();
    assert_eq!(request.attribute("AssertionConsumerServiceURL"), Some(ACS));
    request.attribute("ID").unwrap().to_owned()
}

/// A response answering `in_response_to`, its assertion signed with the
/// provider's key, exactly as `signxml` lays it out.
fn signed_response(in_response_to: &str, email: &str, groups: &[&str]) -> String {
    let now = chrono::Utc::now();
    let stamp = |delta: i64| (now + chrono::TimeDelta::minutes(delta)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let values = groups.iter().fold(String::new(), |mut out, g| {
        let _ = write!(out, "<saml:AttributeValue xsi:type=\"xs:string\">{g}</saml:AttributeValue>");
        out
    });
    let signature = |digest: &str, value: &str| {
        format!(
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#_assertion\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>"
        )
    };
    let response = |signature: &str| {
        format!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" ID=\"_response\" Version=\"2.0\" IssueInstant=\"{issued}\" Destination=\"{ACS}\" InResponseTo=\"{in_response_to}\"><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:Assertion ID=\"_assertion\" Version=\"2.0\" IssueInstant=\"{issued}\"><saml:Issuer>{IDP}</saml:Issuer>{signature}<saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{email}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"{in_response_to}\" NotOnOrAfter=\"{until}\" Recipient=\"{ACS}\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"{issued}\" NotOnOrAfter=\"{until}\"><saml:AudienceRestriction><saml:Audience>{ACS}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name=\"email\"><saml:AttributeValue xsi:type=\"xs:string\">{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name=\"groups\">{values}</saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>",
            issued = stamp(0),
            until = stamp(5),
        )
    };
    let assertion_of =
        |doc: &roxmltree::Document| doc.descendants().find(|n| n.attribute("ID") == Some("_assertion")).unwrap().id();
    let signature_of = |doc: &roxmltree::Document| {
        doc.descendants().find(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "Signature"))).unwrap().id()
    };

    // Digest of the assertion without its signature, then the signature
    // over the canonical SignedInfo carrying that digest.
    let draft = response(&signature("", ""));
    let doc = parse(&draft).unwrap();
    let assertion = doc.get_node(assertion_of(&doc)).unwrap();
    let canonical = canonicalize(assertion, &Canonicalization::EXCLUSIVE, Some(signature_of(&doc)));
    let digest = B64.encode(Sha256::digest(canonical.as_bytes()));
    let with_digest = response(&signature(&digest, ""));
    let doc = parse(&with_digest).unwrap();
    let signed_info =
        doc.descendants().find(|n| n.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "SignedInfo"))).unwrap();
    let canonical_info = canonicalize(signed_info, &Canonicalization::EXCLUSIVE, None);
    let key = SigningKey::<Sha256>::new(rsa::RsaPrivateKey::from_pkcs8_pem(IDP_KEY).unwrap());
    let value = B64.encode(key.sign(canonical_info.as_bytes()).to_bytes());
    B64.encode(response(&signature(&digest, &value)))
}

async fn start_sign_in(proxy: &Client, key: &Key) -> (String, String) {
    let started = proxy
        .sso_start(&SsoStartRequest {
            connector: "aws".into(),
            public_key: key.public().to_base64(),
            ttl_secs: 3600,
            client_redirect: None,
            session: None,
        })
        .await
        .unwrap();
    assert_eq!(started.protocol, SsoProtocol::Saml);
    (request_id(&started.url), started.state)
}

#[tokio::test]
async fn saml_provisions_users_from_attributes_and_issues_certificates() {
    let cluster = start().await;
    cluster.service.store().create(&connector()).await.unwrap();
    let proxy = proxy_client(&cluster).await;

    let listed = proxy.sso_connectors().await.unwrap();
    assert_eq!((listed[0].name.as_str(), listed[0].display.as_str()), ("aws", "AWS"));
    let metadata = proxy.sso_saml_metadata("aws").await.unwrap();
    assert!(metadata.xml.contains(&format!("entityID=\"{ACS}\"")), "{}", metadata.xml);
    assert!(metadata.xml.contains(&format!("Location=\"{ACS}\"")));

    let key = Key::generate();
    let (request_id, state) = start_sign_in(&proxy, &key).await;
    let response = signed_response(&request_id, "Alice@Example.com", &["eng", "platform"]);
    let done = proxy
        .sso_callback(&SsoCallbackRequest { state: state.clone(), code: None, saml_response: Some(response.clone()) })
        .await
        .unwrap();
    assert_eq!(done.certs.identity.username, "alice@example.com");
    assert_eq!(done.certs.identity.roles, vec!["admin", "dev"]);
    assert_eq!(done.certs.identity.traits["groups"], vec!["eng", "platform"]);
    let user: warp_types::User = cluster.service.store().expect("alice@example.com").await.unwrap();
    assert_eq!(user.metadata.labels["warp.dev/sso"], "aws");

    // The certificate works; the attempt cannot be replayed.
    let alice = Client::with_identity(
        &cluster.url,
        &Trust::Ca(cluster.host_ca.clone()),
        &done.certs.tls_cert_pem,
        &key.pkcs8_pem().unwrap(),
    )
    .unwrap();
    assert_eq!(alice.whoami().await.unwrap().identity.username, "alice@example.com");
    assert!(
        proxy.sso_callback(&SsoCallbackRequest { state, code: None, saml_response: Some(response) }).await.is_err()
    );

    // Roles follow the attributes on the next sign-in; an answer to another
    // request is refused; so is a code where an assertion is due.
    let (request_id, state) = start_sign_in(&proxy, &key).await;
    let response = signed_response(&request_id, "alice@example.com", &["eng"]);
    let done =
        proxy.sso_callback(&SsoCallbackRequest { state, code: None, saml_response: Some(response) }).await.unwrap();
    assert_eq!(done.certs.identity.roles, vec!["dev"]);

    let (_, state) = start_sign_in(&proxy, &key).await;
    let foreign = signed_response("_someone_elses_request", "alice@example.com", &["eng"]);
    let err =
        proxy.sso_callback(&SsoCallbackRequest { state, code: None, saml_response: Some(foreign) }).await.unwrap_err();
    assert!(err.to_string().contains("different request"), "{err}");
    let (_, state) = start_sign_in(&proxy, &key).await;
    let err = proxy
        .sso_callback(&SsoCallbackRequest { state, code: Some("abc".into()), saml_response: None })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("SAMLResponse"), "{err}");

    // Provider names are one namespace across both protocols.
    let clash = OidcConnector {
        metadata: Metadata::new("aws"),
        spec: OidcConnectorSpec {
            issuer: "https://login.example".into(),
            client_id: "x".into(),
            redirect_url: "https://console.test/-/warp/sso/callback".into(),
            claims_to_roles: vec![ClaimMapping { claim: "email".into(), value: "*".into(), roles: vec!["dev".into()] }],
            ..Default::default()
        },
    };
    let err =
        warp_api::resources::put(cluster.service.store(), Kind::OidcConnector, serde_json::to_value(&clash).unwrap())
            .await
            .unwrap_err();
    assert!(err.to_string().contains("saml_connector has that name"), "{err}");
}
