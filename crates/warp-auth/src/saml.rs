//! SAML 2.0 service provider: reads a provider's metadata, builds the
//! redirect that sends a browser to it, and checks the response it posts
//! back — signature, issuer, audience, recipient, request ID, validity
//! window — before trusting a single attribute in it.

use std::io::Write;

use base64::Engine;
use chrono::{DateTime, TimeDelta, Utc};
use roxmltree::Node;
use rsa::RsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use warp_types::SamlConnector;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::xml;
use crate::{Error, Result};

const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const METHOD_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// Allowance for clocks that disagree with the provider's.
const CLOCK_SKEW: TimeDelta = TimeDelta::minutes(2);

/// What a provider publishes about itself.
#[derive(Clone, Debug)]
pub struct IdpMetadata {
    pub entity_id: String,
    /// Where to send the browser with an `AuthnRequest`.
    pub sso_url: String,
    /// RSA keys from its signing certificates; any of them may sign.
    pub keys: Vec<RsaPublicKey>,
}

/// What a verified assertion says about the person.
#[derive(Debug)]
pub struct Assertion {
    pub name_id: String,
    /// Attribute `Name`, its `FriendlyName`, and its values.
    pub attributes: Vec<(String, Option<String>, Vec<String>)>,
}

fn sso(message: impl Into<String>) -> Error {
    Error::Sso(message.into())
}

fn child<'a>(node: Node<'a, 'a>, ns: &str, name: &str) -> Option<Node<'a, 'a>> {
    node.children().find(|c| c.has_tag_name((ns, name)))
}

/// Every text in the subtree, for values that carry markup.
fn text_of(node: Node) -> String {
    node.descendants().filter(roxmltree::Node::is_text).map(|n| n.text().unwrap_or_default()).collect::<String>()
}

pub fn parse_metadata(text: &str) -> Result<IdpMetadata> {
    let doc = xml::parse(text).map_err(|e| sso(format!("identity provider metadata: {e}")))?;
    let entity = doc
        .descendants()
        .find(|n| {
            n.has_tag_name((NS_METADATA, "EntityDescriptor")) && child(*n, NS_METADATA, "IDPSSODescriptor").is_some()
        })
        .ok_or_else(|| sso("identity provider metadata describes no identity provider"))?;
    let entity_id = entity.attribute("entityID").ok_or_else(|| sso("identity provider metadata has no entityID"))?;
    let idp = child(entity, NS_METADATA, "IDPSSODescriptor").expect("checked above");
    let sso_url = idp
        .children()
        .filter(|c| c.has_tag_name((NS_METADATA, "SingleSignOnService")))
        .find(|c| c.attribute("Binding") == Some(BINDING_REDIRECT))
        .and_then(|c| c.attribute("Location"))
        .ok_or_else(|| sso("identity provider metadata offers no HTTP-Redirect sign-in endpoint"))?;
    let mut keys = Vec::new();
    for descriptor in idp
        .children()
        .filter(|c| c.has_tag_name((NS_METADATA, "KeyDescriptor")) && c.attribute("use") != Some("encryption"))
    {
        for cert in descriptor.descendants().filter(|n| n.has_tag_name((xml::NS_DSIG, "X509Certificate"))) {
            let der = xml::decode_base64(cert.text().unwrap_or_default())
                .ok_or_else(|| sso("identity provider certificate is not base64"))?;
            let (_, parsed) =
                X509Certificate::from_der(&der).map_err(|e| sso(format!("identity provider certificate: {e}")))?;
            if let Ok(key) = RsaPublicKey::from_public_key_der(parsed.public_key().raw) {
                keys.push(key);
            }
        }
    }
    if keys.is_empty() {
        return Err(sso("identity provider metadata carries no RSA signing certificate"));
    }
    Ok(IdpMetadata { entity_id: entity_id.to_owned(), sso_url: sso_url.to_owned(), keys })
}

fn escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The URL that sends a browser to the provider with an `AuthnRequest`
/// (HTTP-Redirect binding) asking for the answer at the connector's ACS.
pub fn authn_request(
    conn: &SamlConnector,
    meta: &IdpMetadata,
    request_id: &str,
    relay_state: &str,
    now: DateTime<Utc>,
) -> Result<String> {
    let request = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{NS_PROTOCOL}\" xmlns:saml=\"{NS_ASSERTION}\" ID=\"{}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{}\" AssertionConsumerServiceURL=\"{}\" ProtocolBinding=\"{BINDING_POST}\"><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy AllowCreate=\"true\"/></samlp:AuthnRequest>",
        escape(request_id),
        now.format("%Y-%m-%dT%H:%M:%SZ"),
        escape(&meta.sso_url),
        escape(&conn.spec.acs_url),
        escape(conn.entity_id()),
    );
    let mut deflater = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    deflater.write_all(request.as_bytes()).map_err(|e| sso(format!("deflate: {e}")))?;
    let compressed = deflater.finish().map_err(|e| sso(format!("deflate: {e}")))?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(compressed);
    let mut url = url::Url::parse(&meta.sso_url).map_err(|e| sso(format!("identity provider sign-in URL: {e}")))?;
    url.query_pairs_mut().append_pair("SAMLRequest", &encoded).append_pair("RelayState", relay_state);
    Ok(url.to_string())
}

/// This cluster's side of the metadata exchange, for providers that take
/// a file instead of an ACS URL and audience typed in by hand.
pub fn sp_metadata(conn: &SamlConnector) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><md:EntityDescriptor xmlns:md=\"{NS_METADATA}\" entityID=\"{}\"><md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"{NS_PROTOCOL}\"><md:AssertionConsumerService Binding=\"{BINDING_POST}\" Location=\"{}\" index=\"0\" isDefault=\"true\"/></md:SPSSODescriptor></md:EntityDescriptor>",
        escape(conn.entity_id()),
        escape(&conn.spec.acs_url),
    )
}

fn instant(value: &str, what: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value.trim())
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| sso(format!("assertion {what} {value:?}: {e}")))
}

/// Checks the posted `SAMLResponse` (base64) answers `request_id` for
/// `conn` and returns the assertion's subject and attributes.
pub fn verify_response(
    conn: &SamlConnector,
    meta: &IdpMetadata,
    encoded: &str,
    request_id: &str,
    now: DateTime<Utc>,
) -> Result<Assertion> {
    let bytes = xml::decode_base64(encoded).ok_or_else(|| sso("SAMLResponse is not base64"))?;
    let text = String::from_utf8(bytes).map_err(|_| sso("SAMLResponse is not UTF-8"))?;
    let doc = xml::parse(&text).map_err(|e| sso(format!("SAMLResponse: {e}")))?;
    let response = doc.root_element();
    if !response.has_tag_name((NS_PROTOCOL, "Response")) {
        return Err(sso("SAMLResponse is not a samlp:Response"));
    }
    if response.attribute("InResponseTo") != Some(request_id) {
        return Err(sso("response answers a different request"));
    }
    if let Some(destination) = response.attribute("Destination")
        && destination != conn.spec.acs_url
    {
        return Err(sso(format!("response was meant for {destination}, not this cluster")));
    }
    check_status(response)?;

    if child(response, NS_ASSERTION, "EncryptedAssertion").is_some() {
        return Err(sso("encrypted assertions are not supported; turn off assertion encryption at the provider"));
    }
    let mut assertions = response.children().filter(|c| c.has_tag_name((NS_ASSERTION, "Assertion")));
    let assertion = assertions.next().ok_or_else(|| sso("response carries no assertion"))?;
    if assertions.next().is_some() {
        return Err(sso("response carries more than one assertion"));
    }

    // The assertion is trusted only when a verified signature covers it:
    // its own, or the response's, which envelopes it.
    let response_signed = xml::is_signed(response);
    let assertion_signed = xml::is_signed(assertion);
    if !response_signed && !assertion_signed {
        return Err(sso("neither the response nor the assertion is signed"));
    }
    if response_signed {
        xml::verify_enveloped(response, &meta.keys).map_err(|e| sso(format!("response signature: {e}")))?;
    }
    if assertion_signed {
        xml::verify_enveloped(assertion, &meta.keys).map_err(|e| sso(format!("assertion signature: {e}")))?;
    }

    for issuer in
        [child(response, NS_ASSERTION, "Issuer"), child(assertion, NS_ASSERTION, "Issuer")].into_iter().flatten()
    {
        let issuer = text_of(issuer);
        if issuer.trim() != meta.entity_id {
            return Err(sso(format!("issued by {}, not {}", issuer.trim(), meta.entity_id)));
        }
    }
    if child(assertion, NS_ASSERTION, "Issuer").is_none() {
        return Err(sso("assertion names no issuer"));
    }

    let conditions = child(assertion, NS_ASSERTION, "Conditions").ok_or_else(|| sso("assertion has no conditions"))?;
    if let Some(not_before) = conditions.attribute("NotBefore")
        && now + CLOCK_SKEW < instant(not_before, "NotBefore")?
    {
        return Err(sso("assertion is not valid yet"));
    }
    if let Some(not_after) = conditions.attribute("NotOnOrAfter")
        && now - CLOCK_SKEW >= instant(not_after, "NotOnOrAfter")?
    {
        return Err(sso("assertion has expired"));
    }
    let audiences: Vec<String> = conditions
        .children()
        .filter(|c| c.has_tag_name((NS_ASSERTION, "AudienceRestriction")))
        .flat_map(|r| r.children().filter(|c| c.has_tag_name((NS_ASSERTION, "Audience"))))
        .map(|a| text_of(a).trim().to_owned())
        .collect();
    if !audiences.iter().any(|a| a == conn.entity_id()) {
        return Err(sso(format!("assertion is for audience {}, not {}", audiences.join(", "), conn.entity_id())));
    }

    let subject = child(assertion, NS_ASSERTION, "Subject").ok_or_else(|| sso("assertion has no subject"))?;
    confirm_bearer(subject, conn, request_id, now)?;
    let name_id = child(subject, NS_ASSERTION, "NameID").map_or_default(text_of).trim().to_owned();
    let attributes = assertion
        .children()
        .filter(|c| c.has_tag_name((NS_ASSERTION, "AttributeStatement")))
        .flat_map(|s| s.children().filter(|c| c.has_tag_name((NS_ASSERTION, "Attribute"))))
        .filter_map(|attribute| {
            let name = attribute.attribute("Name")?.to_owned();
            let friendly = attribute.attribute("FriendlyName").map(str::to_owned);
            let values = attribute
                .children()
                .filter(|c| c.has_tag_name((NS_ASSERTION, "AttributeValue")))
                .map(text_of)
                .collect();
            Some((name, friendly, values))
        })
        .collect();
    Ok(Assertion { name_id, attributes })
}

/// The provider's verdict on the sign-in, with its reason when refused.
fn check_status(response: Node) -> Result<()> {
    let status = child(response, NS_PROTOCOL, "Status").ok_or_else(|| sso("response has no status"))?;
    let code = child(status, NS_PROTOCOL, "StatusCode").and_then(|c| c.attribute("Value")).unwrap_or_default();
    if code == STATUS_SUCCESS {
        return Ok(());
    }
    let detail = child(status, NS_PROTOCOL, "StatusMessage").map_or_default(text_of);
    let nested = child(status, NS_PROTOCOL, "StatusCode")
        .and_then(|c| child(c, NS_PROTOCOL, "StatusCode"))
        .and_then(|c| c.attribute("Value"))
        .unwrap_or_default();
    Err(sso(format!("identity provider refused the sign-in: {code} {nested} {detail}").trim_end().to_owned()))
}

/// At least one bearer confirmation must name this request and this ACS,
/// and still be valid.
fn confirm_bearer(subject: Node, conn: &SamlConnector, request_id: &str, now: DateTime<Utc>) -> Result<()> {
    let mut confirmed = false;
    for confirmation in subject.children().filter(|c| {
        c.has_tag_name((NS_ASSERTION, "SubjectConfirmation")) && c.attribute("Method") == Some(METHOD_BEARER)
    }) {
        let Some(data) = child(confirmation, NS_ASSERTION, "SubjectConfirmationData") else {
            confirmed = true;
            continue;
        };
        if data.attribute("InResponseTo").is_some_and(|r| r != request_id) {
            return Err(sso("subject confirmation answers a different request"));
        }
        if data.attribute("Recipient").is_some_and(|r| r != conn.spec.acs_url) {
            return Err(sso("subject confirmation names another recipient"));
        }
        if let Some(not_after) = data.attribute("NotOnOrAfter")
            && now - CLOCK_SKEW >= instant(not_after, "SubjectConfirmationData NotOnOrAfter")?
        {
            return Err(sso("subject confirmation has expired"));
        }
        confirmed = true;
    }
    if confirmed { Ok(()) } else { Err(sso("assertion has no bearer subject confirmation")) }
}

/// The assertion as claims: `nameid`, every attribute under its `Name`,
/// and under its `FriendlyName` and the last segment of a URI-style name
/// when nothing else took them, so `groups` finds
/// `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` and
/// `email` finds `…/claims/emailaddress`.
pub fn claims_of(assertion: &Assertion) -> serde_json::Map<String, serde_json::Value> {
    let mut claims = serde_json::Map::new();
    if !assertion.name_id.is_empty() {
        claims.insert("nameid".into(), serde_json::json!([assertion.name_id]));
    }
    for (name, _, values) in &assertion.attributes {
        claims.insert(name.clone(), serde_json::json!(values));
    }
    for (name, friendly, values) in &assertion.attributes {
        let short = name.rsplit('/').next().unwrap_or(name);
        let aliases = [
            friendly.as_deref(),
            (short != name).then_some(short),
            matches!(short, "emailaddress" | "EmailAddress" | "mail").then_some("email"),
            (short == "upn" || short == "UPN").then_some("preferred_username"),
        ];
        for alias in aliases.into_iter().flatten() {
            claims.entry(alias.to_owned()).or_insert_with(|| serde_json::json!(values));
        }
    }
    claims
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_types::{AttributeMapping, Metadata, SamlConnectorSpec};

    const METADATA: &str = include_str!("../tests/xml/idp-metadata.xml");
    const ACS: &str = "https://console.test/-/warp/sso/saml/acs";

    fn connector() -> SamlConnector {
        SamlConnector {
            metadata: Metadata::new("idp"),
            spec: SamlConnectorSpec {
                idp_metadata: Some(METADATA.into()),
                acs_url: ACS.into(),
                attributes_to_roles: vec![AttributeMapping {
                    name: "groups".into(),
                    value: "platform".into(),
                    roles: vec!["admin".into()],
                }],
                ..Default::default()
            },
        }
    }

    fn encode(xml: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(xml)
    }

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn metadata_yields_entity_redirect_endpoint_and_signing_keys_only() {
        let meta = parse_metadata(METADATA).unwrap();
        assert_eq!(meta.entity_id, "https://idp.test/metadata");
        assert_eq!(meta.sso_url, "https://idp.test/sso/redirect?tenant=1");
        assert_eq!(meta.keys.len(), 1, "the encryption certificate is not a signing key");
        assert!(parse_metadata("<a/>").is_err());
    }

    #[test]
    fn authn_request_is_deflated_base64_in_the_redirect_with_the_relay_state() {
        let meta = parse_metadata(METADATA).unwrap();
        let url = authn_request(&connector(), &meta, "_req1", "state-1", at("2026-10-12T10:00:00Z")).unwrap();
        let url = url::Url::parse(&url).unwrap();
        assert_eq!(url.host_str(), Some("idp.test"));
        let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs["tenant"], "1", "the provider's own query survives");
        assert_eq!(pairs["RelayState"], "state-1");
        let compressed = base64::engine::general_purpose::STANDARD.decode(&pairs["SAMLRequest"]).unwrap();
        let mut xml = String::new();
        std::io::Read::read_to_string(&mut flate2::read::DeflateDecoder::new(&compressed[..]), &mut xml).unwrap();
        assert!(xml.contains("ID=\"_req1\""), "{xml}");
        assert!(xml.contains(&format!("AssertionConsumerServiceURL=\"{ACS}\"")));
        assert!(xml.contains(&format!("<saml:Issuer>{ACS}</saml:Issuer>")));
        assert!(xml.contains("Destination=\"https://idp.test/sso/redirect?tenant=1\""));
        assert!(sp_metadata(&connector()).contains(&format!("entityID=\"{ACS}\"")));
    }

    #[test]
    fn responses_signed_by_a_real_signer_verify() {
        let meta = parse_metadata(METADATA).unwrap();
        let now = at("2026-10-12T10:01:00Z");
        for fixture in [
            include_str!("../tests/xml/response-assertion-signed.xml"),
            include_str!("../tests/xml/response-signed.xml"),
            include_str!("../tests/xml/response-assertion-inclusive.xml"),
        ] {
            let assertion = verify_response(&connector(), &meta, &encode(fixture), "_req123", now).unwrap();
            assert_eq!(assertion.name_id, "Alice@Example.com");
            let claims = claims_of(&assertion);
            assert_eq!(claims["email"], serde_json::json!(["alice@example.com"]));
            assert_eq!(claims["groups"], serde_json::json!(["eng", "platform & \"ops\""]));
            assert_eq!(claims["http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"], claims["groups"]);
            assert_eq!(claims["name"], serde_json::json!(["Alice Liddell"]), "friendly names alias too");
            assert_eq!(claims["nameid"], serde_json::json!(["Alice@Example.com"]));
        }
    }

    #[test]
    fn tampering_request_mismatch_and_clock_are_refused() {
        let meta = parse_metadata(METADATA).unwrap();
        let now = at("2026-10-12T10:01:00Z");
        let signed = include_str!("../tests/xml/response-assertion-signed.xml");
        let conn = connector();
        let err = |xml: &str, id: &str, when: DateTime<Utc>| {
            verify_response(&conn, &meta, &encode(xml), id, when).unwrap_err().to_string()
        };

        assert!(err(&signed.replace("platform &amp;", "admins &amp;"), "_req123", now).contains("altered"));
        assert!(err(signed, "_other", now).contains("different request"));
        assert!(err(signed, "_req123", at("2026-10-12T10:13:00Z")).contains("expired"));
        assert!(err(signed, "_req123", at("2026-10-12T09:50:00Z")).contains("not valid yet"));
        let unsigned =
            signed.replace("<ds:Signature xmlns", "<ds:Unsigned xmlns").replace("</ds:Signature>", "</ds:Unsigned>");
        assert!(err(&unsigned, "_req123", now).contains("is signed"));
        let failed = signed
            .replace("urn:oasis:names:tc:SAML:2.0:status:Success", "urn:oasis:names:tc:SAML:2.0:status:Requester");
        assert!(err(&failed, "_req123", now).contains("refused"));
        let other_audience = SamlConnector {
            spec: SamlConnectorSpec { entity_id: Some("https://elsewhere.test".into()), ..conn.spec.clone() },
            ..conn.clone()
        };
        let aud = verify_response(&other_audience, &meta, &encode(signed), "_req123", now).unwrap_err().to_string();
        assert!(aud.contains("audience"), "{aud}");
    }

    #[test]
    fn a_signature_over_another_element_does_not_count() {
        let meta = parse_metadata(METADATA).unwrap();
        let signed = include_str!("../tests/xml/response-signed.xml");
        // Keep the (valid) response signature but change the assertion ID
        // the attacker would point a wrapped signature at.
        let doc = xml::parse(signed).unwrap();
        let response = doc.root_element();
        assert!(xml::verify_enveloped(response, &meta.keys).is_ok());
        let assertion = response.children().find(|c| c.has_tag_name((NS_ASSERTION, "Assertion"))).unwrap();
        assert!(matches!(xml::verify_enveloped(assertion, &meta.keys), Err(xml::XmlError::NotSigned)));
        // Point the reference elsewhere: refused before any digest work.
        let moved = signed.replace("URI=\"#_r9z8y7\"", "URI=\"#_a1b2c3\"");
        let doc = xml::parse(&moved).unwrap();
        assert!(matches!(xml::verify_enveloped(doc.root_element(), &meta.keys), Err(xml::XmlError::WrongReference(_))));
    }
}
