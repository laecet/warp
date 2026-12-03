//! Canonical XML and XML Signature verification, as much of each as SAML
//! needs: exclusive and inclusive canonicalization without comments (and
//! with), enveloped signatures over one element, RSA with SHA-2. The
//! referenced element must be the one being verified, so a signed element
//! smuggled in elsewhere in the document proves nothing about it.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use roxmltree::{Node, NodeId, NodeType};
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::{Digest, Sha256, Sha384, Sha512};
use rsa::signature::Verifier;
use subtle::ConstantTimeEq;

pub const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_EXC_C14N_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const ALG_C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ALG_C14N_COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
const ALG_C14N11: &str = "http://www.w3.org/2006/12/xml-c14n11";
const ALG_C14N11_COMMENTS: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const ALG_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const ALG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

#[derive(Debug, thiserror::Error)]
pub enum XmlError {
    #[error("element is not signed")]
    NotSigned,
    #[error("signature is malformed: {0}")]
    Malformed(&'static str),
    #[error("unsupported algorithm {0}")]
    Unsupported(String),
    #[error("signature reference {0:?} does not cover the signed element")]
    WrongReference(String),
    #[error("signed content has been altered")]
    DigestMismatch,
    #[error("signature does not verify with any known key")]
    BadSignature,
}

/// Which canonical form to produce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canonicalization {
    /// Exclusive: only namespaces an element visibly uses, plus
    /// `inclusive_prefixes`. Inclusive: every namespace in scope.
    pub exclusive: bool,
    pub with_comments: bool,
    pub inclusive_prefixes: Vec<String>,
}

impl Canonicalization {
    pub const EXCLUSIVE: Self = Self { exclusive: true, with_comments: false, inclusive_prefixes: Vec::new() };
    pub const INCLUSIVE: Self = Self { exclusive: false, with_comments: false, inclusive_prefixes: Vec::new() };

    /// From a `CanonicalizationMethod` or `Transform` element.
    fn from_element(method: Node) -> Result<Self, XmlError> {
        let algorithm = method.attribute("Algorithm").unwrap_or_default();
        let (exclusive, with_comments) = match algorithm {
            ALG_EXC_C14N => (true, false),
            ALG_EXC_C14N_COMMENTS => (true, true),
            ALG_C14N | ALG_C14N11 => (false, false),
            ALG_C14N_COMMENTS | ALG_C14N11_COMMENTS => (false, true),
            other => return Err(XmlError::Unsupported(other.to_owned())),
        };
        let inclusive_prefixes = method
            .children()
            .find(|c| c.has_tag_name((NS_EXC_C14N, "InclusiveNamespaces")))
            .and_then(|c| c.attribute("PrefixList"))
            .map_or_default(|list| list.split_whitespace().map(str::to_owned).collect());
        Ok(Self { exclusive, with_comments, inclusive_prefixes })
    }
}

/// The canonical form of `node` and its subtree, leaving out the subtree
/// rooted at `skip` (the signature itself, for an enveloped signature).
pub fn canonicalize(node: Node, method: &Canonicalization, skip: Option<NodeId>) -> String {
    let mut out = String::new();
    let mut rendered = Vec::new();
    render(&mut out, node, method, skip, &mut rendered);
    out
}

/// `rendered` is the stack of namespace declarations written so far on the
/// path from the apex: a declaration is written only where it changes
/// what the output's nearest ancestor established.
fn render(
    out: &mut String,
    node: Node,
    method: &Canonicalization,
    skip: Option<NodeId>,
    rendered: &mut Vec<(String, String)>,
) {
    match node.node_type() {
        NodeType::Element => {}
        NodeType::Text => {
            escape_text(out, node.text().unwrap_or_default());
            return;
        }
        NodeType::Comment => {
            if method.with_comments {
                out.push_str("<!--");
                out.push_str(node.text().unwrap_or_default());
                out.push_str("-->");
            }
            return;
        }
        NodeType::PI => {
            if let Some(pi) = node.pi() {
                out.push_str("<?");
                out.push_str(pi.target);
                if let Some(value) = pi.value {
                    out.push(' ');
                    out.push_str(value);
                }
                out.push_str("?>");
            }
            return;
        }
        NodeType::Root => return,
    }

    let element_prefix = prefix_of(node, node.tag_name().namespace());
    let mut declared = 0;
    for (prefix, uri) in &namespace_candidates(node, method) {
        let current = rendered.iter().rev().find(|(p, _)| p == prefix).map_or("", |(_, u)| u.as_str());
        if current != uri {
            rendered.push((prefix.clone(), uri.clone()));
            declared += 1;
        }
    }

    let qname =
        |prefix: &str, local: &str| if prefix.is_empty() { local.to_owned() } else { format!("{prefix}:{local}") };
    let name = qname(&element_prefix, node.tag_name().name());
    out.push('<');
    out.push_str(&name);
    for (prefix, uri) in &rendered[rendered.len() - declared..] {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(prefix);
            out.push_str("=\"");
        }
        escape_attribute(out, uri);
        out.push('"');
    }
    let mut attributes: Vec<_> = node.attributes().collect();
    attributes.sort_by(|a, b| {
        (a.namespace().unwrap_or_default(), a.name()).cmp(&(b.namespace().unwrap_or_default(), b.name()))
    });
    for attr in attributes {
        out.push(' ');
        out.push_str(&qname(&prefix_of(node, attr.namespace()), attr.name()));
        out.push_str("=\"");
        escape_attribute(out, attr.value());
        out.push('"');
    }
    out.push('>');
    for child in node.children() {
        if skip == Some(child.id()) {
            continue;
        }
        render(out, child, method, skip, rendered);
    }
    out.push_str("</");
    out.push_str(&name);
    out.push('>');
    rendered.truncate(rendered.len() - declared);
}

/// The prefix `node` knows `uri` by; empty for the default namespace and
/// for no namespace.
fn prefix_of(node: Node, uri: Option<&str>) -> String {
    match uri {
        Some(uri) => node.lookup_prefix(uri).unwrap_or_default().to_owned(),
        None => String::new(),
    }
}

/// The namespace declarations an element may need: in exclusive mode those
/// it visibly uses plus the inclusive prefix list, otherwise everything in
/// scope (and the default namespace, so `xmlns=""` can be emitted).
fn namespace_candidates(node: Node, method: &Canonicalization) -> BTreeMap<String, String> {
    let in_scope: BTreeMap<String, String> = node
        .namespaces()
        .filter(|ns| ns.uri() != roxmltree::NS_XML_URI)
        .map(|ns| (ns.name().unwrap_or_default().to_owned(), ns.uri().to_owned()))
        .collect();
    if !method.exclusive {
        let mut all = in_scope;
        all.entry(String::new()).or_default();
        return all;
    }
    let mut used: BTreeSet<String> = BTreeSet::new();
    used.insert(prefix_of(node, node.tag_name().namespace()));
    for attr in node.attributes() {
        if let Some(uri) = attr.namespace()
            && uri != roxmltree::NS_XML_URI
        {
            used.insert(prefix_of(node, Some(uri)));
        }
    }
    let mut candidates: BTreeMap<String, String> = BTreeMap::new();
    for prefix in used {
        let uri = in_scope.get(&prefix).cloned().unwrap_or_default();
        candidates.insert(prefix, uri);
    }
    for prefix in &method.inclusive_prefixes {
        let prefix = if prefix == "#default" { "" } else { prefix.as_str() };
        if let Some(uri) = in_scope.get(prefix) {
            candidates.insert(prefix.to_owned(), uri.clone());
        }
    }
    candidates
}

fn escape_text(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attribute(out: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn verify(self, key: &RsaPublicKey, data: &[u8], signature: &Signature) -> bool {
        match self {
            Hash::Sha256 => VerifyingKey::<Sha256>::new(key.clone()).verify(data, signature).is_ok(),
            Hash::Sha384 => VerifyingKey::<Sha384>::new(key.clone()).verify(data, signature).is_ok(),
            Hash::Sha512 => VerifyingKey::<Sha512>::new(key.clone()).verify(data, signature).is_ok(),
        }
    }
}

fn child<'a, 'i>(parent: Node<'a, 'i>, name: &'static str) -> Result<Node<'a, 'i>, XmlError> {
    parent.children().find(|c| c.has_tag_name((NS_DSIG, name))).ok_or(XmlError::Malformed(name))
}

/// Whether `element` carries a `ds:Signature` child.
pub fn is_signed(element: Node) -> bool {
    element.children().any(|c| c.has_tag_name((NS_DSIG, "Signature")))
}

/// Verifies the enveloped signature on `element`: its one reference must
/// name `element` itself, the digest must match the canonical form of
/// `element` without the signature, and the signature over `SignedInfo`
/// must verify with one of `keys`. SHA-1 is refused.
pub fn verify_enveloped(element: Node, keys: &[RsaPublicKey]) -> Result<(), XmlError> {
    let signature = element.children().find(|c| c.has_tag_name((NS_DSIG, "Signature"))).ok_or(XmlError::NotSigned)?;
    let signed_info = child(signature, "SignedInfo")?;
    let c14n = Canonicalization::from_element(child(signed_info, "CanonicalizationMethod")?)?;
    let signature_hash = match child(signed_info, "SignatureMethod")?.attribute("Algorithm").unwrap_or_default() {
        ALG_RSA_SHA256 => Hash::Sha256,
        ALG_RSA_SHA384 => Hash::Sha384,
        ALG_RSA_SHA512 => Hash::Sha512,
        other => return Err(XmlError::Unsupported(other.to_owned())),
    };

    let mut references = signed_info.children().filter(|c| c.has_tag_name((NS_DSIG, "Reference")));
    let reference = references.next().ok_or(XmlError::Malformed("Reference"))?;
    if references.next().is_some() {
        return Err(XmlError::Malformed("more than one Reference"));
    }
    let uri = reference.attribute("URI").unwrap_or_default();
    let covered = match uri.strip_prefix('#') {
        Some(id) => ["ID", "Id", "id"].iter().any(|attr| element.attribute(*attr) == Some(id)),
        None => uri.is_empty() && element.document().root_element() == element,
    };
    if !covered {
        return Err(XmlError::WrongReference(uri.to_owned()));
    }

    let mut enveloped = false;
    let mut content_c14n = Canonicalization::INCLUSIVE;
    if let Some(transforms) = reference.children().find(|c| c.has_tag_name((NS_DSIG, "Transforms"))) {
        for transform in transforms.children().filter(|c| c.has_tag_name((NS_DSIG, "Transform"))) {
            match transform.attribute("Algorithm").unwrap_or_default() {
                ALG_ENVELOPED => enveloped = true,
                _ => content_c14n = Canonicalization::from_element(transform)?,
            }
        }
    }
    if !enveloped {
        return Err(XmlError::Malformed("no enveloped-signature transform"));
    }
    let digest_hash = match child(reference, "DigestMethod")?.attribute("Algorithm").unwrap_or_default() {
        ALG_SHA256 => Hash::Sha256,
        ALG_SHA384 => Hash::Sha384,
        ALG_SHA512 => Hash::Sha512,
        other => return Err(XmlError::Unsupported(other.to_owned())),
    };
    let expected = decode_base64(child(reference, "DigestValue")?.text().unwrap_or_default())
        .ok_or(XmlError::Malformed("DigestValue"))?;
    let canonical = canonicalize(element, &content_c14n, Some(signature.id()));
    if digest_hash.digest(canonical.as_bytes()).ct_eq(&expected).unwrap_u8() != 1 {
        return Err(XmlError::DigestMismatch);
    }

    let signature_value = decode_base64(child(signature, "SignatureValue")?.text().unwrap_or_default())
        .ok_or(XmlError::Malformed("SignatureValue"))?;
    let signature_value =
        Signature::try_from(signature_value.as_slice()).map_err(|_| XmlError::Malformed("SignatureValue"))?;
    let canonical_info = canonicalize(signed_info, &c14n, None);
    if keys.iter().any(|key| signature_hash.verify(key, canonical_info.as_bytes(), &signature_value)) {
        Ok(())
    } else {
        Err(XmlError::BadSignature)
    }
}

/// Standard base64, tolerant of the line breaks XML producers add.
pub fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(compact).ok()
}

/// Parses `text` as XML with no document type declaration, so no entity
/// trick can change what is signed or read.
pub fn parse(text: &str) -> Result<roxmltree::Document<'_>, roxmltree::Error> {
    roxmltree::Document::parse_with_options(text, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRICKY: &str = include_str!("../tests/xml/tricky.xml");

    fn canon(xml: &str, method: &Canonicalization) -> String {
        let doc = roxmltree::Document::parse(xml).unwrap();
        canonicalize(doc.root_element(), method, None)
    }

    #[test]
    fn exclusive_canonical_form_matches_lxml() {
        assert_eq!(canon(TRICKY, &Canonicalization::EXCLUSIVE), include_str!("../tests/xml/tricky.exc.c14n"));
        let with_prefixes =
            Canonicalization { inclusive_prefixes: vec!["unused".into(), "b".into()], ..Canonicalization::EXCLUSIVE };
        assert_eq!(canon(TRICKY, &with_prefixes), include_str!("../tests/xml/tricky.exc-unused.c14n"));
    }

    #[test]
    fn inclusive_canonical_form_matches_lxml() {
        assert_eq!(canon(TRICKY, &Canonicalization::INCLUSIVE), include_str!("../tests/xml/tricky.inc.c14n"));
        let comments = Canonicalization { with_comments: true, ..Canonicalization::INCLUSIVE };
        assert_eq!(canon(TRICKY, &comments), include_str!("../tests/xml/tricky.inc-comments.c14n"));
    }

    #[test]
    fn a_subtree_inherits_namespaces_inclusively_but_not_exclusively() {
        let doc = roxmltree::Document::parse(TRICKY).unwrap();
        let other = doc.descendants().find(|n| n.has_tag_name(("urn:a", "other"))).unwrap();
        assert_eq!(
            canonicalize(other, &Canonicalization::EXCLUSIVE, None),
            include_str!("../tests/xml/other.exc.c14n")
        );
        assert_eq!(
            canonicalize(other, &Canonicalization::INCLUSIVE, None),
            include_str!("../tests/xml/other.inc.c14n")
        );
    }

    #[test]
    fn transform_elements_carry_the_prefix_list() {
        let doc = roxmltree::Document::parse(
            "<ds:Transform xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"><ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"xs xsi\"/></ds:Transform>",
        )
        .unwrap();
        let method = Canonicalization::from_element(doc.root_element()).unwrap();
        assert_eq!(
            method,
            Canonicalization { inclusive_prefixes: vec!["xs".into(), "xsi".into()], ..Canonicalization::EXCLUSIVE }
        );
        let sha1 = roxmltree::Document::parse(
            "<m Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments\"/>",
        )
        .unwrap();
        assert_eq!(
            Canonicalization::from_element(sha1.root_element()).unwrap(),
            Canonicalization { with_comments: true, ..Canonicalization::INCLUSIVE }
        );
        let unknown = roxmltree::Document::parse("<m Algorithm=\"urn:nope\"/>").unwrap();
        assert!(matches!(Canonicalization::from_element(unknown.root_element()), Err(XmlError::Unsupported(_))));
    }

    #[test]
    fn dtd_is_refused() {
        assert!(parse("<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>").is_err());
        assert!(parse("<a/>").is_ok());
    }
}
