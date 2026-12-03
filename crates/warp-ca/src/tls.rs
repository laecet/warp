use std::time::Duration;

use chrono::{DateTime, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair as RcgenKey, KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SanType, SerialNumber,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use x509_parser::prelude::*;

use crate::{Error, Identity, Key, PublicKey, Result};

/// OID of the extension carrying the JSON [`Identity`]. Go's X.509 parser
/// limits each arc to 32 bits, so a UUID-based arc under `2.25` is out; this
/// sits under an unassigned private-enterprise number until one is
/// registered for Warp.
pub const IDENTITY_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 99_999, 1];

/// CA certificates are valid over a fixed window so the same key always
/// yields byte-identical CA certificates, whichever process derives them.
const CA_NOT_BEFORE: i64 = 1_767_225_600;
const CA_NOT_AFTER: i64 = CA_NOT_BEFORE + 20 * 365 * 24 * 60 * 60;
const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// A TLS certificate authority backed by one Ed25519 key.
pub struct TlsCa {
    issuer: Issuer<'static, RcgenKey>,
    cert_der: Vec<u8>,
    public: PublicKey,
}

impl std::fmt::Debug for TlsCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsCa").field("public", &self.public).finish_non_exhaustive()
    }
}

impl TlsCa {
    /// Builds the CA certificate for `key`. Every input is fixed, so every
    /// process derives the same certificate bytes from the stored key.
    pub fn new(key: &Key, cluster: &str, kind: warp_types::CaKind) -> Result<Self> {
        let signing = rcgen_key(key)?;
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(cert_err)?;
        params.distinguished_name = dn(&format!("{cluster} {} ca", kind.as_str()));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        params.not_before = to_offset(DateTime::from_timestamp(CA_NOT_BEFORE, 0).expect("fixed timestamp"));
        params.not_after = to_offset(DateTime::from_timestamp(CA_NOT_AFTER, 0).expect("fixed timestamp"));
        params.serial_number = Some(SerialNumber::from_slice(&[1]));
        let cert = params.self_signed(&signing).map_err(cert_err)?;
        Ok(Self { issuer: Issuer::new(params, signing), cert_der: cert.der().to_vec(), public: key.public() })
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn cert_pem(&self) -> String {
        pem(&self.cert_der)
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Issues a client certificate carrying `identity` for the holder of
    /// `subject`. The private key never leaves the client.
    pub fn issue_user(&self, subject: PublicKey, identity: &Identity) -> Result<Vec<u8>> {
        let mut params = leaf_params(&identity.username, identity.expires)?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.custom_extensions = vec![CustomExtension::from_oid_content(IDENTITY_OID, serde_json::to_vec(identity)?)];
        self.sign(subject, &params)
    }

    /// Issues a server certificate for a Warp service reachable at `names`.
    pub fn issue_host(&self, subject: PublicKey, hostname: &str, names: &[String], ttl: Duration) -> Result<Vec<u8>> {
        self.issue_host_with(subject, hostname, names, ttl, None)
    }

    /// Like [`issue_host`](Self::issue_host), also embedding `identity` so the
    /// auth service knows which system role a connecting service holds.
    pub fn issue_host_with(
        &self,
        subject: PublicKey,
        hostname: &str,
        names: &[String],
        ttl: Duration,
        identity: Option<&Identity>,
    ) -> Result<Vec<u8>> {
        let mut params = leaf_params(hostname, Utc::now() + ttl)?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        if let Some(identity) = identity {
            params.custom_extensions =
                vec![CustomExtension::from_oid_content(IDENTITY_OID, serde_json::to_vec(identity)?)];
        }
        for name in std::iter::once(hostname).chain(names.iter().map(String::as_str)) {
            let san = match name.parse::<std::net::IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName(name.try_into().map_err(cert_err)?),
            };
            params.subject_alt_names.push(san);
        }
        self.sign(subject, &params)
    }

    /// Issues the certificate an agent signs in to a database with: the
    /// common name is the database user, which is what databases map a
    /// client certificate to. It carries no Warp identity, so no Warp
    /// service accepts it.
    pub fn issue_db_client(&self, subject: PublicKey, db_user: &str, ttl: Duration) -> Result<Vec<u8>> {
        let mut params = leaf_params(db_user, Utc::now() + ttl)?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        self.sign(subject, &params)
    }

    /// Issues the certificate a database server presents to agents, for
    /// the names agents reach it under.
    pub fn issue_db_server(&self, subject: PublicKey, names: &[String], ttl: Duration) -> Result<Vec<u8>> {
        let first = names.first().ok_or_else(|| Error::Certificate("a server certificate needs a name".into()))?;
        let mut params = leaf_params(first, Utc::now() + ttl)?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        for name in names {
            let san = match name.parse::<std::net::IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName(name.as_str().try_into().map_err(cert_err)?),
            };
            params.subject_alt_names.push(san);
        }
        self.sign(subject, &params)
    }

    fn sign(&self, subject: PublicKey, params: &CertificateParams) -> Result<Vec<u8>> {
        let cert = params.signed_by(&Subject(subject.to_bytes()), &self.issuer).map_err(cert_err)?;
        Ok(cert.der().to_vec())
    }
}

/// The raw Ed25519 public key a certificate is issued for.
struct Subject([u8; crate::key::PUBLIC_KEY_LEN]);

impl PublicKeyData for Subject {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

/// The DNS names and IP addresses a certificate answers for.
pub fn certificate_names(cert_der: &[u8]) -> Result<Vec<String>> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    let Some(sans) = cert.subject_alternative_name().map_err(|e| Error::Certificate(e.to_string()))? else {
        return Ok(Vec::new());
    };
    Ok(sans
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some((*dns).to_owned()),
            GeneralName::IPAddress([a, b, c, d]) => Some(std::net::Ipv4Addr::new(*a, *b, *c, *d).to_string()),
            GeneralName::IPAddress(bytes) => {
                <[u8; 16]>::try_from(*bytes).ok().map(|v6| std::net::Ipv6Addr::from(v6).to_string())
            }
            _ => None,
        })
        .collect())
}

/// Checks that `cert_der` is a user certificate signed by one of `trusted`
/// CA certificates and currently valid, and returns its identity.
/// The subject public key of a certificate, so a client can check that a
/// certificate it was handed is for the key it generated.
pub fn certificate_public_key(cert_der: &[u8]) -> Result<PublicKey> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    PublicKey::from_spki_der(cert.public_key().raw)
}

pub fn verify_user(cert_der: &[u8], trusted: &[&[u8]], now: DateTime<Utc>) -> Result<Identity> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    let signed = trusted.iter().any(|ca_der| {
        X509Certificate::from_der(ca_der).is_ok_and(|(_, ca)| cert.verify_signature(Some(ca.public_key())).is_ok())
    });
    if !signed {
        return Err(Error::Untrusted);
    }
    let at = ASN1Time::from_timestamp(now.timestamp()).map_err(|e| Error::Certificate(e.to_string()))?;
    if !cert.validity().is_valid_at(at) {
        return Err(Error::Expired);
    }
    let identity = identity_from(&cert)?;
    if identity.is_expired_at(now) {
        return Err(Error::Expired);
    }
    Ok(identity)
}

fn identity_from(cert: &X509Certificate<'_>) -> Result<Identity> {
    let oid = x509_parser::der_parser::oid::Oid::from(IDENTITY_OID)
        .map_err(|_| Error::Certificate("bad identity oid".into()))?;
    let ext = cert
        .get_extension_unique(&oid)
        .map_err(|e| Error::Certificate(e.to_string()))?
        .ok_or_else(|| Error::Certificate("certificate carries no identity".into()))?;
    Ok(serde_json::from_slice(ext.value)?)
}

fn leaf_params(common_name: &str, expires: DateTime<Utc>) -> Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(cert_err)?;
    params.distinguished_name = dn(common_name);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.not_before = to_offset(Utc::now() - CLOCK_SKEW);
    params.not_after = to_offset(expires);
    params.serial_number = Some(SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn rcgen_key(key: &Key) -> Result<RcgenKey> {
    let der = key.pkcs8_der()?;
    RcgenKey::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(der.as_slice()), &PKCS_ED25519).map_err(cert_err)
}

fn dn(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "warp");
    dn.push(DnType::CommonName, common_name);
    dn
}

fn to_offset(t: DateTime<Utc>) -> ::time::OffsetDateTime {
    ::time::OffsetDateTime::from_unix_timestamp(t.timestamp()).expect("timestamp in range")
}

fn cert_err(e: impl std::fmt::Display) -> Error {
    Error::Certificate(e.to_string())
}

pub fn pem(der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> =
        body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("base64 is ascii")).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use warp_types::CaKind;

    fn identity(expires: DateTime<Utc>) -> Identity {
        Identity {
            username: "alice".into(),
            cluster: "main".into(),
            roles: vec!["admin".into()],
            traits: Traits::from([("logins".to_string(), vec!["root".to_string()])]),
            expires,
        }
    }
    use warp_types::Traits;

    #[test]
    fn ca_certificate_is_deterministic() {
        let key = Key::generate();
        let a = TlsCa::new(&key, "main", CaKind::User).unwrap();
        let b = TlsCa::new(&key, "main", CaKind::User).unwrap();
        assert_eq!(a.cert_der(), b.cert_der());
    }

    #[test]
    fn issues_and_verifies_user_certificates() {
        let ca_key = Key::generate();
        let ca = TlsCa::new(&ca_key, "main", CaKind::User).unwrap();
        let client = Key::generate();
        let wanted = identity(Utc::now() + chrono::Duration::hours(1));
        let cert = ca.issue_user(client.public(), &wanted).unwrap();

        let got = verify_user(&cert, &[ca.cert_der()], Utc::now()).unwrap();
        assert_eq!(got, wanted);

        let (_, parsed) = X509Certificate::from_der(&cert).unwrap();
        assert_eq!(PublicKey::from_spki_der(parsed.public_key().raw).unwrap(), client.public());
        assert!(ca.cert_pem().starts_with("-----BEGIN CERTIFICATE-----\n"));
    }

    #[test]
    fn rejects_other_authorities_and_expired_certificates() {
        let ca = TlsCa::new(&Key::generate(), "main", CaKind::User).unwrap();
        let other = TlsCa::new(&Key::generate(), "main", CaKind::User).unwrap();
        let cert = ca.issue_user(Key::generate().public(), &identity(Utc::now() + chrono::Duration::hours(1))).unwrap();
        assert!(matches!(verify_user(&cert, &[other.cert_der()], Utc::now()), Err(Error::Untrusted)));
        assert!(matches!(
            verify_user(&cert, &[ca.cert_der()], Utc::now() + chrono::Duration::hours(2)),
            Err(Error::Expired)
        ));
        let host = ca.issue_host(Key::generate().public(), "proxy", &[], Duration::from_secs(60)).unwrap();
        assert!(matches!(verify_user(&host, &[ca.cert_der()], Utc::now()), Err(Error::Certificate(_))));
    }

    #[test]
    fn database_certificates_name_the_user_and_carry_no_identity() {
        let ca = TlsCa::new(&Key::generate(), "main", CaKind::DbClient).unwrap();
        let cert = ca.issue_db_client(Key::generate().public(), "reader", Duration::from_secs(600)).unwrap();
        let (_, parsed) = X509Certificate::from_der(&cert).unwrap();
        let cn = parsed.subject().iter_common_name().next().unwrap().as_str().unwrap();
        assert_eq!(cn, "reader");
        assert!(matches!(verify_user(&cert, &[ca.cert_der()], Utc::now()), Err(Error::Certificate(_))));

        let server_ca = TlsCa::new(&Key::generate(), "main", CaKind::Db).unwrap();
        let names = ["db.internal".to_string(), "10.0.0.9".to_string()];
        let server = server_ca.issue_db_server(Key::generate().public(), &names, Duration::from_secs(600)).unwrap();
        assert_eq!(certificate_names(&server).unwrap(), names);
        assert!(server_ca.issue_db_server(Key::generate().public(), &[], Duration::from_secs(600)).is_err());
    }

    #[test]
    fn host_certificates_carry_their_names() {
        let ca = TlsCa::new(&Key::generate(), "main", CaKind::Host).unwrap();
        let cert = ca
            .issue_host(Key::generate().public(), "proxy.example", &["10.0.0.1".into()], Duration::from_secs(3600))
            .unwrap();
        let (_, parsed) = X509Certificate::from_der(&cert).unwrap();
        let sans = parsed.subject_alternative_name().unwrap().unwrap();
        let names = &sans.value.general_names;
        assert!(names.iter().any(|n| matches!(n, GeneralName::DNSName("proxy.example"))), "{names:?}");
        assert!(names.iter().any(|n| matches!(n, GeneralName::IPAddress([10, 0, 0, 1]))), "{names:?}");
        assert_eq!(certificate_names(&cert).unwrap(), ["proxy.example", "10.0.0.1"]);
        assert!(
            parsed.verify_signature(Some(X509Certificate::from_der(ca.cert_der()).unwrap().1.public_key())).is_ok()
        );
    }
}
