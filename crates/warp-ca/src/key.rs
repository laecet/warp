use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_key::{Fingerprint, HashAlg};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 32;

/// An Ed25519 signing key.
#[derive(Clone)]
pub struct Key {
    signing: SigningKey,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key").field("public", &self.public().to_base64()).finish_non_exhaustive()
    }
}

impl Key {
    pub fn generate() -> Self {
        let seed: [u8; SEED_LEN] = rand::random();
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self { signing: SigningKey::from_bytes(seed) }
    }

    pub fn from_seed_base64(seed: &str) -> Result<Self> {
        let bytes = Zeroizing::new(BASE64.decode(seed).map_err(|e| Error::InvalidKey(e.to_string()))?);
        let seed: &[u8; SEED_LEN] =
            bytes.as_slice().try_into().map_err(|_| Error::InvalidKey("seed must be 32 bytes".into()))?;
        Ok(Self::from_seed(seed))
    }

    /// Loads the private half of a stored key pair.
    pub fn from_key_pair(pair: &warp_types::KeyPair) -> Result<Self> {
        let seed = pair.private.as_deref().ok_or(Error::NoPrivateKey)?;
        let key = Self::from_seed_base64(seed)?;
        if key.public().to_base64() != pair.public {
            return Err(Error::InvalidKey("public key does not match private seed".into()));
        }
        Ok(key)
    }

    pub fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn to_key_pair(&self) -> warp_types::KeyPair {
        warp_types::KeyPair { public: self.public().to_base64(), private: Some(BASE64.encode(self.seed().as_slice())) }
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.signing.verifying_key())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// PKCS#8 PEM, the form TLS libraries load private keys from.
    pub fn pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        use base64::Engine;
        let der = self.pkcs8_der()?;
        let body = BASE64.encode(der.as_slice());
        let lines: Vec<&str> =
            body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("base64 is ascii")).collect();
        Ok(Zeroizing::new(format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"))))
    }

    pub(crate) fn pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        let doc = self.signing.to_pkcs8_der().map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    /// The key in OpenSSH private-key format, for `ssh -i`.
    pub fn to_openssh_private(&self) -> Result<Zeroizing<String>> {
        self.ssh_private_key()
            .to_openssh(ssh_key::LineEnding::LF)
            .map(|s| Zeroizing::new(s.to_string()))
            .map_err(|e| Error::InvalidKey(e.to_string()))
    }

    pub fn ssh_private_key(&self) -> ssh_key::PrivateKey {
        let pair = ssh_key::private::Ed25519Keypair::from_seed(&self.seed());
        ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Ed25519(pair), "warp")
            .expect("ed25519 key pair is always valid")
    }
}

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(VerifyingKey);

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self> {
        VerifyingKey::from_bytes(bytes).map(Self).map_err(|e| Error::InvalidKey(e.to_string()))
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let bytes = BASE64.decode(encoded).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let bytes: &[u8; PUBLIC_KEY_LEN] =
            bytes.as_slice().try_into().map_err(|_| Error::InvalidKey("public key must be 32 bytes".into()))?;
        Self::from_bytes(bytes)
    }

    pub fn to_bytes(self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    pub fn to_base64(self) -> String {
        BASE64.encode(self.0.as_bytes())
    }

    /// DER-encoded `SubjectPublicKeyInfo`, the form X.509 uses.
    pub fn spki_der(self) -> Result<Vec<u8>> {
        let doc = self.0.to_public_key_der().map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(doc.as_bytes().to_vec())
    }

    pub fn from_spki_der(der: &[u8]) -> Result<Self> {
        use ed25519_dalek::pkcs8::DecodePublicKey;
        VerifyingKey::from_public_key_der(der).map(Self).map_err(|e| Error::InvalidKey(e.to_string()))
    }

    pub fn verify(self, message: &[u8], signature: &[u8]) -> Result<()> {
        let signature = Signature::from_slice(signature).map_err(|e| Error::InvalidKey(e.to_string()))?;
        self.0.verify(message, &signature).map_err(|_| Error::Untrusted)
    }

    pub fn ssh_key_data(self) -> KeyData {
        KeyData::Ed25519(Ed25519PublicKey(self.0.to_bytes()))
    }

    pub fn to_openssh(self) -> String {
        ssh_key::PublicKey::from(self.ssh_key_data()).to_openssh().expect("ed25519 keys encode")
    }

    pub fn from_openssh(encoded: &str) -> Result<Self> {
        let key = ssh_key::PublicKey::from_openssh(encoded).map_err(|e| Error::InvalidKey(e.to_string()))?;
        match key.key_data() {
            KeyData::Ed25519(k) => Self::from_bytes(&k.0),
            other => Err(Error::InvalidKey(format!("unsupported key algorithm {}", other.algorithm()))),
        }
    }

    pub fn ssh_fingerprint(self) -> Fingerprint {
        self.ssh_key_data().fingerprint(HashAlg::Sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_every_encoding() {
        let key = Key::generate();
        let pair = key.to_key_pair();
        let back = Key::from_key_pair(&pair).unwrap();
        assert_eq!(back.public(), key.public());

        let public = key.public();
        assert_eq!(PublicKey::from_base64(&public.to_base64()).unwrap(), public);
        assert_eq!(PublicKey::from_spki_der(&public.spki_der().unwrap()).unwrap(), public);
        assert_eq!(PublicKey::from_openssh(&public.to_openssh()).unwrap(), public);
        assert!(public.to_openssh().starts_with("ssh-ed25519 "));
    }

    #[test]
    fn signatures_verify_only_with_the_right_key() {
        let key = Key::generate();
        let sig = key.sign(b"hello");
        assert!(key.public().verify(b"hello", &sig).is_ok());
        assert!(key.public().verify(b"hullo", &sig).is_err());
        assert!(Key::generate().public().verify(b"hello", &sig).is_err());
    }

    #[test]
    fn rejects_mismatched_pairs() {
        let mut pair = Key::generate().to_key_pair();
        pair.public = Key::generate().public().to_base64();
        assert!(Key::from_key_pair(&pair).is_err());
        pair.private = None;
        assert!(matches!(Key::from_key_pair(&pair), Err(Error::NoPrivateKey)));
    }

    #[test]
    fn debug_never_prints_the_seed() {
        let key = Key::generate();
        let seed = BASE64.encode(key.seed().as_slice());
        assert!(!format!("{key:?}").contains(&seed));
    }
}
