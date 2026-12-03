//! The Secure Enclave as a passkey authenticator. The key never leaves the
//! chip; what is kept on disk is a handle only this Mac can use, the same
//! thing Apple's `CryptoKit` hands out, and Touch ID (or the login password)
//! is asked for on every signature.

use anyhow::{Context, Result, bail};
use core_foundation::base::{CFType, TCFType, ToVoid};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::error::CFError;
use core_foundation::string::CFString;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};
use security_framework_sys::access_control::{kSecAccessControlPrivateKeyUsage, kSecAccessControlUserPresence};
use security_framework_sys::item::{
    kSecAttrKeyClass, kSecAttrKeyClassPrivate, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
    kSecAttrTokenIDSecureEnclave,
};

use crate::passkey::Signer;

/// `kSecAttrTokenOID`: the attribute carrying a token key's persistent handle.
const TOKEN_OID: &str = "toid";

pub struct SecureEnclaveKey {
    key: SecKey,
    public: Vec<u8>,
}

impl std::fmt::Debug for SecureEnclaveKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureEnclaveKey").field("public", &self.public.len()).finish_non_exhaustive()
    }
}

fn cf(err: &CFError) -> anyhow::Error {
    anyhow::anyhow!("{}", err.description())
}

impl SecureEnclaveKey {
    /// A new P-256 key in the Secure Enclave that only a present, verified
    /// user may sign with.
    pub fn generate() -> Result<Self> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence,
        )
        .context("access control for the Secure Enclave key")?;
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_access_control(access);
        let key = SecKey::new(&options)
            .map_err(|e| cf(&e))
            .context("the Secure Enclave refused to make a key; is this a Mac with Touch ID?")?;
        let public = public_point(&key)?;
        Ok(Self { key, public })
    }

    /// The handle to keep; see [`Self::open`].
    pub fn handle(&self) -> Result<Vec<u8>> {
        let attributes = self.key.attributes();
        let name = CFString::new(TOKEN_OID);
        // SAFETY: `find` returns a pointer owned by `attributes`, which lives
        // for this call; wrapping under the get rule retains it for us.
        #[allow(unsafe_code)]
        let handle =
            unsafe { attributes.find(name.to_void()).map(|value| CFData::wrap_under_get_rule((*value).cast())) };
        let handle = handle.context("the Secure Enclave key has no persistent handle")?;
        Ok(handle.bytes().to_vec())
    }

    /// The key a handle names, checked against the public key kept with it:
    /// given a handle it does not recognise, the framework quietly makes a
    /// fresh key instead of failing.
    pub fn open(handle: &[u8], public: &[u8]) -> Result<Self> {
        // SAFETY: the constants are static CFStrings owned by the framework;
        // wrapping under the get rule retains them.
        #[allow(unsafe_code)]
        let attributes = unsafe {
            CFDictionary::<CFType, CFType>::from_CFType_pairs(&[
                (
                    CFString::wrap_under_get_rule(kSecAttrKeyType).as_CFType(),
                    CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFType(),
                ),
                (
                    CFString::wrap_under_get_rule(kSecAttrKeyClass).as_CFType(),
                    CFString::wrap_under_get_rule(kSecAttrKeyClassPrivate).as_CFType(),
                ),
                (
                    CFString::wrap_under_get_rule(kSecAttrTokenID).as_CFType(),
                    CFString::wrap_under_get_rule(kSecAttrTokenIDSecureEnclave).as_CFType(),
                ),
                (CFString::new(TOKEN_OID).as_CFType(), CFData::from_buffer(handle).as_CFType()),
            ])
        };
        let empty = CFData::from_buffer(&[]);
        let mut error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();
        // SAFETY: plain FFI with valid, live arguments; the returned key is
        // ours to release (create rule) and the error, when set, too.
        #[allow(unsafe_code)]
        let key = unsafe {
            let raw = security_framework_sys::key::SecKeyCreateWithData(
                empty.as_concrete_TypeRef(),
                attributes.as_concrete_TypeRef(),
                &raw mut error,
            );
            if raw.is_null() {
                return Err(cf(&CFError::wrap_under_create_rule(error))).context("open the Secure Enclave key");
            }
            SecKey::wrap_under_create_rule(raw)
        };
        let found = public_point(&key)?;
        if found != public {
            bail!(
                "the Secure Enclave key for this passkey is gone from this Mac; enrol again with `wsh mfa add-touch-id`"
            );
        }
        Ok(Self { key, public: found })
    }
}

fn public_point(key: &SecKey) -> Result<Vec<u8>> {
    let public = key.public_key().context("public half of the Secure Enclave key")?;
    let point = public.external_representation().context("export the public key")?;
    Ok(point.bytes().to_vec())
}

impl Signer for SecureEnclaveKey {
    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.key
            .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, message)
            .map_err(|e| cf(&e))
            .context("Touch ID did not approve the signature")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a Mac with a Secure Enclave, so not for CI; `cargo test -p wsh -- --ignored`.
    /// Nothing signs here, so Touch ID is not asked for.
    #[test]
    #[ignore = "needs a Secure Enclave"]
    fn a_handle_reopens_the_same_key_and_nothing_else() {
        let key = SecureEnclaveKey::generate().unwrap();
        let handle = key.handle().unwrap();
        let again = SecureEnclaveKey::open(&handle, key.public_key()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        let other = SecureEnclaveKey::generate().unwrap();
        let err = SecureEnclaveKey::open(&handle, other.public_key()).unwrap_err();
        assert!(err.to_string().contains("gone from this Mac"), "{err}");
    }
}
