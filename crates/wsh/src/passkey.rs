//! A passkey `wsh` holds itself: a key in the Mac's Secure Enclave that
//! Touch ID unlocks, presented to the auth service as an ordinary `WebAuthn`
//! credential. The passkeys a browser keeps are out of a terminal's reach by
//! design, so this one is enrolled from the terminal and lives next to the
//! profile. The `WebAuthn` messages are built here, independent of what signs.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use warp_api::webauthn::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse,
};
use warp_api::{Client, PasskeyFinishRequest};
use webauthn_rs_proto::{
    AuthenticationExtensionsClientOutputs, AuthenticatorAssertionResponseRaw, AuthenticatorAttestationResponseRaw,
    AuthenticatorTransport, RegistrationExtensionsClientOutputs,
};

use crate::profile::{Profile, home};

/// COSE algorithm identifier for ECDSA with P-256 and SHA-256.
const ES256: i64 = -7;
/// Authenticator data flags: user present, user verified, credential data attached.
const FLAGS_REGISTER: u8 = 0x45;
const FLAGS_ASSERT: u8 = 0x05;

/// What signs for the credential: a P-256 key whose signatures come back as
/// ASN.1 DER, the form ES256 takes on the wire.
pub trait Signer {
    /// The public key as an uncompressed SEC1 point: 65 bytes starting `0x04`.
    fn public_key(&self) -> &[u8];
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>>;
}

/// A passkey kept on this machine, one per cluster and user.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Stored {
    /// Credential id, base64url; 32 random bytes chosen at enrolment.
    pub credential_id: String,
    /// The id the auth service lists it under.
    pub server_id: String,
    pub name: String,
    pub rp_id: String,
    pub origin: String,
    pub user: String,
    /// Uncompressed SEC1 point, base64url.
    pub public_key: String,
    /// Opaque handle to the Secure Enclave key, base64url; it works only on
    /// the Mac that made it, and only for a key that still exists there.
    pub key: String,
    pub created: DateTime<Utc>,
}

fn dir() -> Result<PathBuf> {
    Ok(home()?.join("passkeys"))
}

fn file_name(rp_id: &str, user: &str) -> String {
    format!("{rp_id}--{user}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect()
}

pub fn load(rp_id: &str, user: &str) -> Result<Option<Stored>> {
    let path = dir()?.join(format!("{}.json", file_name(rp_id, user)));
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(Some(serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
    }
}

/// Whether this machine holds a passkey for `user` on any cluster.
pub fn has_any(user: &str) -> Result<bool> {
    let suffix = format!("--{}.json", file_name("", user).trim_start_matches("--"));
    Ok(std::fs::read_dir(dir()?)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| entry.file_name().to_string_lossy().ends_with(&suffix)))
}

fn save(stored: &Stored) -> Result<PathBuf> {
    let dir = dir()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let path = dir.join(format!("{}.json", file_name(&stored.rp_id, &stored.user)));
    crate::profile::write_private(&path, &serde_json::to_string_pretty(stored)?)?;
    Ok(path)
}

fn remove(rp_id: &str, user: &str) -> Result<()> {
    let path = dir()?.join(format!("{}.json", file_name(rp_id, user)));
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("remove {}", path.display())),
    }
}

/// The credential being presented: its id and what signs for it.
pub struct Credential<'a> {
    pub id: &'a [u8],
    pub signer: &'a dyn Signer,
}

fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    serde_json::json!({
        "type": kind,
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string()
    .into_bytes()
}

fn cbor(value: &ciborium::Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).context("encode cbor")?;
    Ok(out)
}

fn cose_key(public_key: &[u8]) -> Result<Vec<u8>> {
    let [0x04, rest @ ..] = public_key else { bail!("public key is not an uncompressed P-256 point") };
    if rest.len() != 64 {
        bail!("public key is not an uncompressed P-256 point");
    }
    let (x, y) = rest.split_at(32);
    cbor(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(2.into())),
        (Value::Integer(3.into()), Value::Integer(ES256.into())),
        (Value::Integer((-1).into()), Value::Integer(1.into())),
        (Value::Integer((-2).into()), Value::Bytes(x.to_vec())),
        (Value::Integer((-3).into()), Value::Bytes(y.to_vec())),
    ]))
}

fn auth_data(rp_id: &str, flags: u8, attested: Option<(&[u8], &[u8])>) -> Result<Vec<u8>> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    if let Some((id, public_key)) = attested {
        data.extend_from_slice(&[0u8; 16]);
        let len = u16::try_from(id.len()).context("credential id too long")?;
        data.extend_from_slice(&len.to_be_bytes());
        data.extend_from_slice(id);
        data.extend_from_slice(&cose_key(public_key)?);
    }
    Ok(data)
}

fn signed(signer: &dyn Signer, auth_data: &[u8], client_data: &[u8]) -> Result<Vec<u8>> {
    let mut message = auth_data.to_vec();
    message.extend_from_slice(&Sha256::digest(client_data));
    signer.sign(&message)
}

/// Answers a registration challenge with packed self-attestation: the new
/// key signs its own attestation, which is what makes the Mac ask for
/// Touch ID while enrolling.
pub fn register(
    credential: &Credential<'_>,
    options: &CreationChallengeResponse,
    origin: &str,
) -> Result<RegisterPublicKeyCredential> {
    let public_key = &options.public_key;
    if !public_key.pub_key_cred_params.iter().any(|p| p.alg == ES256) {
        bail!("the cluster does not accept ES256 passkeys");
    }
    let client_data = client_data("webauthn.create", public_key.challenge.as_slice(), origin);
    let auth_data =
        auth_data(&public_key.rp.id, FLAGS_REGISTER, Some((credential.id, credential.signer.public_key())))?;
    let sig = signed(credential.signer, &auth_data, &client_data)?;
    let text = |s: &str| Value::Text(s.into());
    let statement = Value::Map(vec![(text("alg"), Value::Integer(ES256.into())), (text("sig"), Value::Bytes(sig))]);
    let attestation = cbor(&Value::Map(vec![
        (text("fmt"), text("packed")),
        (text("attStmt"), statement),
        (text("authData"), Value::Bytes(auth_data)),
    ]))?;
    Ok(RegisterPublicKeyCredential {
        id: URL_SAFE_NO_PAD.encode(credential.id),
        raw_id: credential.id.into(),
        response: AuthenticatorAttestationResponseRaw {
            attestation_object: attestation.into(),
            client_data_json: client_data.into(),
            transports: Some(vec![AuthenticatorTransport::Internal]),
        },
        type_: "public-key".into(),
        extensions: RegistrationExtensionsClientOutputs::default(),
    })
}

/// Answers an authentication challenge.
pub fn assert(
    credential: &Credential<'_>,
    options: &RequestChallengeResponse,
    origin: &str,
) -> Result<PublicKeyCredential> {
    let public_key = &options.public_key;
    if !public_key.allow_credentials.is_empty()
        && !public_key.allow_credentials.iter().any(|c| c.id.as_slice() == credential.id)
    {
        bail!("this passkey is not among the ones registered for you; enrol it again with `wsh mfa add-touch-id`");
    }
    let client_data = client_data("webauthn.get", public_key.challenge.as_slice(), origin);
    let auth_data = auth_data(&public_key.rp_id, FLAGS_ASSERT, None)?;
    let signature = signed(credential.signer, &auth_data, &client_data)?;
    Ok(PublicKeyCredential {
        id: URL_SAFE_NO_PAD.encode(credential.id),
        raw_id: credential.id.into(),
        response: AuthenticatorAssertionResponseRaw {
            authenticator_data: auth_data.into(),
            client_data_json: client_data.into(),
            signature: signature.into(),
            user_handle: None,
        },
        extensions: AuthenticationExtensionsClientOutputs::default(),
        type_: "public-key".into(),
    })
}

/// The origin passkeys are bound to: the console's.
async fn origin(profile: &Profile, client: &Client) -> Result<String> {
    if let Some(web) = &profile.web_url {
        return Ok(web.clone());
    }
    let ca = client.ca().await?;
    Ok(ca.web_url.map_or_else(|| profile.proxy_url.clone(), |u| u.trim_end_matches('/').to_owned()))
}

/// Signs a login challenge with this machine's passkey for `user`, when it
/// has one for the challenge's relying party.
pub fn answer(user: &str, options: &RequestChallengeResponse) -> Result<Option<PublicKeyCredential>> {
    let Some(stored) = load(&options.public_key.rp_id, user)? else { return Ok(None) };
    let id = URL_SAFE_NO_PAD.decode(&stored.credential_id).context("stored credential id")?;
    let signer = local::open(&stored)?;
    eprintln!("Touch ID to sign in as {user}…");
    Ok(Some(assert(&Credential { id: &id, signer: signer.as_ref() }, options, &stored.origin)?))
}

pub async fn add_touch_id(proxy: Option<&str>, name: Option<String>) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let client = profile.client(&key)?;
    let user = profile.username.clone();
    let origin = origin(&profile, &client).await?;
    let options = client.passkey_start(&user).await?;
    let rp_id = options.public_key.rp.id.clone();
    if let Some(existing) = load(&rp_id, &user)? {
        bail!(
            "this Mac already holds passkey {} for {user} on {rp_id}; `wsh mfa rm-touch-id` removes it",
            existing.name
        );
    }
    let name = name.unwrap_or_else(|| "Touch ID".into());
    let signer = local::generate()?;
    let id: [u8; 32] = rand::random();
    eprintln!("Touch ID to enrol this Mac…");
    let credential = register(&Credential { id: &id, signer: signer.as_ref() }, &options, &origin)?;
    let info = client.passkey_finish(&user, &PasskeyFinishRequest { name: name.clone(), credential }).await?;
    let path = save(&Stored {
        credential_id: URL_SAFE_NO_PAD.encode(id),
        server_id: info.id.clone(),
        name,
        rp_id,
        origin,
        user,
        public_key: URL_SAFE_NO_PAD.encode(signer.public_key()),
        key: URL_SAFE_NO_PAD.encode(signer.handle()?),
        created: Utc::now(),
    })?;
    println!("enrolled {} ({}); `wsh login` asks for it from now on", info.name, info.id);
    println!("kept at {}", path.display());
    Ok(())
}

pub async fn rm_touch_id(proxy: Option<&str>) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let client = profile.client(&key)?;
    let options = client.passkey_start(&profile.username).await?;
    let rp_id = options.public_key.rp.id;
    let Some(stored) = load(&rp_id, &profile.username)? else {
        bail!("this Mac holds no passkey for {} on {rp_id}", profile.username);
    };
    match client.passkey_remove(&profile.username, &stored.server_id).await {
        Ok(()) => println!("removed {} from the cluster", stored.name),
        Err(err) => eprintln!("the cluster no longer has {} ({err}); removing the local half", stored.name),
    }
    remove(&rp_id, &profile.username)?;
    Ok(())
}

pub async fn ls(proxy: Option<&str>) -> Result<()> {
    let (profile, key) = Profile::load(proxy)?;
    let client = profile.client(&key)?;
    let passkeys = client.passkeys(&profile.username).await?;
    let options = client.passkey_start(&profile.username).await?;
    let local = load(&options.public_key.rp.id, &profile.username)?;
    if passkeys.is_empty() {
        println!("no passkeys; `wsh mfa add-touch-id` enrols this Mac, the console's Account page a browser's");
    }
    for passkey in passkeys {
        let here = local.as_ref().is_some_and(|l| l.server_id == passkey.id);
        println!(
            "{}\t{}\t{}{}",
            passkey.id,
            passkey.name,
            passkey.created.to_rfc3339(),
            if here { "\tthis Mac" } else { "" }
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod local {
    use anyhow::{Context, Result};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::{Signer, Stored};
    use crate::touchid::SecureEnclaveKey;

    pub fn generate() -> Result<Box<SecureEnclaveKey>> {
        Ok(Box::new(SecureEnclaveKey::generate()?))
    }

    pub fn open(stored: &Stored) -> Result<Box<dyn Signer>> {
        let handle = URL_SAFE_NO_PAD.decode(&stored.key).context("stored key handle")?;
        let public_key = URL_SAFE_NO_PAD.decode(&stored.public_key).context("stored public key")?;
        Ok(Box::new(SecureEnclaveKey::open(&handle, &public_key)?))
    }
}

#[cfg(not(target_os = "macos"))]
mod local {
    use anyhow::{Result, bail};

    use super::{Signer, Stored};

    /// Nothing signs here, so nothing has a handle either.
    pub struct Never;

    impl Signer for Never {
        fn public_key(&self) -> &[u8] {
            &[]
        }
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>> {
            bail!("Touch ID passkeys are for macOS")
        }
    }

    impl Never {
        // Takes `self` to match the macOS signer, which callers use the same way.
        #[allow(clippy::unused_self)]
        pub fn handle(&self) -> Result<Vec<u8>> {
            bail!("Touch ID passkeys are for macOS")
        }
    }

    pub fn generate() -> Result<Box<Never>> {
        bail!("Touch ID passkeys are for macOS; a browser's passkey works with `wsh login --web-login`")
    }

    pub fn open(_stored: &Stored) -> Result<Box<dyn Signer>> {
        bail!("Touch ID passkeys are for macOS")
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use warp_api::webauthn::{Url, Uuid, WebauthnBuilder};

    use super::*;

    struct Soft {
        key: SigningKey,
        public: Vec<u8>,
    }

    impl Soft {
        fn new() -> Self {
            let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
            let public = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
            Self { key, public }
        }
    }

    impl Signer for Soft {
        fn public_key(&self) -> &[u8] {
            &self.public
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
            let signature: Signature = self.key.sign(message);
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }

    const ORIGIN: &str = "https://portal.test";

    #[test]
    fn the_auth_service_accepts_what_we_build() {
        let webauthn = WebauthnBuilder::new("portal.test", &Url::parse(ORIGIN).unwrap()).unwrap().build().unwrap();
        let soft = Soft::new();
        let id = [7u8; 32];
        let credential = Credential { id: &id, signer: &soft };

        let (options, state) = webauthn.start_passkey_registration(Uuid::new_v4(), "alice", "alice", None).unwrap();
        let registration = register(&credential, &options, ORIGIN).unwrap();
        let passkey = webauthn.finish_passkey_registration(&registration, &state).unwrap();
        assert_eq!(passkey.cred_id().as_slice(), &id);

        let (options, state) = webauthn.start_passkey_authentication(std::slice::from_ref(&passkey)).unwrap();
        let assertion = assert(&credential, &options, ORIGIN).unwrap();
        let result = webauthn.finish_passkey_authentication(&assertion, &state).unwrap();
        assert_eq!(result.cred_id().as_slice(), &id);
        assert!(result.user_verified(), "Touch ID counts as user verification");

        // The wrong origin, as a phishing page would present, is refused.
        let (options, state) = webauthn.start_passkey_authentication(&[passkey]).unwrap();
        let assertion = assert(&credential, &options, "https://evil.test").unwrap();
        assert!(webauthn.finish_passkey_authentication(&assertion, &state).is_err());
    }

    #[test]
    fn another_key_cannot_answer_for_the_credential() {
        let webauthn = WebauthnBuilder::new("portal.test", &Url::parse(ORIGIN).unwrap()).unwrap().build().unwrap();
        let id = [9u8; 32];
        let (options, state) = webauthn.start_passkey_registration(Uuid::new_v4(), "bob", "bob", None).unwrap();
        let registration = register(&Credential { id: &id, signer: &Soft::new() }, &options, ORIGIN).unwrap();
        let passkey = webauthn.finish_passkey_registration(&registration, &state).unwrap();

        let (options, state) = webauthn.start_passkey_authentication(&[passkey]).unwrap();
        let forged = assert(&Credential { id: &id, signer: &Soft::new() }, &options, ORIGIN).unwrap();
        assert!(webauthn.finish_passkey_authentication(&forged, &state).is_err());
        assert!(assert(&Credential { id: &[1, 2, 3], signer: &Soft::new() }, &options, ORIGIN).is_err());
    }

    #[test]
    fn file_names_are_tame() {
        assert_eq!(file_name("warp.example", "alice"), "warp.example--alice");
        assert_eq!(file_name("warp.example", "a/b c"), "warp.example--a_b_c");
    }
}
