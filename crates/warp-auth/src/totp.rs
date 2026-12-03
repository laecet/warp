//! Time-based one-time passwords (RFC 6238): SHA-1, 30-second steps, six
//! digits, which is what every authenticator app supports.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub const SECRET_LEN: usize = 20;
pub const STEP_SECS: u64 = 30;
pub const DIGITS: u32 = 6;
const SKEW_STEPS: i64 = 1;

pub fn generate_secret() -> [u8; SECRET_LEN] {
    rand::random()
}

pub fn secret_to_base32(secret: &[u8]) -> String {
    base32::encode(base32::Alphabet::Rfc4648 { padding: false }, secret)
}

pub fn secret_from_base32(encoded: &str) -> Option<Vec<u8>> {
    base32::decode(base32::Alphabet::Rfc4648 { padding: false }, encoded)
}

/// The URI authenticator apps read from a QR code.
pub fn provisioning_uri(secret: &[u8], issuer: &str, account: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        secret_to_base32(secret)
    )
}

pub fn code_at(secret: &[u8], unix_secs: u64) -> String {
    let counter = unix_secs / STEP_SECS;
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary =
        u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
    let code = binary % 10u32.pow(DIGITS);
    format!("{code:0width$}", width = DIGITS as usize)
}

/// The time step whose code matches — the current one or one either side,
/// for clock drift — so a caller can refuse to accept the same step twice.
pub fn matching_step(secret: &[u8], code: &str, unix_secs: u64) -> Option<u64> {
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    (-SKEW_STEPS..=SKEW_STEPS).find_map(|skew| {
        let at = unix_secs.saturating_add_signed(skew * STEP_SECS.cast_signed());
        let hit: bool = subtle::ConstantTimeEq::ct_eq(code_at(secret, at).as_bytes(), code.as_bytes()).into();
        hit.then_some(at / STEP_SECS)
    })
}

/// Accepts the current step and one step either side, for clock drift.
pub fn verify_at(secret: &[u8], code: &str, unix_secs: u64) -> bool {
    matching_step(secret, code, unix_secs).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vectors from RFC 6238, appendix B, for the SHA-1 secret
    /// `12345678901234567890`, truncated to six digits.
    #[test]
    fn rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        for (time, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(secret, time), expected, "t={time}");
        }
    }

    #[test]
    fn verification_allows_one_step_of_drift() {
        let secret = generate_secret();
        let now = 1_700_000_000;
        let code = code_at(&secret, now);
        assert!(verify_at(&secret, &code, now));
        assert!(verify_at(&secret, &code, now + STEP_SECS));
        assert!(verify_at(&secret, &code, now - STEP_SECS));
        assert!(!verify_at(&secret, &code, now + 2 * STEP_SECS));
        assert!(!verify_at(&secret, "12345", now));
        assert!(!verify_at(&secret, "abcdef", now));
    }

    #[test]
    fn secret_round_trips_and_uri_is_well_formed() {
        let secret = generate_secret();
        assert_eq!(secret_from_base32(&secret_to_base32(&secret)).unwrap(), secret);
        let uri = provisioning_uri(&secret, "warp", "alice");
        assert!(uri.starts_with("otpauth://totp/warp:alice?secret="));
        assert!(uri.contains("&period=30"));
    }
}
