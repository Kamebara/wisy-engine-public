//! HKDF-SHA256 key derivation.
//!
//! Equivalent to the reference client's `crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256',
//! salt, info }, …)`. An empty salt behaves identically to the RFC 5869 "no salt" case (HMAC pads a
//! short key with zeros), so callers may pass `&[]` to match a WebCrypto empty-salt derivation.
//!
//! Output is treated as key material: it is returned in a [`Zeroizing`] buffer and never logged.

use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Derive `out_len` bytes with HKDF-SHA256 (extract-then-expand).
///
/// Panics only if `out_len` exceeds the HKDF-SHA256 maximum (255 * 32 = 8160 bytes); every caller in
/// the protocol derives far less than that, so a violation is a programming error, not runtime input.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Zeroizing<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new(vec![0u8; out_len]);
    hk.expand(info, &mut okm)
        .expect("HKDF output length within SHA-256 limit");
    okm
}

/// Derive a 32-byte key from a human passphrase with PBKDF2-HMAC-SHA256.
///
/// The passphrase is NFKC-normalized before hashing, matching the reference client's
/// `passphrase.normalize('NFKC')`, so a passphrase typed on any platform derives the same key. Used
/// for the low-entropy join-policy gates (question answers, join codes), where a slow KDF is what
/// makes offline guessing of a world-readable wrapped envelope costly.
pub fn pbkdf2_passphrase_sha256(passphrase: &str, salt: &[u8], rounds: u32) -> Zeroizing<[u8; 32]> {
    let normalized: String = passphrase.nfkc().collect();
    let key = pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(normalized.as_bytes(), salt, rounds);
    Zeroizing::new(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_test_case_1() {
        // RFC 5869 Appendix A.1 (SHA-256).
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let okm = hkdf_sha256(&ikm, &salt, &info, 42);
        let expected = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        assert_eq!(okm.as_slice(), expected);
    }

    #[test]
    fn pbkdf2_hmac_sha256_known_vector() {
        // Standard PBKDF2-HMAC-SHA256 vector: P="password", S="salt", c=1, dkLen=32.
        let key = pbkdf2_passphrase_sha256("password", b"salt", 1);
        let expected = [
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
            0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
            0xb7, 0x0b, 0xe1, 0x7b,
        ];
        assert_eq!(*key, expected);
    }

    #[test]
    fn empty_salt_matches_zero_salt() {
        // WebCrypto empty-salt HKDF equals RFC "no salt" (32 zero bytes) — HMAC zero-pads both.
        let ikm = b"input keying material";
        let info = b"context";
        let with_empty = hkdf_sha256(ikm, &[], info, 32);
        let with_zeros = hkdf_sha256(ikm, &[0u8; 32], info, 32);
        assert_eq!(with_empty.as_slice(), with_zeros.as_slice());
    }
}
