//! SHA-256 hashing.
//!
//! Used for key fingerprints and the deterministic member-set digest. Public data only — no secret
//! is hashed here in a way that its digest is exposed, so the output is a plain array.

use crate::encoding::b64;
use sha2::{Digest, Sha256};

/// Raw SHA-256 digest of the input.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// SHA-256 digest encoded as standard, padded Base64 — the fingerprint form used in member sets.
pub fn sha256_b64(bytes: &[u8]) -> String {
    b64(&sha256(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        // NIST/FIPS-180 test vector for "abc".
        let digest = sha256(b"abc");
        assert_eq!(
            digest,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn sha256_b64_matches_reference_form() {
        assert_eq!(
            sha256_b64(b"abc"),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
    }
}
