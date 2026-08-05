//! Hybrid epoch-key wrapping-key derivation.
//!
//! The AES-256-GCM key that wraps an epoch key for one recipient is derived from the ECDH shared
//! secret optionally concatenated with the ML-KEM shared secret, run through HKDF-SHA256 with a
//! domain-bound `info` (see [`crate::info`]). Identical on the wrap (sender) and unwrap (recipient)
//! side: ECDH is symmetric and both sides hold the same ML-KEM shared secret.
//!
//! When no ML-KEM secret is supplied the derivation falls back to ECDH-only, so a member without a
//! published ML-KEM key is never blocked. Ported from the reference client's `deriveWrappingKey`.

use wisy_crypto::kdf::hkdf_sha256;
use zeroize::Zeroizing;

/// Length of the derived AES-256 wrapping key.
pub const KEY_LEN: usize = 32;

/// Derive the 32-byte wrapping key from an ECDH shared secret, an optional ML-KEM shared secret, and
/// a domain-bound `info`. `ikm = ecdh_shared || kem_shared` (the ML-KEM part omitted when absent).
pub fn hybrid_wrapping_key(
    ecdh_shared: &[u8],
    kem_shared: Option<&[u8]>,
    info: &[u8],
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        ecdh_shared.len() + kem_shared.map_or(0, <[u8]>::len),
    ));
    ikm.extend_from_slice(ecdh_shared);
    if let Some(kem) = kem_shared {
        if !kem.is_empty() {
            ikm.extend_from_slice(kem);
        }
    }

    let okm = hkdf_sha256(&ikm, &[], info, KEY_LEN);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&okm);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_hybrid_differs_from_ecdh_only() {
        let ecdh = [7u8; 32];
        let kem = [9u8; 32];
        // ⓘ Any bytes at all: this function takes `info` as an opaque argument, so the test does not
        // reach into the registry for a real label — it asserts the mixing, not the label.
        let info = b"test|wrap-info";

        let ecdh_only = hybrid_wrapping_key(&ecdh, None, info);
        assert_eq!(ecdh_only, hybrid_wrapping_key(&ecdh, Some(&[]), info)); // empty == absent

        let hybrid = hybrid_wrapping_key(&ecdh, Some(&kem), info);
        assert_eq!(hybrid, hybrid_wrapping_key(&ecdh, Some(&kem), info)); // deterministic
        assert_ne!(*hybrid, *ecdh_only); // ML-KEM secret changes the key
    }

    #[test]
    fn info_separation_changes_the_key() {
        let ecdh = [7u8; 32];
        let a = hybrid_wrapping_key(&ecdh, None, b"info-a");
        let b = hybrid_wrapping_key(&ecdh, None, b"info-b");
        assert_ne!(*a, *b);
    }
}
