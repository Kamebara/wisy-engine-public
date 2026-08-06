//! Ed25519 signing and verification.
//!
//! The identity's signing key is derived deterministically from a 32-byte seed (in the protocol,
//! that seed is HKDF'd from the identity scalar), so no signing RNG is needed. Signatures are the
//! standard 64-byte Ed25519 encoding, verifiable by any RFC 8032 implementation.

use crate::error::{CryptoError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Length of an Ed25519 seed / public key.
pub const KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIG_LEN: usize = 64;

/// An Ed25519 signing key pair, built from a 32-byte seed.
pub struct Ed25519KeyPair {
    signing: SigningKey,
}

impl Ed25519KeyPair {
    /// Build a key pair from a 32-byte seed (RFC 8032 secret scalar seed).
    pub fn from_seed(seed: &[u8; KEY_LEN]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// The 32-byte public verifying key.
    pub fn public_bytes(&self) -> [u8; KEY_LEN] {
        self.signing.verifying_key().to_bytes()
    }

    /// Sign a message, returning the 64-byte Ed25519 signature.
    pub fn sign(&self, message: &[u8]) -> [u8; SIG_LEN] {
        self.signing.sign(message).to_bytes()
    }
}

/// Whether 32 bytes are a usable Ed25519 verifying key.
///
/// ⚡ Parsed rather than measured, for the reason the ECDH and ML-KEM publics are: a key of the right
/// length that decompresses to nothing fails at *use* time, in somebody else's client and long after
/// the moment its author could have been told. [`CryptoError::BadSignature`] because an unusable key is
/// one no signature under it can ever verify.
///
/// ⚠⚠ **And a *low-order* key is refused here too, which is not the same check.** Such a key decodes
/// perfectly and then verifies almost any message — so since [[D60]], where a device's verify key is
/// what says *who wrote this*, publishing one would let **anybody** sign as that device. ⓘ No
/// seed-derived key is ever one, so this costs an honest author nothing and lands the refusal on the
/// author who signed it rather than on every reader afterwards.
pub fn validate_public(public: &[u8; KEY_LEN]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::BadSignature)?;
    if key.is_weak() {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

/// Verify a 64-byte Ed25519 signature against a 32-byte public key.
/// Returns [`CryptoError::BadSignature`] on any failure (bad key encoding or bad signature).
///
/// ⚡⚡ **`verify_strict`, and the difference is a real one.** The permissive check accepts a low-order
/// public key and a non-canonically encoded `R`, which together are what make a forgery under a
/// published weak key possible at all. ⓘ The stricter rule refuses nothing an honest signer produces:
/// every key here is seed-derived and every signature here is made by this module.
pub fn verify(public: &[u8; KEY_LEN], message: &[u8], signature: &[u8; SIG_LEN]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| CryptoError::BadSignature)?;
    let sig = Signature::from_bytes(signature);
    key.verify_strict(message, &sig)
        .map_err(|_| CryptoError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let pair = Ed25519KeyPair::from_seed(&[42u8; KEY_LEN]);
        let sig = pair.sign(b"attach to bundle");
        assert!(verify(&pair.public_bytes(), b"attach to bundle", &sig).is_ok());
        assert!(verify(&pair.public_bytes(), b"tampered", &sig).is_err());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The Ed25519 identity point — a canonical encoding of a *low-order* public key.
    ///
    /// ⓘ Not something [`Ed25519KeyPair::from_seed`] can produce: every key in this protocol comes out
    /// of a seed, and a seed-derived key has full order with overwhelming probability. What can publish
    /// one is a **hostile** device, on purpose.
    const IDENTITY_POINT: [u8; KEY_LEN] = [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];

    #[test]
    fn a_low_order_verify_key_cannot_be_published_or_verified_under() {
        // ⚠⚠ **A low-order public key verifies almost any message under the permissive check.** Since
        // D60 a device's verify key is what says *who wrote this*, so a member publishing one of these
        // would make every message attributed to that device forgeable **by anybody** — the attribution
        // property, disabled by its own owner, invisibly.
        //
        // ⓘ The forgery: with `A` the identity point, `R` the identity point and `S = 0`, the
        // verification equation `[S]B = R + [k]A` reads `identity = identity + identity` for every
        // message there is.
        let mut forged = [0u8; SIG_LEN];
        forged[..KEY_LEN].copy_from_slice(&IDENTITY_POINT);
        assert_eq!(
            verify(&IDENTITY_POINT, b"anything at all", &forged).err(),
            Some(CryptoError::BadSignature)
        );
        assert_eq!(
            verify(&IDENTITY_POINT, b"or this", &forged).err(),
            Some(CryptoError::BadSignature)
        );
        // ⇒ And it never reaches a message at all, because such a key is refused at publication —
        // where its author is the one who pays, rather than every reader afterwards.
        assert_eq!(
            validate_public(&IDENTITY_POINT).err(),
            Some(CryptoError::BadSignature)
        );
        // The positive control: an ordinary key still validates and still verifies.
        let pair = Ed25519KeyPair::from_seed(&[7u8; KEY_LEN]);
        assert!(validate_public(&pair.public_bytes()).is_ok());
        assert!(verify(&pair.public_bytes(), b"real", &pair.sign(b"real")).is_ok());
    }

    #[test]
    fn rfc8032_test_vector_1() {
        // RFC 8032, Section 7.1, TEST 1 (empty message).
        let seed: [u8; KEY_LEN] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let expected_public: [u8; KEY_LEN] =
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        let expected_sig: [u8; SIG_LEN] = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();

        let pair = Ed25519KeyPair::from_seed(&seed);
        assert_eq!(pair.public_bytes(), expected_public);
        assert_eq!(pair.sign(b""), expected_sig);
        assert!(verify(&expected_public, b"", &expected_sig).is_ok());
    }
}
