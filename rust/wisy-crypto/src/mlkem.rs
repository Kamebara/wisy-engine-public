//! ML-KEM-768 (FIPS 203) key encapsulation for the post-quantum hybrid.
//!
//! Mirrors the reference client's `@noble/post-quantum` usage: a key pair is generated
//! deterministically from a 64-byte seed (`d || z`), the encapsulation (public) key is published,
//! and a peer encapsulates a 32-byte shared secret to it that only the seed holder can decapsulate.
//!
//! Because FIPS 203 keygen is deterministic in the seed, the engine stores only the 64-byte seed
//! (the DNA-backup form) and reconstructs the decapsulation key on demand — the raw expanded secret
//! never has to be persisted. The shared secret is returned zeroizing.

use crate::error::{CryptoError, Result};
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use zeroize::Zeroizing;

/// Length of the keygen seed (`d || z`).
pub const SEED_LEN: usize = 64;
/// Length of the ML-KEM-768 encapsulation (public) key.
pub const PUBLIC_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Length of the encapsulated shared secret.
pub const SHARED_LEN: usize = 32;

/// An ML-KEM-768 key pair reconstructed from its 64-byte seed.
pub struct MlKemKeyPair {
    dk: DecapsulationKey<MlKem768>,
}

impl MlKemKeyPair {
    /// Deterministically reconstruct the key pair from a 64-byte seed (`d || z`).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self {
            dk: DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed)),
        }
    }

    /// The published encapsulation (public) key bytes, 1184 bytes.
    pub fn public_bytes(&self) -> Vec<u8> {
        self.dk.encapsulation_key().to_bytes().to_vec()
    }

    /// Decapsulate a ciphertext to recover the 32-byte shared secret.
    /// FIPS 203 decapsulation never fails on a wrong ciphertext (implicit rejection yields a
    /// pseudo-random secret); [`CryptoError::InvalidInput`] is returned only for a wrong-length input.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; SHARED_LEN]>> {
        let ss = self
            .dk
            .decapsulate_slice(ciphertext)
            .map_err(|_| CryptoError::InvalidInput)?;
        let mut out = Zeroizing::new([0u8; SHARED_LEN]);
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

/// Whether `bytes` is an encapsulation key somebody can actually encapsulate to.
///
/// ⚡ The same argument as [`crate::ecdh::EcdhKeyPair::validate_public`]: 1184 bytes of anything has
/// the right length, and only [`encapsulate`] finds out otherwise. Checking it where a key is
/// *published* rather than where it is *used* is what keeps one member's bad key from being everybody
/// else's failure.
pub fn validate_public(bytes: &[u8]) -> Result<()> {
    if bytes.len() != PUBLIC_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let key = Array::try_from(bytes).map_err(|_| CryptoError::InvalidInput)?;
    EncapsulationKey::<MlKem768>::new(&key).map_err(|_| CryptoError::InvalidInput)?;
    Ok(())
}

/// Encapsulate a fresh shared secret to a peer's published encapsulation key.
/// Returns `(ciphertext, shared_secret)`; the peer recovers the same secret via
/// [`MlKemKeyPair::decapsulate`]. Errors if `peer_public` is not a valid encapsulation key.
pub fn encapsulate(peer_public: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_LEN]>)> {
    let key = Array::try_from(peer_public).map_err(|_| CryptoError::InvalidInput)?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| CryptoError::InvalidInput)?;
    let (ct, ss) = ek.encapsulate();
    let mut secret = Zeroizing::new([0u8; SHARED_LEN]);
    secret.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_is_deterministic() {
        let seed = [9u8; SEED_LEN];
        let a = MlKemKeyPair::from_seed(&seed);
        let b = MlKemKeyPair::from_seed(&seed);
        assert_eq!(a.public_bytes(), b.public_bytes());
        assert_eq!(a.public_bytes().len(), PUBLIC_LEN);
    }

    #[test]
    fn encapsulate_decapsulate_roundtrip() {
        let kp = MlKemKeyPair::from_seed(&[0x5au8; SEED_LEN]);
        let (ct, ss_sender) = encapsulate(&kp.public_bytes()).unwrap();
        assert_eq!(ct.len(), CIPHERTEXT_LEN);
        assert_eq!(ss_sender.len(), SHARED_LEN);
        let ss_receiver = kp.decapsulate(&ct).unwrap();
        assert_eq!(ss_sender.as_slice(), ss_receiver.as_slice());
    }

    #[test]
    fn wrong_length_ciphertext_errs() {
        let kp = MlKemKeyPair::from_seed(&[1u8; SEED_LEN]);
        assert_eq!(kp.decapsulate(&[0u8; 10]), Err(CryptoError::InvalidInput));
    }

    #[test]
    fn bad_public_key_errs() {
        assert_eq!(encapsulate(&[0u8; 10]), Err(CryptoError::InvalidInput));
    }
}
