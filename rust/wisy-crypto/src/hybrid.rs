//! One stored seed, two agreement keys.
//!
//! Two places in the protocol keep a single 32-byte secret and need both halves of the hybrid from
//! it: a **device** key (which is stored because it must not be derivable from the DNA) and the
//! **vault** key (which is derived from the DNA's `vaultSeed`). The construction is the same in both
//! and the labels are not, which is exactly what a shared derivation with caller-supplied labels says.
//!
//! ⚡ It lives here rather than in either caller because the awkward part is a **P-256 fact**, not a
//! protocol one: a uniform 32-byte draw is not always a valid scalar, so a rejected candidate has to
//! be re-derived — and the retry counter goes **into the label** so the retry is deterministic rather
//! than a second, unrecorded source of randomness. ⓘ It also keeps the two callers from importing each
//! other: they are separate security boundaries, and a shared *primitive* is not a shared boundary.

use crate::ecdh::EcdhKeyPair;
use crate::kdf::hkdf_sha256;
use crate::mlkem::{MlKemKeyPair, SEED_LEN as MLKEM_SEED_LEN};

/// Length of the seed both key pairs are reproduced from.
pub const SEED_LEN: usize = 32;

/// Derive a P-256 agreement key and an ML-KEM-768 key pair from one seed.
///
/// `mlkem_info` and `ecdh_info` are the domain labels of the calling purpose — they are what makes a
/// device key and a vault key different keys from the same shape. `ecdh_info` takes the rejection
/// counter, which starts at zero and is almost always the only value it sees.
pub fn hybrid_from_seed(
    seed: &[u8; SEED_LEN],
    mlkem_info: &[u8],
    ecdh_info: impl Fn(u32) -> Vec<u8>,
) -> (EcdhKeyPair, MlKemKeyPair) {
    let mlkem_seed = hkdf_sha256(seed, &[], mlkem_info, MLKEM_SEED_LEN);
    let mut counter: u32 = 0;
    let ecdh = loop {
        let candidate = hkdf_sha256(seed, &[], &ecdh_info(counter), SEED_LEN);
        let scalar: &[u8; SEED_LEN] = candidate
            .as_slice()
            .try_into()
            .expect("HKDF produced 32 bytes");
        if let Ok(pair) = EcdhKeyPair::from_scalar(scalar) {
            break pair;
        }
        counter = counter.wrapping_add(1);
    };
    let mlkem = MlKemKeyPair::from_seed(
        mlkem_seed
            .as_slice()
            .try_into()
            .expect("HKDF produced 64 bytes"),
    );
    (ecdh, mlkem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(purpose: &str) -> (Vec<u8>, impl Fn(u32) -> Vec<u8> + '_) {
        (
            format!("test|{purpose}|mlkem").into_bytes(),
            move |c: u32| format!("test|{purpose}|ecdh|{c}").into_bytes(),
        )
    }

    #[test]
    fn one_seed_reproduces_the_same_two_keys() {
        let seed = [3u8; SEED_LEN];
        let (m, e) = labels("a");
        let (ecdh1, kem1) = hybrid_from_seed(&seed, &m, &e);
        let (ecdh2, kem2) = hybrid_from_seed(&seed, &m, &e);
        assert_eq!(ecdh1.public_raw(), ecdh2.public_raw());
        assert_eq!(kem1.public_bytes(), kem2.public_bytes());
    }

    #[test]
    fn the_labels_are_what_make_two_purposes_two_keys() {
        // ⚡ The property the two callers rest on: the same stored seed under different labels is not
        // the same key, so a vault key can never be reached from a device key's derivation or back.
        let seed = [4u8; SEED_LEN];
        let (m_a, e_a) = labels("a");
        let (m_b, e_b) = labels("b");
        let (ecdh_a, kem_a) = hybrid_from_seed(&seed, &m_a, &e_a);
        let (ecdh_b, kem_b) = hybrid_from_seed(&seed, &m_b, &e_b);
        assert_ne!(ecdh_a.public_raw(), ecdh_b.public_raw());
        assert_ne!(kem_a.public_bytes(), kem_b.public_bytes());
    }

    #[test]
    fn a_different_seed_is_a_different_pair() {
        let (m, e) = labels("a");
        let (ecdh1, kem1) = hybrid_from_seed(&[5u8; SEED_LEN], &m, &e);
        let (ecdh2, kem2) = hybrid_from_seed(&[6u8; SEED_LEN], &m, &e);
        assert_ne!(ecdh1.public_raw(), ecdh2.public_raw());
        assert_ne!(kem1.public_bytes(), kem2.public_bytes());
    }
}
