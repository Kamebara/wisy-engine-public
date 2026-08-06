//! Elliptic-curve Diffie-Hellman over NIST P-256.
//!
//! Mirrors the reference client's WebCrypto ECDH: the shared secret is the 32-byte big-endian X
//! coordinate of the shared point (`deriveBits(256)`), and public keys travel as the 65-byte
//! uncompressed SEC1 point (`0x04 || X || Y`), the raw form the fingerprints hash over.
//!
//! The private scalar lives inside [`EcdhKeyPair`] and never leaves except as a zeroizing backup
//! export ([`EcdhKeyPair::scalar_bytes`]); the shared secret is returned zeroizing too.
//!
//! ## Deriving a scalar from a seed
//!
//! Three keys in the protocol are reproduced from a stored or backed-up 32-byte seed rather than
//! generated: the identity's self-seal key, a device key, and the Vault key. All three go through
//! [`EcdhKeyPair::derive_from_seed`], because the awkward part is a **P-256 fact** and not a protocol
//! one: a uniform 32-byte draw is not always a valid scalar, so a rejected draw has to be re-derived.
//!
//! ⚡⚡ **The retry is a new derivation, never a repair of the old one.** The counter goes *into the
//! HKDF label*, so a rejected draw is followed by an independent, deterministic next draw that every
//! implementation reproduces. The alternative — reducing the draw modulo the group order — would be
//! the same one line on five bindings and is not done anywhere here: it biases the scalar towards the
//! low end of the range and, worse, it turns *no valid answer* into *an answer*, which is the one
//! outcome a rejection sampler exists to keep impossible.

use crate::error::{CryptoError, Result};
use crate::kdf::hkdf_sha256;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use zeroize::Zeroizing;

/// Length of the uncompressed SEC1 public point (`0x04 || X || Y`).
pub const PUBLIC_LEN: usize = 65;
/// Length of the private scalar / shared secret.
pub const SCALAR_LEN: usize = 32;

/// How many counter values a seed-derived scalar is searched over before the search is a fault.
///
/// ⚠⚠ **A bound, not a wrap.** The search used to increment with `wrapping_add`, which is not a
/// larger budget than this one — it is *no* budget: on the counter rolling over it re-derives the draw
/// it already rejected, forever, with no output and no error. ⓘ Nothing reaches that: a single draw is
/// rejected with probability under 2⁻³², so all 64 failing is about 2⁻²⁰⁴⁸, and the value of stating it
/// is that the impossible case has a name — [`CryptoError::DerivationExhausted`] — instead of a hang.
const MAX_SCALAR_DRAWS: u32 = 64;

/// A P-256 key pair for ECDH key agreement.
pub struct EcdhKeyPair {
    secret: SecretKey,
    public: PublicKey,
}

impl EcdhKeyPair {
    /// Generate a fresh key pair from operating-system randomness.
    ///
    /// ⚠ Fallible for one reason only: the platform may have no randomness to give
    /// ([`CryptoError::RandomnessUnavailable`]). The rejection retry below cannot fail — a uniformly
    /// random 32-byte value outside `[1, n-1]` is astronomically rare, and unlike the seed-derived
    /// search there is no counter to run out of, because each retry is a fresh draw.
    pub fn generate() -> Result<Self> {
        loop {
            let mut bytes = Zeroizing::new([0u8; SCALAR_LEN]);
            crate::random::fill(bytes.as_mut_slice())?;
            if let Ok(pair) = Self::from_scalar(&bytes) {
                return Ok(pair);
            }
        }
    }

    /// Reconstruct a key pair from a stored 32-byte scalar (the DNA-backup form).
    /// Returns [`CryptoError::InvalidInput`] if the scalar is not a valid P-256 private key.
    ///
    /// ⚡ This is where *valid* is decided, for every path in the crate: `SecretKey::from_slice`
    /// accepts only `[1, n-1]`, so zero and any value at or above the group order are refused here
    /// rather than folded into range by a caller.
    pub fn from_scalar(scalar: &[u8; SCALAR_LEN]) -> Result<Self> {
        let secret = SecretKey::from_slice(scalar).map_err(|_| CryptoError::InvalidInput)?;
        let public = secret.public_key();
        Ok(Self { secret, public })
    }

    /// Derive a key pair deterministically from a 32-byte seed, by HKDF under a counter-bearing label.
    ///
    /// `info` is the calling purpose's label, taking the rejection counter — it is what makes the
    /// identity's self-seal key, a device key and the Vault key three different keys from the same
    /// construction. The counter is almost always `0`; see the module header for why a rejected draw
    /// is re-derived under `counter + 1` rather than reduced into range.
    /// Returns [`CryptoError::DerivationExhausted`] if no draw in the bounded search is a scalar.
    pub fn derive_from_seed(
        seed: &[u8; SCALAR_LEN],
        info: impl Fn(u32) -> Vec<u8>,
    ) -> Result<Self> {
        Self::from_candidates(|counter| {
            let okm = hkdf_sha256(seed, &[], &info(counter), SCALAR_LEN);
            let mut draw = Zeroizing::new([0u8; SCALAR_LEN]);
            draw.copy_from_slice(&okm);
            draw
        })
    }

    /// The rejection sampler itself, over a caller-supplied source of candidate scalars.
    ///
    /// ⚡ **Crate-private, and it stays that way.** Splitting the loop from its HKDF source is what
    /// makes the rejection path reachable from a test at all — a real seed produces a valid scalar on
    /// the first draw with probability `1 - 2⁻³²`, so a test that only ever derives from seeds would
    /// pass just as happily with the loop deleted. ⓘ It is not a pluggable KDF: the only caller outside
    /// tests is [`Self::derive_from_seed`].
    ///
    /// ⚠⚠ **Exhaustion is an error and not a `panic!`.** It used to abort, on the argument that no
    /// outside input reaches here — which is not true of the *label*: `derive_from_seed` is public and
    /// takes a caller-supplied `info` closure, so a caller can pick the one thing the search depends on.
    /// A public derivation whose worst case is killing the process is a boundary a host cannot defend,
    /// and in a WASM binding it takes the page's whole engine down rather than failing one call.
    pub(crate) fn from_candidates(
        mut candidate: impl FnMut(u32) -> Zeroizing<[u8; SCALAR_LEN]>,
    ) -> Result<Self> {
        for counter in 0..MAX_SCALAR_DRAWS {
            let draw = candidate(counter);
            if let Ok(pair) = Self::from_scalar(&draw) {
                return Ok(pair);
            }
            // ⓘ `draw` is dropped — and therefore zeroized — at the end of this iteration, so a
            // rejected candidate is not left in memory while the next one is derived.
        }
        Err(CryptoError::DerivationExhausted)
    }

    /// The uncompressed SEC1 public point (`0x04 || X || Y`), 65 bytes.
    pub fn public_raw(&self) -> [u8; PUBLIC_LEN] {
        let point = self.public.to_sec1_point(false);
        point
            .as_bytes()
            .try_into()
            .expect("uncompressed P-256 point is 65 bytes")
    }

    /// Export the raw private scalar for backup (zeroizing). Handle with care — this is the identity.
    pub fn scalar_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
        let mut out = Zeroizing::new([0u8; SCALAR_LEN]);
        out.copy_from_slice(&self.secret.to_bytes());
        out
    }

    /// Whether `bytes` is a public point this key can actually agree with.
    ///
    /// ⚡ **Length is not validity.** A 65-byte string beginning `0x04` can still name a point that is
    /// not on the curve, and the difference only surfaces at the moment somebody tries to agree with
    /// it. That is far too late anywhere the agreement is *obligatory* — a published key nobody can
    /// wrap to stops whoever is obliged to wrap, rather than costing its own owner anything.
    pub fn validate_public(bytes: &[u8]) -> Result<()> {
        if bytes.len() != PUBLIC_LEN {
            return Err(CryptoError::InvalidInput);
        }
        PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidInput)?;
        Ok(())
    }

    /// ECDH against a peer's uncompressed SEC1 public point. Returns the 32-byte shared X coordinate,
    /// identical on both sides. Errors if `peer_public` is not a valid point.
    pub fn diffie_hellman(&self, peer_public: &[u8]) -> Result<Zeroizing<[u8; SCALAR_LEN]>> {
        let peer =
            PublicKey::from_sec1_bytes(peer_public).map_err(|_| CryptoError::InvalidInput)?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let mut out = Zeroizing::new([0u8; SCALAR_LEN]);
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ecdh_is_symmetric() {
        let a = EcdhKeyPair::generate().unwrap();
        let b = EcdhKeyPair::generate().unwrap();
        let ab = a.diffie_hellman(&b.public_raw()).unwrap();
        let ba = b.diffie_hellman(&a.public_raw()).unwrap();
        assert_eq!(ab.as_slice(), ba.as_slice());
    }

    #[test]
    fn scalar_reconstruction_is_deterministic() {
        let a = EcdhKeyPair::generate().unwrap();
        let scalar = a.scalar_bytes();
        let b = EcdhKeyPair::from_scalar(&scalar).unwrap();
        assert_eq!(a.public_raw(), b.public_raw());
    }

    /// The P-256 group order `n`. The first value that is *not* a scalar.
    const ORDER: [u8; SCALAR_LEN] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    #[test]
    fn zero_and_out_of_range_are_not_scalars() {
        // ⚡ The two ends the sampler exists for. A modulo reduction would map every one of these to a
        // key instead — including zero, which reduces to zero and would then be *used*.
        assert!(EcdhKeyPair::from_scalar(&[0u8; SCALAR_LEN]).is_err());
        assert!(EcdhKeyPair::from_scalar(&ORDER).is_err());
        assert!(EcdhKeyPair::from_scalar(&[0xffu8; SCALAR_LEN]).is_err());

        let mut below = ORDER;
        below[SCALAR_LEN - 1] -= 1;
        assert!(EcdhKeyPair::from_scalar(&below).is_ok(), "n-1 is a scalar");
    }

    #[test]
    fn a_rejected_draw_is_refused_and_the_next_counter_is_taken() {
        // ⚠⚠ The test the loop is actually held up by. A seed-derived draw is valid with probability
        // `1 - 2⁻³²`, so every ordinary vector — random or pinned — is answered at counter 0, and
        // deleting the loop entirely would not disturb one of them. Here counter 0 is out of range and
        // counter 1 is a scalar, so the rejection path is the only path to an answer.
        let valid = [0x11u8; SCALAR_LEN];
        let pair = EcdhKeyPair::from_candidates(|counter| {
            Zeroizing::new(match counter {
                0 => [0xffu8; SCALAR_LEN],
                1 => valid,
                _ => panic!("the search ran past the first valid draw"),
            })
        })
        .unwrap();
        assert_eq!(
            pair.public_raw(),
            EcdhKeyPair::from_scalar(&valid).unwrap().public_raw()
        );
    }

    #[test]
    fn the_search_is_bounded_and_ends_in_an_error_rather_than_an_abort() {
        // ⚠⚠ Two failures in one test, because they are one story. `wrapping_add` never left the loop
        // at all — the counter is asserted to advance by exactly one, so a repeated or skipped value
        // fails here. And what leaving it produces is a **value**: a `panic!` in a public derivation
        // path is a fault the caller cannot catch, and in a WASM binding it takes the whole engine down.
        let mut expected = 0u32;
        let out = EcdhKeyPair::from_candidates(|counter| {
            assert_eq!(counter, expected, "the search did not advance by one");
            expected += 1;
            Zeroizing::new([0u8; SCALAR_LEN])
        });
        assert_eq!(out.err(), Some(CryptoError::DerivationExhausted));
        assert_eq!(expected, MAX_SCALAR_DRAWS, "the whole budget was spent");
    }

    #[test]
    fn a_caller_supplied_label_cannot_take_the_process_down_with_it() {
        // ⚡ Why this is an error and not a fault: `derive_from_seed` is public and the label closure is
        // the caller's. Nothing in the protocol passes a bad one — and *nothing in the protocol* is not
        // the boundary this function has. Held to a `Result` so a host can answer for it.
        let seed = [1u8; SCALAR_LEN];
        assert!(EcdhKeyPair::derive_from_seed(&seed, |c| format!("x|{c}").into_bytes()).is_ok());
    }

    #[test]
    fn a_seed_derives_one_key_per_label() {
        // ⓘ The property the three callers rest on: one stored seed under two labels is two keys, so a
        // Vault key can never be reached from a device key's derivation or back.
        let seed = [7u8; SCALAR_LEN];
        let a = |c: u32| format!("test|a|{c}").into_bytes();
        let b = |c: u32| format!("test|b|{c}").into_bytes();
        assert_eq!(
            EcdhKeyPair::derive_from_seed(&seed, a)
                .unwrap()
                .public_raw(),
            EcdhKeyPair::derive_from_seed(&seed, a)
                .unwrap()
                .public_raw()
        );
        assert_ne!(
            EcdhKeyPair::derive_from_seed(&seed, a)
                .unwrap()
                .public_raw(),
            EcdhKeyPair::derive_from_seed(&seed, b)
                .unwrap()
                .public_raw()
        );
        assert_ne!(
            EcdhKeyPair::derive_from_seed(&seed, a)
                .unwrap()
                .public_raw(),
            EcdhKeyPair::derive_from_seed(&[8u8; SCALAR_LEN], a)
                .unwrap()
                .public_raw()
        );
    }

    #[test]
    fn nist_cavp_p256_shared_secret() {
        // NIST CAVP KAS ECC CDH, P-256 sample.
        let d = hex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
        let qx = "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287";
        let qy = "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac";
        let expected = hex("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b");

        let pair = EcdhKeyPair::from_scalar(d.as_slice().try_into().unwrap()).unwrap();
        let mut peer = vec![0x04u8];
        peer.extend_from_slice(&hex(qx));
        peer.extend_from_slice(&hex(qy));
        let shared = pair.diffie_hellman(&peer).unwrap();
        assert_eq!(shared.as_slice(), expected.as_slice());
    }
}
