//! Elliptic-curve Diffie-Hellman over NIST P-256.
//!
//! Mirrors the reference client's WebCrypto ECDH: the shared secret is the 32-byte big-endian X
//! coordinate of the shared point (`deriveBits(256)`), and public keys travel as the 65-byte
//! uncompressed SEC1 point (`0x04 || X || Y`), the raw form the fingerprints hash over.
//!
//! The private scalar lives inside [`EcdhKeyPair`] and never leaves except as a zeroizing backup
//! export ([`EcdhKeyPair::scalar_bytes`]); the shared secret is returned zeroizing too.

use crate::error::{CryptoError, Result};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use zeroize::Zeroizing;

/// Length of the uncompressed SEC1 public point (`0x04 || X || Y`).
pub const PUBLIC_LEN: usize = 65;
/// Length of the private scalar / shared secret.
pub const SCALAR_LEN: usize = 32;

/// A P-256 key pair for ECDH key agreement.
pub struct EcdhKeyPair {
    secret: SecretKey,
    public: PublicKey,
}

impl EcdhKeyPair {
    /// Generate a fresh key pair from operating-system randomness.
    pub fn generate() -> Self {
        loop {
            let mut bytes = Zeroizing::new([0u8; SCALAR_LEN]);
            getrandom::fill(bytes.as_mut_slice()).expect("OS randomness is available");
            if let Ok(pair) = Self::from_scalar(&bytes) {
                return pair;
            }
            // A uniformly random 32-byte value outside [1, n-1] is astronomically rare; retry.
        }
    }

    /// Reconstruct a key pair from a stored 32-byte scalar (the DNA-backup form).
    /// Returns [`CryptoError::InvalidInput`] if the scalar is not a valid P-256 private key.
    pub fn from_scalar(scalar: &[u8; SCALAR_LEN]) -> Result<Self> {
        let secret = SecretKey::from_slice(scalar).map_err(|_| CryptoError::InvalidInput)?;
        let public = secret.public_key();
        Ok(Self { secret, public })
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
        let a = EcdhKeyPair::generate();
        let b = EcdhKeyPair::generate();
        let ab = a.diffie_hellman(&b.public_raw()).unwrap();
        let ba = b.diffie_hellman(&a.public_raw()).unwrap();
        assert_eq!(ab.as_slice(), ba.as_slice());
    }

    #[test]
    fn scalar_reconstruction_is_deterministic() {
        let a = EcdhKeyPair::generate();
        let scalar = a.scalar_bytes();
        let b = EcdhKeyPair::from_scalar(&scalar).unwrap();
        assert_eq!(a.public_raw(), b.public_raw());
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
