//! Long-term identity: the ECDH / ML-KEM / Ed25519 keypairs, their fingerprints, and the Shadow Seal.
//!
//! One 32-byte ECDH scalar (the DNA backup) seeds the whole identity. The ML-KEM and Ed25519 keys
//! are derived from it by HKDF with distinct domain labels, so a single backed-up value reproduces
//! every key. The four fingerprints bind the public keys, and the Shadow Seal turns the identity
//! fingerprint into a human-comparable code that closes first-contact MITM out of band.
//!
//! Ported from `deriveAuxSecrets` / `installAuxSecrets` / `computeIdentityFingerprints` /
//! `computeShadowSeal` in the reference client.
//!
//! **PQ independence (v2).** [`Identity::from_scalar`] derives the ML-KEM seed from the ECDH scalar
//! (legacy v1 — a quantum adversary who recovers the scalar recovers the ML-KEM secret too).
//! [`Identity::from_scalar_with_pq_root`] derives it from an independent root seed instead, restoring
//! independent post-quantum protection. See `[[crypto_pq_hybrid_not_independent]]`.

use crate::info::{mlkem_independent_seed_info, mlkem_seed_info_v1, signing_seed_info};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::{b64, b64_decode, base32_crockford};
use wisy_crypto::error::Result;
use wisy_crypto::hash::sha256_b64;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::mlkem::MlKemKeyPair;
use wisy_crypto::sign::Ed25519KeyPair;

/// Hybrid suite tag baked into the identity fingerprint and Shadow Seal source.
/// Provisional `shadowcaster` brand token — see [`crate::info`].
pub const CRYPTO_SUITE: &str = "shadowcaster-hybrid-v1";
/// NSID for the client-signed public crypto-identity record. Provisional namespace — see plan.
pub const CRYPTO_IDENTITY_TYPE: &str = "ge.shadowcaster.engine.identity";
/// Identity record schema version (bumped only on a shape change, not a re-key).
pub const CRYPTO_IDENTITY_VERSION: u16 = 1;

/// The four identity fingerprints; `identity` is the Shadow Seal source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprints {
    /// Base64 SHA-256 of the raw ECDH public point.
    pub ecdh: String,
    /// Base64 SHA-256 of the ML-KEM public key.
    pub mlkem: String,
    /// Base64 SHA-256 of the Ed25519 signing public key.
    pub signing: String,
    /// Base64 SHA-256 binding all keys + the DID + the suite.
    pub identity: String,
}

/// A human-verifiable identity fingerprint: a readable code and a QR payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowSeal {
    /// Grouped Crockford-Base32 code (out-of-band comparison).
    pub code: String,
    /// QR payload string.
    pub qr: String,
}

/// A full identity: the ECDH agreement key plus the derived ML-KEM and Ed25519 keys.
pub struct Identity {
    ecdh: EcdhKeyPair,
    mlkem: MlKemKeyPair,
    signing: Ed25519KeyPair,
}

impl Identity {
    /// Derive the identity from the 32-byte ECDH scalar (v1: ML-KEM seed keyed on the scalar).
    /// Errors if the scalar is not a valid P-256 private key.
    pub fn from_scalar(scalar: &[u8; 32]) -> Result<Self> {
        let ecdh = EcdhKeyPair::from_scalar(scalar)?;
        let mlkem_seed = hkdf_sha256(scalar, &[], &mlkem_seed_info_v1(), 64);
        let sign_seed = hkdf_sha256(scalar, &[], &signing_seed_info(), 32);
        Ok(Self {
            ecdh,
            mlkem: MlKemKeyPair::from_seed(seed64(&mlkem_seed)),
            signing: Ed25519KeyPair::from_seed(seed32(&sign_seed)),
        })
    }

    /// Derive the identity with an INDEPENDENT ML-KEM root seed (v2 HNDL fix). The ECDH and Ed25519
    /// keys are unchanged; only the ML-KEM seed comes from `pq_root` instead of the ECDH scalar.
    pub fn from_scalar_with_pq_root(scalar: &[u8; 32], pq_root: &[u8]) -> Result<Self> {
        let ecdh = EcdhKeyPair::from_scalar(scalar)?;
        let mlkem_seed = hkdf_sha256(pq_root, &[], &mlkem_independent_seed_info(), 64);
        let sign_seed = hkdf_sha256(scalar, &[], &signing_seed_info(), 32);
        Ok(Self {
            ecdh,
            mlkem: MlKemKeyPair::from_seed(seed64(&mlkem_seed)),
            signing: Ed25519KeyPair::from_seed(seed32(&sign_seed)),
        })
    }

    /// The 65-byte uncompressed SEC1 ECDH public point.
    pub fn ecdh_public_raw(&self) -> [u8; 65] {
        self.ecdh.public_raw()
    }

    /// The ML-KEM-768 public key bytes.
    pub fn mlkem_public(&self) -> Vec<u8> {
        self.mlkem.public_bytes()
    }

    /// The 32-byte Ed25519 signing public key.
    pub fn signing_public(&self) -> [u8; 32] {
        self.signing.public_bytes()
    }

    /// Borrow the ECDH keypair (for epoch key agreement).
    pub fn ecdh(&self) -> &EcdhKeyPair {
        &self.ecdh
    }

    /// Borrow the ML-KEM keypair (for epoch key decapsulation).
    pub fn mlkem(&self) -> &MlKemKeyPair {
        &self.mlkem
    }

    /// Borrow the Ed25519 keypair (for bundle signing).
    pub fn signing(&self) -> &Ed25519KeyPair {
        &self.signing
    }

    /// The four fingerprints for this identity under `did`.
    pub fn fingerprints(&self, did: &str) -> Fingerprints {
        fingerprints_from_public(
            did,
            &self.ecdh_public_raw(),
            &self.mlkem_public(),
            &self.signing_public(),
        )
    }

    /// This identity's Shadow Seal under `did`.
    pub fn shadow_seal(&self, did: &str) -> ShadowSeal {
        // The identity fingerprint is always valid Base64 we just produced, so this never errs.
        shadow_seal(&self.fingerprints(did).identity, did)
            .expect("self fingerprint is valid base64")
    }
}

/// Compute the four fingerprints from PUBLIC keys alone (no private material). A verifier uses this to
/// check that a public identity record's claimed fingerprints actually match its keys, and to source a
/// Shadow Seal from a peer's published keys. Identical formula to [`Identity::fingerprints`].
pub fn fingerprints_from_public(
    did: &str,
    ecdh_public: &[u8],
    mlkem_public: &[u8],
    signing_public: &[u8; 32],
) -> Fingerprints {
    let ecdh = sha256_b64(ecdh_public);
    let mlkem = sha256_b64(mlkem_public);
    let signing = sha256_b64(signing_public);
    let signing_b64 = b64(signing_public);
    let identity_source = format!("{did}|{signing_b64}|{ecdh}|{mlkem}|{CRYPTO_SUITE}");
    let identity = sha256_b64(identity_source.as_bytes());
    Fingerprints {
        ecdh,
        mlkem,
        signing,
        identity,
    }
}

/// Compute the Shadow Seal from an identity-fingerprint (Base64) and a DID.
/// Errors only if `identity_fp_b64` is not valid Base64.
pub fn shadow_seal(identity_fp_b64: &str, did: &str) -> Result<ShadowSeal> {
    let bytes = b64_decode(identity_fp_b64)?;
    let b32 = base32_crockford(&bytes);
    let truncated = &b32[..b32.len().min(48)];
    let code = truncated
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("Crockford Base32 is ASCII"))
        .collect::<Vec<_>>()
        .join("-");
    Ok(ShadowSeal {
        code,
        qr: format!("shadowseal:v1:{did}:{identity_fp_b64}"),
    })
}

fn seed64(bytes: &[u8]) -> &[u8; 64] {
    bytes.try_into().expect("HKDF produced 64 bytes")
}

fn seed32(bytes: &[u8]) -> &[u8; 32] {
    bytes.try_into().expect("HKDF produced 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wisy_crypto::encoding::b64;

    fn scalar() -> [u8; 32] {
        // A valid, reproducible P-256 scalar (well within [1, n-1]).
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        s
    }

    #[test]
    fn derivation_is_deterministic() {
        let a = Identity::from_scalar(&scalar()).unwrap();
        let b = Identity::from_scalar(&scalar()).unwrap();
        assert_eq!(a.fingerprints("did:plc:x"), b.fingerprints("did:plc:x"));
        assert_eq!(a.mlkem_public().len(), 1184);
    }

    #[test]
    fn identity_fp_binds_did_and_keys() {
        let id = Identity::from_scalar(&scalar()).unwrap();
        let fp_x = id.fingerprints("did:plc:x");
        let fp_y = id.fingerprints("did:plc:y");
        assert_ne!(fp_x.identity, fp_y.identity); // DID is bound
        assert_eq!(fp_x.ecdh, fp_y.ecdh); // key fingerprints are DID-independent
    }

    #[test]
    fn independent_pq_changes_only_mlkem() {
        let v1 = Identity::from_scalar(&scalar()).unwrap();
        let v2 = Identity::from_scalar_with_pq_root(&scalar(), b"independent-root-seed").unwrap();
        let f1 = v1.fingerprints("did:plc:x");
        let f2 = v2.fingerprints("did:plc:x");
        assert_eq!(f1.ecdh, f2.ecdh);
        assert_eq!(f1.signing, f2.signing);
        assert_ne!(f1.mlkem, f2.mlkem);
    }

    #[test]
    fn public_only_fingerprints_match_the_identity() {
        let id = Identity::from_scalar(&scalar()).unwrap();
        let from_keys = fingerprints_from_public(
            "did:plc:x",
            &id.ecdh_public_raw(),
            &id.mlkem_public(),
            &id.signing_public(),
        );
        assert_eq!(from_keys, id.fingerprints("did:plc:x"));
    }

    #[test]
    fn shadow_seal_all_zero_fingerprint() {
        // 32 zero bytes -> Crockford Base32 all '0' -> 48-char slice -> twelve "0000" groups.
        let fp = b64(&[0u8; 32]);
        let seal = shadow_seal(&fp, "did:plc:x").unwrap();
        assert_eq!(
            seal.code,
            "0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000"
        );
        assert_eq!(seal.qr, format!("shadowseal:v1:did:plc:x:{fp}"));
    }
}
