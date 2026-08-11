//! Long-term identity: the Ed25519 signing key, the P-256 self-seal key, their fingerprints, and the
//! Shadow Seal.
//!
//! One 32-byte `identitySeed` (half of the DNA backup) reproduces the whole identity. Both keys are
//! derived from it by HKDF under distinct `wisy|v5|` labels, so a single backed-up value is enough to
//! be this person again on a machine that has never seen them. The three fingerprints bind the public
//! keys, and the Shadow Seal turns the identity fingerprint into a human-comparable code that closes
//! first-contact MITM out of band.
//!
//! ⚡⚡ **The identity has no ML-KEM key, and losing one is not losing post-quantum protection.** What
//! a post-quantum half protects is a *wrap* — and since protocol 5 nothing is wrapped to an identity:
//! epoch keys go to **device** keys (D46) and archives to the **Vault** key, both of which are hybrid
//! and stay so. The identity's remaining ECDH key never agrees with a peer at all; it seals this
//! account's own state to itself (the self-index, the channel-name key, the acceptance checkpoint), so
//! there is no ciphertext an adversary can harvest now and open later. ⓘ The v2 identity carried an
//! ML-KEM key that, by the end, **nothing decapsulated with** — it was published, hashed into a
//! fingerprint, and signed over. Removing it removes a 1184-byte public key from every identity record
//! and a fingerprint from every comparison, and takes nothing with it.
//!
//! ⓘ Its history is still worth keeping: that key was re-rooted in v2 because deriving it from the
//! ECDH scalar gave no independent PQ protection at all (`[[crypto_pq_hybrid_not_independent]]`). The
//! same rule now lives where it still bites — device and Vault keys each carry an independent seed.

use crate::framing::transcript;
use crate::info::{identity_ecdh_scalar_info, identity_signing_seed_info};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::{b64_decode, base32_crockford};
use wisy_crypto::error::Result;
use wisy_crypto::hash::sha256_b64;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::sign::Ed25519KeyPair;

/// Suite tag baked into the identity fingerprint, the Shadow Seal source, and the signed record.
pub const CRYPTO_SUITE: &str = "wisy-identity-v2";
/// NSID for the client-signed public crypto-identity record.
///
/// ⚡ The record authority is `network.wisy.alpha` — `network.wisy` is the reversed form of
/// `wisy.network`, the network's own domain, and `alpha` is the release stage the records written
/// today belong to. Both moves were one clean cut with no migration and no dual read: a collection
/// name is an *address*, so renaming it does not make old records unreadable, it makes them
/// unreachable, which is exactly what a break with no data to keep should look like.
///
/// ⚡⚡ **The stage segment is on the records and on nothing else.** `network.wisy.appview.*` — the
/// methods a service answers — does not carry it, because a served method is a live conversation with
/// a running deployment and is versioned by the deployment, whereas a record is bytes somebody stored
/// that outlive every deployment that has ever read them. `beta` and then `v1` follow here; the
/// service authority never moves with them.
///
/// ⚠⚠ **This is not a protocol version boundary.** No NSID appears in a signed transcript or an HKDF
/// label — see [`crate::info`], where the protocol token is `wisy|v5|` and a test asserts it. What a
/// version number buys is a reader able to *refuse by number*, and nothing here needs it: no reader
/// will ever be handed one of the old names again.
pub const CRYPTO_IDENTITY_TYPE: &str = "network.wisy.alpha.engine.identity";
/// Identity record schema version (bumped only on a shape change, not a re-key).
///
/// ⚡ `2` since protocol 5: the record lost its ML-KEM public key and one fingerprint, so a v1 reader
/// meeting one of these would find a field missing rather than a record it can refuse by number.
pub const CRYPTO_IDENTITY_VERSION: u16 = 2;

/// Domain of the transcript the identity fingerprint hashes.
///
/// ⚠⚠ **This replaced a `|`-joined string**, `"{did}|{signing}|{ecdh}|{suite}"` — the exact
/// construction D39.1 abolished everywhere else and the last one left in the protocol. It was never
/// ambiguous in practice (a DID contains no `|`), which is precisely the argument that kept it: the
/// rule held *by being remembered*, on every implementation, forever. Framing discharges it.
use crate::info::identity_fingerprint_domain;

/// The three identity fingerprints; `identity` is the Shadow Seal source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprints {
    /// Base64 SHA-256 of the raw self-seal ECDH public point.
    pub ecdh: String,
    /// Base64 SHA-256 of the Ed25519 signing public key.
    pub signing: String,
    /// Base64 SHA-256 of the canonical transcript binding both keys, the DID, the suite and the
    /// schema version.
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

/// A full identity: the Ed25519 signing key and the P-256 self-seal key.
pub struct Identity {
    ecdh: EcdhKeyPair,
    signing: Ed25519KeyPair,
}

impl Identity {
    /// Derive the identity from the DNA's 32-byte `identitySeed`.
    ///
    /// ⓘ **There is no longer an input this can refuse.** v2 took a stored P-256 *scalar*, which a
    /// caller could hand it out of range; a seed is 32 bytes of anything and the scalar is drawn from it
    /// by rejection sampling. What is left in the `Result` is the *search* failing rather than the
    /// argument being wrong — [`wisy_crypto::error::CryptoError::DerivationExhausted`], at roughly
    /// 2⁻²⁰⁴⁸. It is carried rather than asserted away because the alternative is a panic on the path
    /// that restores an account from its backup.
    pub fn from_seed(identity_seed: &[u8; 32]) -> Result<Self> {
        let ecdh = EcdhKeyPair::derive_from_seed(identity_seed, identity_ecdh_scalar_info)?;
        let sign_seed = hkdf_sha256(identity_seed, &[], &identity_signing_seed_info(), 32);
        Ok(Self {
            ecdh,
            signing: Ed25519KeyPair::from_seed(seed32(&sign_seed)),
        })
    }

    /// The 65-byte uncompressed SEC1 self-seal ECDH public point.
    pub fn ecdh_public_raw(&self) -> [u8; 65] {
        self.ecdh.public_raw()
    }

    /// The 32-byte Ed25519 signing public key.
    pub fn signing_public(&self) -> [u8; 32] {
        self.signing.public_bytes()
    }

    /// Borrow the self-seal keypair (for sealing this account's own state to itself).
    pub fn ecdh(&self) -> &EcdhKeyPair {
        &self.ecdh
    }

    /// Borrow the Ed25519 keypair (for bundle signing).
    pub fn signing(&self) -> &Ed25519KeyPair {
        &self.signing
    }

    /// The three fingerprints for this identity under `did`.
    pub fn fingerprints(&self, did: &str) -> Fingerprints {
        fingerprints_from_public(did, &self.ecdh_public_raw(), &self.signing_public())
    }

    /// This identity's Shadow Seal under `did`.
    pub fn shadow_seal(&self, did: &str) -> ShadowSeal {
        // The identity fingerprint is always valid Base64 we just produced, so this never errs.
        shadow_seal(&self.fingerprints(did).identity, did)
            .expect("self fingerprint is valid base64")
    }
}

/// The canonical bytes the identity fingerprint hashes.
///
/// ⚡ **The public keys go in raw, not as their own fingerprints.** The v2 source hashed the *strings*
/// `ecdh` and `mlkem` — a hash of hashes, which binds nothing a hash of the keys does not and gives
/// two implementations one more encoding to disagree about. ⚠⚠ The **version** is in here too: a v3
/// identity that reuses these two keys must not be able to produce a v2 identity's fingerprint, and
/// therefore not its Shadow Seal either.
pub fn identity_fingerprint_transcript(
    did: &str,
    ecdh_public: &[u8],
    signing_public: &[u8; 32],
) -> Vec<u8> {
    transcript(identity_fingerprint_domain())
        .text(did)
        .text(CRYPTO_SUITE)
        .u64(CRYPTO_IDENTITY_VERSION as u64)
        .field(ecdh_public)
        .field(signing_public)
        .into_bytes()
}

/// The fingerprint of an Ed25519 signing public key: [`Fingerprints::signing`], on its own.
///
/// ⚡⚡ **One construction, because there is one value.** An admission capability names the key that
/// signed it by this ([`crate::capability::AdmitCapability::issuer_signing_fp`]), and the party
/// checking it derives the same thing from a verified identity record — two places, and a formula
/// written twice is a formula one of them can change. ⓘ It takes no DID and no second key, which is the
/// whole property the field rests on: a member who adds a device publishes a new identity record and
/// the same fingerprint.
pub fn signing_fingerprint(signing_public: &[u8; 32]) -> String {
    sha256_b64(signing_public)
}

/// Compute the three fingerprints from PUBLIC keys alone (no private material). A verifier uses this to
/// check that a public identity record's claimed fingerprints actually match its keys, and to source a
/// Shadow Seal from a peer's published keys. Identical formula to [`Identity::fingerprints`].
pub fn fingerprints_from_public(
    did: &str,
    ecdh_public: &[u8],
    signing_public: &[u8; 32],
) -> Fingerprints {
    Fingerprints {
        ecdh: sha256_b64(ecdh_public),
        signing: signing_fingerprint(signing_public),
        identity: sha256_b64(&identity_fingerprint_transcript(
            did,
            ecdh_public,
            signing_public,
        )),
    }
}

/// Compute the Shadow Seal from an identity-fingerprint (Base64) and a DID.
/// Errors only if `identity_fp_b64` is not valid Base64.
///
/// ⓘ The QR prefix is `v2` because the fingerprint under it is a different value for the same person:
/// a code scanned from one version and compared against the other must fail to match, and must say so
/// as a version mismatch rather than as *this is not the person you think*.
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
        qr: format!("shadowseal:v2:{did}:{identity_fp_b64}"),
    })
}

fn seed32(bytes: &[u8]) -> &[u8; 32] {
    bytes.try_into().expect("HKDF produced 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wisy_crypto::encoding::b64;

    fn seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        s
    }

    fn identity() -> Identity {
        Identity::from_seed(&seed()).unwrap()
    }

    #[test]
    fn derivation_is_deterministic() {
        let a = identity();
        let b = identity();
        assert_eq!(a.fingerprints("did:plc:x"), b.fingerprints("did:plc:x"));
    }

    #[test]
    fn one_seed_is_two_independent_keys() {
        // ⓘ Both halves move together with the seed and neither is a function of the other: the
        // signing key is HKDF of the seed, the self-seal scalar is a differently-labelled HKDF of it.
        let a = identity();
        let b = Identity::from_seed(&[9u8; 32]).unwrap();
        assert_ne!(a.signing_public(), b.signing_public());
        assert_ne!(a.ecdh_public_raw(), b.ecdh_public_raw());
        assert_ne!(
            a.signing_public().as_slice(),
            &a.ecdh_public_raw()[1..33],
            "the two halves are not the same bytes"
        );
    }

    #[test]
    fn identity_fp_binds_did_and_keys() {
        let id = identity();
        let fp_x = id.fingerprints("did:plc:x");
        let fp_y = id.fingerprints("did:plc:y");
        assert_ne!(fp_x.identity, fp_y.identity); // DID is bound
        assert_eq!(fp_x.ecdh, fp_y.ecdh); // key fingerprints are DID-independent
    }

    #[test]
    fn the_fingerprint_source_is_a_canonical_transcript() {
        // ⚠⚠ Spelled out to the byte, because this is the value a Shadow Seal is compared on. Under
        // the retired `|`-joined form these bytes were a rendered string; here they are framed fields,
        // so no segment can reach into its neighbour and no implementation can join them differently.
        let id = identity();
        let ecdh = id.ecdh_public_raw();
        let signing = id.signing_public();
        let f = |b: &[u8]| {
            let mut out = (b.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(b);
            out
        };
        let want: Vec<u8> = [
            f(identity_fingerprint_domain().as_bytes()),
            f(b"did:plc:x"),
            f(CRYPTO_SUITE.as_bytes()),
            2u64.to_le_bytes().to_vec(),
            f(&ecdh),
            f(&signing),
        ]
        .concat();
        assert_eq!(
            identity_fingerprint_transcript("did:plc:x", &ecdh, &signing),
            want
        );
        assert_eq!(id.fingerprints("did:plc:x").identity, sha256_b64(&want));
    }

    #[test]
    fn a_did_can_no_longer_reach_across_into_the_suite() {
        // ⓘ What framing bought, stated as the attack it retires: under `did|signing|ecdh|mlkem|suite`
        // a DID containing `|` moved every boundary after it. Nothing refuses such a DID here; it
        // simply produces its own fingerprint.
        let id = identity();
        let ecdh = id.ecdh_public_raw();
        let signing = id.signing_public();
        assert_ne!(
            fingerprints_from_public("did:plc:x", &ecdh, &signing).identity,
            fingerprints_from_public("did:plc:x|extra", &ecdh, &signing).identity
        );
    }

    #[test]
    fn public_only_fingerprints_match_the_identity() {
        let id = identity();
        let from_keys =
            fingerprints_from_public("did:plc:x", &id.ecdh_public_raw(), &id.signing_public());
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
        assert_eq!(seal.qr, format!("shadowseal:v2:did:plc:x:{fp}"));
    }
}
