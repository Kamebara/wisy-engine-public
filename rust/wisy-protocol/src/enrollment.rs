//! Enrolling a second device: the ceremony that adds a machine without adding an identity.
//!
//! ⚡⚡ **This is not the transfer, and the difference is the whole of it.** A transfer
//! ([`crate::founding`], [`crate::wire::identity_rotation_transcript`]) *moves* an account: a new key
//! becomes the identity, the old one stops being able to act, and every Space it founded needs a
//! signed transition to follow. An enrollment moves nothing. The identity key is not rotated, so no
//! Space changes hands, no `identitySeq` gap opens, nobody's anchor advances, and **both machines stay
//! able to act**. What is added is one more device key package in a list that already holds several.
//!
//! ⚠⚠ **Nothing in this module changes a published record's shape.** The two artefacts that cross —
//! a claim and a grant — are *ceremony* values, carried by hand between two screens and thrown away
//! afterwards. What ends up published is an ordinary [`crate::device::DeviceKeyPackage`] in an
//! ordinary identity record, indistinguishable from one the account minted for itself. That is
//! deliberate: a reader who could tell an enrolled device from a self-minted one would be reading a
//! fact about somebody's furniture out of their identity record.
//!
//! ## ⛔⛔ The identity travels, and pretending otherwise would have built the wrong thing
//!
//! The obvious design is *the new device gets a device key and nothing else*. Under protocol 5 that
//! device can receive epoch wraps and seal messages — and it can do nothing else at all, because the
//! identity signing key is what signs an epoch bundle, an admission capability, a fork vote, a Space
//! record and every identity record, and the identity ECDH scalar is what seals this account's own
//! private state to itself: the self-index that says which channels are its, the channel-name key, the
//! acceptance checkpoint. ⇒ a device without the identity cannot mint, cannot admit, cannot publish,
//! cannot rotate its own key when the 21 days are up, and **cannot even find out which channels it is
//! in**. It is not a second device; it is a screen.
//!
//! ⇒ so the ceremony's payload is the account itself — the same two seeds a [`crate::dna`] code
//! carries, because a machine given only the `identitySeed` still could not open its History Vault or
//! seal a local row. Every rule here exists because of that:
//!
//! - it is **never in a code a person can read**, only in a hybrid wrap addressed to two public keys
//!   that were generated on the receiving device and never left it;
//! - the wrap is bound to that one claim's nonce, so an endorsement captured off a screen opens
//!   nothing else, ever;
//! - the endorsing side proves the *account* is the one being asked for before it seals anything;
//! - the receiving side proves the seed it opened really is the published identity's before it
//!   installs anything.
//!
//! ⓘ What that leaves standing is exactly what the DNA code leaves standing, because it is the same
//! secret: an account is its two seeds, and a machine that holds them is that account. The ceremony
//! is worth having over reading the DNA code aloud because the DNA code is a **transferable bearer
//! secret** — anybody who sees it once has the account for ever — whereas a claim is useless to
//! everyone except the device that made it, and a grant is useless to everyone except the device that
//! made that claim.
//!
//! ## Possession, and the half that cannot be proved in one message
//!
//! A claim carries three public halves and is signed by one of them, so the signature proves
//! possession of the **signing** key and nothing more. An agreement key and a KEM key sign nothing —
//! proving possession of those takes a challenge and an answer, which a two-message ceremony carried
//! by hand does not have. ⚡ So it is proved where it can be: the grant is sealed *to* those two
//! halves, and [`open_grant`] is the answer. A claimant who does not hold them cannot open it, cannot
//! reach the identity, and cannot install anything — the ceremony fails closed on the machine that
//! lied. ⓘ And a claim carrying somebody else's KEM key buys its author nothing: the grant it produces
//! opens for that somebody, who never asked for it and cannot use it without the signing half either.

use crate::device::{DeviceKeyPair, DEVICE_SEED_LEN};
use crate::dna::{DnaBackup, SEED_LEN};
use crate::identity::Identity;
use crate::info::enrollment_wrap_info;
use crate::instant::representable;
use crate::wire::{enrollment_claim_transcript, verify_enrollment_claim, EnrollmentClaimHeader};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::b64;
use wisy_crypto::error::{CryptoError, Result as CryptoResult};
use wisy_crypto::mlkem;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// How long a claim may be answered for: **15 minutes**.
///
/// ⚡⚡ **A protocol constant, like the device key's own lifetime, and for the same reason.** A claim
/// is a standing offer to hand an account over to whoever holds the keys in it, so its window is the
/// time somebody has to get a photographed screen in front of the right person. Letting the proposing
/// device choose would mean the window is whatever the least careful machine picked — and the
/// endorsing device, which is the one taking the risk, would have no say in it. ⓘ It is short on
/// purpose: the ceremony is two people at two screens, and if it takes longer than this something else
/// has gone wrong.
pub const CLAIM_LIFETIME_MS: u64 = 15 * 60 * 1000;

/// Length of a claim's random bytes.
pub const NONCE_LEN_BYTES: usize = 16;

/// What a device asks for when it wants to become one of an account's.
///
/// ⚡ Entirely public. Every byte of it may be photographed, and the one thing a photograph gives an
/// attacker is the ability to be endorsed *as the device that already made it* — which is the device
/// they would have to be holding anyway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentClaim {
    /// The account being asked to take this device in.
    pub did: String,
    /// The stable per-device identifier the endorsed package will carry.
    pub device_id: String,
    /// Raw uncompressed SEC1 ECDH public point.
    pub ecdh_public: [u8; 65],
    /// Raw ML-KEM-768 public key bytes.
    pub mlkem_public: Vec<u8>,
    /// Raw Ed25519 verifying key of the proposing device.
    pub signing_public: [u8; 32],
    /// Base64 of this claim's own random bytes — what makes the grant single-use.
    pub nonce: String,
    /// When the claim was made (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// When it stops being answerable (milliseconds since the Unix epoch).
    pub not_after: u64,
    /// Ed25519 signature by the **proposing device's own** signing key.
    pub proof: [u8; 64],
}

impl EnrollmentClaim {
    /// The signed view of this claim.
    pub fn header(&self) -> EnrollmentClaimHeader<'_> {
        EnrollmentClaimHeader {
            did: &self.did,
            device_id: &self.device_id,
            ecdh_public: &self.ecdh_public,
            mlkem_public: &self.mlkem_public,
            signing_public: &self.signing_public,
            nonce: &self.nonce,
            created_at: self.created_at,
            not_after: self.not_after,
        }
    }
}

/// What comes back: a device key package's id, and the identity sealed to the keys that asked for it.
///
/// ⚡⚡ **The package itself is not in here, and that is a check rather than an economy.** The
/// proposing device reads the account's *published* identity record and finds its package there, so
/// what it verifies is what the world can see — not a copy handed to it by the same channel that
/// handed it everything else. ⇒ a grant that was never published endorses nothing, and the device
/// finds that out before it installs a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentGrant {
    /// Base64 of the answered claim's nonce, echoed back.
    pub nonce: String,
    /// The key id of the package the endorsing device signed and published.
    pub key_id: String,
    /// The identity fingerprint being handed over — checked against the opened seed.
    pub identity_fp: String,
    /// When the endorsement was made (milliseconds since the Unix epoch).
    pub endorsed_at: u64,
    /// Raw uncompressed SEC1 ephemeral ECDH public point.
    pub ephemeral_public: [u8; 65],
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext ‖ tag` of the 32-byte identity seed.
    pub encrypted_identity: Vec<u8>,
    /// ML-KEM ciphertext. ⚠ Never optional: a device key has both halves by construction, so an
    /// absent one can only mean somebody stripped it.
    pub kem_ciphertext: Vec<u8>,
}

/// Why a claim, or the grant answering it, is not admissible.
///
/// Every variant is a sentence somebody at a screen has to act on, which is why none of them is
/// "invalid".
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnrollmentRefusal {
    /// The claim asks for a different account than the one endorsing.
    AnotherAccount,
    /// The claim's window has closed.
    Expired,
    /// The claim is dated in the future by the endorsing device's clock.
    NotYet,
    /// One of the claim's instants is past the last one this protocol carries.
    InstantUnrepresentable,
    /// The signature does not verify under the signing key the claim carries.
    NotSignedByTheProposer,
    /// A public key in the claim is not one anybody could wrap to.
    MalformedPublicKey,
    /// This account's published record already lists a package with these public halves.
    ///
    /// ⚡ Which is the replay a nonce alone cannot catch: the same claim answered twice produces two
    /// packages for one device, both live, both wrapped to for a month.
    AlreadyEnrolled,
    /// The grant answers a different claim than the one this device is holding.
    AnotherClaim,
    /// The grant's ciphertext does not open with this device's keys.
    ///
    /// ⚡ Which is also the proof of possession the claim could not carry — see the module docs.
    DoesNotOpen,
    /// What the grant carried is not the identity the published record belongs to.
    NotTheIdentity,
    /// The published record lists no package under the grant's key id.
    NotPublished,
    /// The published package is not over the public halves this device staged.
    NotThisDevice,
}

impl EnrollmentRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    pub fn reason(&self) -> &'static str {
        match self {
            EnrollmentRefusal::AnotherAccount => "that request was made for a different account",
            EnrollmentRefusal::Expired => "that request has expired",
            EnrollmentRefusal::NotYet => "that request is dated in the future",
            EnrollmentRefusal::InstantUnrepresentable => {
                "that request is dated past the last instant this protocol carries"
            }
            EnrollmentRefusal::NotSignedByTheProposer => {
                "that request was not signed by the device it names"
            }
            EnrollmentRefusal::MalformedPublicKey => {
                "that request carries a public key nobody can wrap to"
            }
            EnrollmentRefusal::AlreadyEnrolled => "that device has already been taken in",
            EnrollmentRefusal::AnotherClaim => "that answer was made for a different request",
            EnrollmentRefusal::DoesNotOpen => "that answer does not open with this device's keys",
            EnrollmentRefusal::NotTheIdentity => {
                "that answer carries a different identity than the one published"
            }
            EnrollmentRefusal::NotPublished => {
                "the account has not published a key for this device yet"
            }
            EnrollmentRefusal::NotThisDevice => {
                "the published key is not over the keys this device made"
            }
        }
    }
}

impl core::fmt::Display for EnrollmentRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

/// Make a claim on this device: a fresh device key pair, the seed the host must stage, and the public
/// request to carry to an authorised machine.
///
/// ⚠⚠ **The seed comes back to the host, exactly as [`DeviceKeyPair::generate`]'s does**, and for the
/// same reason: a device key is deliberately not reachable from any backup, so the only place it can
/// live is the host's own secret store. What must **not** happen — and does not, here — is the seed
/// reaching the *claim*, which is the value a person photographs.
///
/// ⓘ Staged rather than installed. Until an endorsement comes back this pair names nothing: no
/// package exists over it, no record lists it, and nobody will ever wrap to it. Abandoning the
/// ceremony costs one discarded 32-byte value.
pub fn propose(
    did: &str,
    device_id: &str,
    now_ms: u64,
) -> CryptoResult<(
    DeviceKeyPair,
    Zeroizing<[u8; DEVICE_SEED_LEN]>,
    EnrollmentClaim,
)> {
    let not_after = now_ms.saturating_add(CLAIM_LIFETIME_MS);
    if !representable(not_after) {
        return Err(CryptoError::InvalidInput);
    }
    let (pair, seed) = DeviceKeyPair::generate()?;
    let mut nonce_bytes = [0u8; NONCE_LEN_BYTES];
    random::fill(&mut nonce_bytes)?;
    let nonce = b64(&nonce_bytes);

    let ecdh_public = pair.ecdh_public();
    let mlkem_public = pair.mlkem_public();
    let signing_public = pair.signing_public();
    let header = EnrollmentClaimHeader {
        did,
        device_id,
        ecdh_public: &ecdh_public,
        mlkem_public: &mlkem_public,
        signing_public: &signing_public,
        nonce: &nonce,
        created_at: now_ms,
        not_after,
    };
    // ⚡ Signed by the pair being proposed, never by anything the host supplied: the one statement a
    // machine with no identity is in a position to make is *I hold the private half of this*.
    let proof = pair.sign(&enrollment_claim_transcript(&header));

    Ok((
        pair,
        seed,
        EnrollmentClaim {
            did: did.to_string(),
            device_id: device_id.to_string(),
            ecdh_public,
            mlkem_public,
            signing_public,
            nonce,
            created_at: now_ms,
            not_after,
            proof,
        },
    ))
}

/// Whether a claim is one `did` may answer at `now_ms`.
///
/// ⚠ Everything checkable from the claim alone. Whether the *person* holding the other screen is who
/// they say they are is the Shadow Seal's question, out of band, exactly as it is for a transfer.
pub fn verify_claim(
    claim: &EnrollmentClaim,
    did: &str,
    now_ms: u64,
) -> Result<(), EnrollmentRefusal> {
    if claim.did != did {
        return Err(EnrollmentRefusal::AnotherAccount);
    }
    // ⛔ Before any comparison is made against them, on the same rule every dated structure follows:
    // above 2⁵³ these come back to a client as different numbers, and *expired* would then be a
    // verdict about a window nobody wrote.
    if !representable(claim.created_at) || !representable(claim.not_after) {
        return Err(EnrollmentRefusal::InstantUnrepresentable);
    }
    if now_ms >= claim.not_after {
        return Err(EnrollmentRefusal::Expired);
    }
    if now_ms < claim.created_at {
        return Err(EnrollmentRefusal::NotYet);
    }
    // ⚠⚠ **Parsed, not measured** — the same rule as a device set. An off-curve point or a malformed
    // encapsulation key is the right length and fails only when somebody uses it, and here the
    // somebody is the endorsing device, sealing an identity to a key that opens for nobody.
    if EcdhKeyPair::validate_public(&claim.ecdh_public).is_err()
        || mlkem::validate_public(&claim.mlkem_public).is_err()
        || wisy_crypto::sign::validate_public(&claim.signing_public).is_err()
    {
        return Err(EnrollmentRefusal::MalformedPublicKey);
    }
    verify_enrollment_claim(&claim.header(), &claim.proof)
        .map_err(|_| EnrollmentRefusal::NotSignedByTheProposer)?;
    Ok(())
}

/// Seal an account's two seeds to the keys a verified claim asked with.
///
/// ⚡⚡ **Both seeds, because a device that holds one of them is still not a device.** The
/// `identitySeed` is what signs and what seals this account's own private state; the `vaultSeed` is
/// the archival key and this browser's own storage secret ([`crate::archive`]). A machine given only
/// the first cannot open its History Vault and cannot seal a local row — ⇒ what crosses is exactly
/// what a [`crate::dna`] code carries, which is also the plainest way to say what this ceremony is.
///
/// ⚠ Takes a claim that [`verify_claim`] has already accepted — this function does no checking, it
/// only encrypts, and calling it on an unverified claim is sealing an account to whatever was in the
/// bytes.
pub fn seal_grant(
    claim: &EnrollmentClaim,
    key_id: &str,
    identity_fp: &str,
    account: &DnaBackup,
    endorsed_at: u64,
) -> CryptoResult<EnrollmentGrant> {
    let ephemeral = EcdhKeyPair::generate()?;
    let ecdh_shared = ephemeral.diffie_hellman(&claim.ecdh_public)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(&claim.mlkem_public)?;

    let info = enrollment_wrap_info(&claim.did, key_id, &claim.nonce, identity_fp);
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    // ⓘ Concatenated in the order they are named, and fixed-width, so there is nothing to frame: two
    // seeds of a length this crate fixes, inside one AEAD whose tag covers both.
    let mut plaintext = Zeroizing::new([0u8; SEED_LEN * 2]);
    plaintext[..SEED_LEN].copy_from_slice(account.identity_seed.as_slice());
    plaintext[SEED_LEN..].copy_from_slice(account.vault_seed.as_slice());

    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let encrypted_identity = aead::seal(&wrapping_key, &iv, plaintext.as_slice(), &[]);

    Ok(EnrollmentGrant {
        nonce: claim.nonce.clone(),
        key_id: key_id.to_string(),
        identity_fp: identity_fp.to_string(),
        endorsed_at,
        ephemeral_public: ephemeral.public_raw(),
        iv,
        encrypted_identity,
        kem_ciphertext,
    })
}

/// Open a grant with the staged device pair, and hand back the account it carried.
///
/// ⚡⚡ **Opening *is* the proof of possession the claim could not carry**, and it is also the whole of
/// what a proposing device can check on its own: the wrapping key is derived from this device's two
/// private halves and from the claim's own nonce, so a grant made for another claim, or for another
/// device, or by somebody guessing, produces no plaintext rather than a wrong one.
///
/// ⚠ It does **not** check that the seed is the account's — that needs the published record, and it
/// is [`grant_matches_identity`]'s job.
pub fn open_grant(
    staged: &DeviceKeyPair,
    claim: &EnrollmentClaim,
    grant: &EnrollmentGrant,
) -> Result<DnaBackup, EnrollmentRefusal> {
    if grant.nonce != claim.nonce {
        return Err(EnrollmentRefusal::AnotherClaim);
    }
    let ecdh_shared = staged
        .agree(&grant.ephemeral_public)
        .map_err(|_| EnrollmentRefusal::DoesNotOpen)?;
    let kem_shared = staged
        .decapsulate(&grant.kem_ciphertext)
        .map_err(|_| EnrollmentRefusal::DoesNotOpen)?;

    let info = enrollment_wrap_info(&claim.did, &grant.key_id, &grant.nonce, &grant.identity_fp);
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    let raw = Zeroizing::new(
        aead::open(&wrapping_key, &grant.iv, &grant.encrypted_identity, &[])
            .map_err(|_| EnrollmentRefusal::DoesNotOpen)?,
    );
    if raw.len() != SEED_LEN * 2 {
        return Err(EnrollmentRefusal::DoesNotOpen);
    }
    let mut identity_seed = Zeroizing::new([0u8; SEED_LEN]);
    let mut vault_seed = Zeroizing::new([0u8; SEED_LEN]);
    identity_seed.copy_from_slice(&raw[..SEED_LEN]);
    vault_seed.copy_from_slice(&raw[SEED_LEN..]);
    Ok(DnaBackup {
        did: claim.did.clone(),
        identity_seed,
        vault_seed,
    })
}

/// Whether an opened seed really is the identity whose fingerprint the account publishes.
///
/// ⚡⚡ **The check that stops the ceremony from being *trust whatever came back*.** Everything up to
/// here proves the grant was made for this claim by somebody who knew a secret; this proves the secret
/// is the account's. ⓘ Derived rather than compared byte-for-byte: the seed is not a fingerprint, and
/// the only honest way to ask is to build the identity from it and see whose it is.
pub fn grant_matches_identity(
    seed: &[u8; 32],
    did: &str,
    published_identity_fp: &str,
) -> Result<(), EnrollmentRefusal> {
    let identity = Identity::from_seed(seed).map_err(|_| EnrollmentRefusal::NotTheIdentity)?;
    if identity.fingerprints(did).identity != published_identity_fp {
        return Err(EnrollmentRefusal::NotTheIdentity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{package_over, verify_device_set};

    const T0: u64 = 1_721_800_000_000;
    const DID: &str = "did:plc:alice";
    const SEED: [u8; 32] = [5u8; 32];
    const VAULT: [u8; 32] = [8u8; 32];

    fn identity() -> Identity {
        Identity::from_seed(&SEED).unwrap()
    }

    /// The account being handed over — the same value a DNA code carries.
    fn account(identity_seed: [u8; 32]) -> DnaBackup {
        DnaBackup {
            did: DID.into(),
            identity_seed: Zeroizing::new(identity_seed),
            vault_seed: Zeroizing::new(VAULT),
        }
    }

    #[test]
    fn a_claim_verifies_under_the_key_it_carries_and_only_that_one() {
        let (_, _, claim) = propose(DID, "laptop", T0).unwrap();
        assert_eq!(verify_claim(&claim, DID, T0), Ok(()));

        // ⚡ The positive control above is what makes this say anything: the same claim with one field
        // moved is refused, so what is caught is the edit and not the shape.
        let mut edited = claim.clone();
        edited.ecdh_public = DeviceKeyPair::generate().unwrap().0.ecdh_public();
        assert_eq!(
            verify_claim(&edited, DID, T0),
            Err(EnrollmentRefusal::NotSignedByTheProposer)
        );

        let mut relabelled = claim.clone();
        relabelled.device_id = "somebody-elses".into();
        assert_eq!(
            verify_claim(&relabelled, DID, T0),
            Err(EnrollmentRefusal::NotSignedByTheProposer)
        );
    }

    #[test]
    fn a_claim_is_for_one_account_and_one_window() {
        let (_, _, claim) = propose(DID, "laptop", T0).unwrap();
        assert_eq!(
            verify_claim(&claim, "did:plc:bob", T0),
            Err(EnrollmentRefusal::AnotherAccount)
        );
        assert_eq!(
            verify_claim(&claim, DID, T0 + CLAIM_LIFETIME_MS - 1),
            Ok(())
        );
        assert_eq!(
            verify_claim(&claim, DID, T0 + CLAIM_LIFETIME_MS),
            Err(EnrollmentRefusal::Expired)
        );
        assert_eq!(
            verify_claim(&claim, DID, T0 - 1),
            Err(EnrollmentRefusal::NotYet)
        );
    }

    #[test]
    fn the_ceremony_carries_the_identity_to_the_device_that_asked_and_to_no_other() {
        let (staged, _seed, claim) = propose(DID, "laptop", T0).unwrap();
        verify_claim(&claim, DID, T0).unwrap();

        // The endorsing device signs an ordinary package over the claim's public halves.
        let me = identity();
        let package = package_over(
            me.signing(),
            DID,
            &claim.device_id,
            &claim.ecdh_public,
            &claim.mlkem_public,
            &claim.signing_public,
            T0,
        );
        assert!(
            verify_device_set(std::slice::from_ref(&package), DID, &me.signing_public()).is_ok()
        );

        let fp = me.fingerprints(DID).identity;
        let grant = seal_grant(&claim, &package.key_id, &fp, &account(SEED), T0).unwrap();

        let opened = open_grant(&staged, &claim, &grant).unwrap();
        // ⚡ Both seeds, because one of them is not an account: without the vault seed the machine
        // could sign and could not open its own History Vault or seal a local row.
        assert_eq!(*opened.identity_seed, SEED);
        assert_eq!(*opened.vault_seed, VAULT);
        assert_eq!(opened.did, DID);
        assert_eq!(
            grant_matches_identity(&opened.identity_seed, DID, &fp),
            Ok(())
        );

        // ⚠⚠ **And to no other device.** A second machine holding the same claim bytes — which are
        // public and photographable — cannot open the grant, because the wrapping key is derived from
        // private halves that never left the first one.
        let (stranger, _, _) = propose(DID, "laptop", T0).unwrap();
        assert_eq!(
            open_grant(&stranger, &claim, &grant).unwrap_err(),
            EnrollmentRefusal::DoesNotOpen
        );
    }

    #[test]
    fn a_grant_is_bound_to_the_one_claim_that_asked_for_it() {
        // ⚡⚡ The replay this exists to stop: an endorsement seen once must not answer a later
        // proposal from the same device. The nonce is in the HKDF context, so the second claim derives
        // a different wrapping key even with everything else identical.
        let (staged, _, first) = propose(DID, "laptop", T0).unwrap();
        let (_, _, second) = propose(DID, "laptop", T0).unwrap();
        assert_ne!(first.nonce, second.nonce);

        let fp = identity().fingerprints(DID).identity;
        let grant = seal_grant(&first, "key-id", &fp, &account(SEED), T0).unwrap();

        let mut replayed = grant.clone();
        replayed.nonce = second.nonce.clone();
        assert_eq!(
            open_grant(&staged, &second, &replayed).unwrap_err(),
            EnrollmentRefusal::DoesNotOpen
        );
        // And presented unedited against the second claim it is refused before any crypto runs.
        assert_eq!(
            open_grant(&staged, &second, &grant).unwrap_err(),
            EnrollmentRefusal::AnotherClaim
        );
    }

    #[test]
    fn a_seed_that_is_not_the_published_identity_is_refused() {
        // ⚠⚠ Somebody who can seal a grant is not thereby the account. This is the check that says so
        // — and it is the last one before the receiving device installs anything.
        let (staged, _, claim) = propose(DID, "laptop", T0).unwrap();
        let real = identity().fingerprints(DID).identity;
        let other = [6u8; 32];

        let grant = seal_grant(&claim, "key-id", &real, &account(other), T0).unwrap();
        let opened = open_grant(&staged, &claim, &grant).unwrap();
        assert_eq!(*opened.identity_seed, other);
        assert_eq!(
            grant_matches_identity(&opened.identity_seed, DID, &real),
            Err(EnrollmentRefusal::NotTheIdentity)
        );
    }

    #[test]
    fn a_public_key_of_the_right_length_that_is_not_a_key_is_refused() {
        let (_, _, claim) = propose(DID, "laptop", T0).unwrap();
        assert_eq!(verify_claim(&claim, DID, T0), Ok(()));

        let mut off_curve = claim.clone();
        off_curve.ecdh_public[40] ^= 0xff;
        assert_eq!(off_curve.ecdh_public.len(), 65);
        assert_eq!(
            verify_claim(&off_curve, DID, T0),
            Err(EnrollmentRefusal::MalformedPublicKey)
        );

        let mut bad_kem = claim;
        bad_kem.mlkem_public[0] = 0xff;
        bad_kem.mlkem_public[1] = 0xff;
        assert_eq!(
            verify_claim(&bad_kem, DID, T0),
            Err(EnrollmentRefusal::MalformedPublicKey)
        );
    }
}
