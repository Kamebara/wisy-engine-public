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
//! ## ⛔⛔ No seed crosses, and the first cut of this module got that wrong
//!
//! The first version of this ceremony sealed a [`crate::dna::DnaBackup`] — both of the account's
//! seeds — into the grant, on the argument that a device holding only a device key can receive epoch
//! wraps and do nothing else: it could not mint, admit, or even find out which channels it was in.
//! The argument was true about that engine and it justified the wrong fix. **Copying the recovery
//! authority onto a second machine makes every machine a full account**, so a stolen browser is a
//! stolen identity, a revoke is a request rather than a withdrawal, and the DNA — the one secret whose
//! whole design is that it is written down once and kept somewhere else — is now in two browsers'
//! storage.
//!
//! ⇒ what a device is short of is **authority** and **a key to the account's own private state**, and
//! both have answers that can be taken back:
//!
//! - [`crate::delegation`] — the device's own signing key, the one already inside its package, is
//!   accepted wherever the identity key is, at a named list of surfaces. Nothing is copied: the device
//!   signs with a key it generated, and a reader accepts it because the identity signed the package
//!   that names it. ⇒ minting and admitting work, and stop working the instant the package is revoked.
//! - [`crate::keyring`] — the self-index is sealed under a **drawn** account key rather than one
//!   derived from the identity scalar, and that key is wrapped to each live device. Revoking a device
//!   re-draws it. ⇒ the device can find its own channels, and can be stopped from finding the next
//!   ones.
//!
//! ⇒ **the grant carries one wrap of the current account key and nothing else.** No identity seed, no
//! identity scalar, no vault seed, no DNA. What it buys the receiving device is exactly what the two
//! modules above define, and what it does not buy is stated in [`crate::delegation`]'s table: a
//! device may act inside the account, and may not change what the account is.
//!
//! ⚠⚠ **And that is what makes this different from reading a DNA code aloud**, which was previously
//! true only of the *transport*. A DNA code is a transferable bearer secret and whoever sees it once
//! is the account for ever. What crosses here opens for one device, is scoped to what a device may do,
//! and is withdrawable — so the ceremony is not a safer way to hand over the account, it hands over
//! something else.
//!
//! ⓘ The residuals it inherits are named where they live: a compromised device holds every epoch key
//! already delivered to it and every account-key version it has already opened, and a revoke reaches
//! neither. See [`crate::keyring`] on what a rotation does not do, and [`crate::delegation`] on the
//! backdating window.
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
use crate::info::enrollment_wrap_info;
use crate::instant::representable;
use crate::keyring::AccountKey;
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

/// What comes back: a device key package's id, and one wrap of the account key.
///
/// ⚡⚡ **The package itself is not in here, and that is a check rather than an economy.** The
/// proposing device reads the account's *published* identity record and finds its package there, so
/// what it verifies is what the world can see — not a copy handed to it by the same channel that
/// handed it everything else. ⇒ a grant that was never published endorses nothing, and the device
/// finds that out before it installs a key.
///
/// ⚠ The one secret in here is a **scoped, versioned** key — see [`crate::keyring`]. It is not a seed,
/// nothing is derived from it that reaches the identity, and the next revoke replaces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentGrant {
    /// Base64 of the answered claim's nonce, echoed back.
    pub nonce: String,
    /// The key id of the package the endorsing device signed and published.
    pub key_id: String,
    /// The identity fingerprint of the account doing the endorsing.
    ///
    /// ⚡ Compared against what the *published record* says, never trusted from here. It is in the
    /// wrap's HKDF context as well, so a grant cannot be replayed across a re-key of the account.
    pub identity_fp: String,
    /// When the endorsement was made (milliseconds since the Unix epoch).
    pub endorsed_at: u64,
    /// Which version of the account key this carries.
    pub key_version: u32,
    /// Raw uncompressed SEC1 ephemeral ECDH public point.
    pub ephemeral_public: [u8; 65],
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext ‖ tag` of the 32-byte account key.
    pub encrypted_account_key: Vec<u8>,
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

/// Seal the account key to the keys a verified claim asked with.
///
/// ⚡⚡ **This is the whole payload, and what is *not* in it is the point.** No identity seed, no
/// identity scalar, no vault seed. The account key opens this account's own index
/// ([`crate::keyring`]); the authority to mint and admit comes from the *package* the endorsing device
/// publishes, not from anything sealed here ([`crate::delegation`]).
///
/// ⚠ Takes a claim that [`verify_claim`] has already accepted — this function does no checking, it
/// only encrypts, and calling it on an unverified claim is sealing a key to whatever was in the bytes.
///
/// ⛔ Refuses a [`crate::keyring::LEGACY_VERSION`] account key: version 0 is the identity scalar, and
/// an account still on it has to draw and publish a keyring **before** it can take a device in. ⓘ The
/// engine does that in the same call, so the refusal is a floor rather than a step somebody performs.
pub fn seal_grant(
    claim: &EnrollmentClaim,
    key_id: &str,
    identity_fp: &str,
    account_key: &AccountKey,
    endorsed_at: u64,
) -> CryptoResult<EnrollmentGrant> {
    let raw = account_key
        .shareable_raw()
        .ok_or(wisy_crypto::error::CryptoError::InvalidInput)?;
    let ephemeral = EcdhKeyPair::generate()?;
    let ecdh_shared = ephemeral.diffie_hellman(&claim.ecdh_public)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(&claim.mlkem_public)?;

    let info = enrollment_wrap_info(&claim.did, key_id, &claim.nonce, identity_fp);
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let encrypted_account_key = aead::seal(&wrapping_key, &iv, raw, &[]);

    Ok(EnrollmentGrant {
        nonce: claim.nonce.clone(),
        key_id: key_id.to_string(),
        identity_fp: identity_fp.to_string(),
        endorsed_at,
        key_version: account_key.version(),
        ephemeral_public: ephemeral.public_raw(),
        iv,
        encrypted_account_key,
        kem_ciphertext,
    })
}

/// Open a grant with the staged device pair, and hand back the account key it carried.
///
/// ⚡⚡ **Opening *is* the proof of possession the claim could not carry**, and it is also the whole of
/// what a proposing device can check on its own: the wrapping key is derived from this device's two
/// private halves and from the claim's own nonce, so a grant made for another claim, or for another
/// device, or by somebody guessing, produces no plaintext rather than a wrong one.
///
/// ⚠ It does **not** establish that the endorser was the account. That needs the published record and
/// is [`grant_matches_identity`]'s job — and unlike the seed this once carried, the key that comes out
/// of here cannot be checked against a fingerprint, because a symmetric key is not derived from
/// anything the world can see. ⇒ the fingerprint check moved onto the *published record*, where it can
/// be made, and the honest statement about this function alone is that somebody who knew the account
/// key answered this claim.
pub fn open_grant(
    staged: &DeviceKeyPair,
    claim: &EnrollmentClaim,
    grant: &EnrollmentGrant,
) -> Result<AccountKey, EnrollmentRefusal> {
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
        aead::open(&wrapping_key, &grant.iv, &grant.encrypted_account_key, &[])
            .map_err(|_| EnrollmentRefusal::DoesNotOpen)?,
    );
    AccountKey::from_bytes(grant.key_version, &raw).map_err(|_| EnrollmentRefusal::DoesNotOpen)
}

/// Whether the grant was made by the identity the account currently publishes.
///
/// ⚡⚡ **The check that stops the ceremony from being *trust whatever came back*.** The fingerprint is
/// inside the wrap's HKDF context, so a grant that opens at all was sealed under the fingerprint it
/// claims; this compares that claim with the record the receiving device fetched **itself**. ⇒ an
/// endorsement made by a key the account has since rotated away from is refused, and so is one made
/// for a different account's fingerprint.
pub fn grant_matches_identity(
    grant: &EnrollmentGrant,
    published_identity_fp: &str,
) -> Result<(), EnrollmentRefusal> {
    if grant.identity_fp != published_identity_fp {
        return Err(EnrollmentRefusal::NotTheIdentity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{package_over, verify_device_set};
    use crate::identity::Identity;
    use crate::keyring::{AccountKey, FIRST_VERSION};

    const T0: u64 = 1_721_800_000_000;
    const DID: &str = "did:plc:alice";
    const SEED: [u8; 32] = [5u8; 32];

    fn identity() -> Identity {
        Identity::from_seed(&SEED).unwrap()
    }

    /// The one secret the ceremony hands over: a scoped, versioned account key.
    fn account_key() -> AccountKey {
        AccountKey::generate(FIRST_VERSION).unwrap()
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
    fn the_ceremony_carries_the_account_key_to_the_device_that_asked_and_to_no_other() {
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
        let key = account_key();
        let grant = seal_grant(&claim, &package.key_id, &fp, &key, T0).unwrap();

        // ⛔⛔ **What crosses, and what does not.** The plaintext is 32 bytes of scoped key — there is
        // no seed in the grant, so there is nothing in it to compare against the account's own.
        assert_eq!(grant.encrypted_account_key.len(), 32 + 16);
        let opened = open_grant(&staged, &claim, &grant).unwrap();
        assert_eq!(opened.version(), key.version());
        assert_eq!(*opened.index_key(), *key.index_key());
        assert_eq!(grant_matches_identity(&grant, &fp), Ok(()));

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
        let grant = seal_grant(&first, "key-id", &fp, &account_key(), T0).unwrap();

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
    fn an_endorsement_by_an_identity_the_account_no_longer_publishes_is_refused() {
        // ⚠⚠ Somebody who can seal a grant is not thereby the account. The receiving device fetches
        // the record itself and compares — this is the last check before it installs anything.
        let (staged, _, claim) = propose(DID, "laptop", T0).unwrap();
        let real = identity().fingerprints(DID).identity;
        let stale = Identity::from_seed(&[6u8; 32])
            .unwrap()
            .fingerprints(DID)
            .identity;
        assert_ne!(real, stale);

        let grant = seal_grant(&claim, "key-id", &stale, &account_key(), T0).unwrap();
        // ⚡ It opens — the endorser knew an account key and sealed correctly under their own
        // fingerprint. What refuses it is that the fingerprint is not the one the account publishes.
        assert!(open_grant(&staged, &claim, &grant).is_ok());
        assert_eq!(
            grant_matches_identity(&grant, &real),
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
