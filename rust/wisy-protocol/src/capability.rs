//! D32.1a: admission capabilities — **a gate is a signature the channel can check, and nothing else.**
//!
//! ⚡⚡ **A gate authorises entry. It must never deliver a key.** Before this module the two were fused:
//! passing a gate handed over the *active epoch key*, so whoever ground a low-entropy answer got the
//! channel's present and its past, silently and permanently, leaving no member record behind. ⇒ a gate
//! is now a random Ed25519 **signing** seed, sealed under the answer or code with the envelope
//! [`crate::admission`] already shipped; the predecessor's **signed** policy carries its verify key;
//! and passing the gate means unsealing the seed and signing an [`AdmitCapability`] for one named
//! joiner. ⛔ **No epoch key is ever wrapped for a gate**, past, present or future.
//!
//! ⇒ a successful grind buys **a visible membership starting at the next epoch** instead of silent
//! permanent read access, and rotating a gate ends future admission while touching nobody's reading.
//!
//! ## Two documents, because they answer two questions
//!
//! - An [`AdmitCapability`] says *this person may enter this channel through this door*. It names **no
//!   height and no predecessor**, so it survives a delay, a rotation and a rebase — which is what makes
//!   a portable admission ([[D62.1]]) re-mintable by the joiner alone, with nobody online.
//! - A [`Redemption`] says *I am entering at exactly this transition*. It is signed by the **joiner's
//!   own** identity key and binds one predecessor, one height and the exact resulting membership.
//!
//! ⚠⚠ **Both are needed and neither is sufficient.** A capability alone is a bearer token good at every
//! height for ever; a redemption alone is somebody asserting their own admission. ⓘ And the split is
//! what makes the replay rule and the rebase rule compatible: re-presenting a *redemption* at the next
//! height is refused, while re-minting the same *capability* with a fresh redemption is exactly the
//! rebase and must not be collateral damage.
//!
//! ## What the ids are, and why neither is chosen
//!
//! ⚡⚡ **[`capability_id`] is derived, not picked.** It is [`crate::wire::derived_id`] over the
//! capability's own signed transcript — the construction `keyId`, `branchId` and `identityRecordId`
//! already share. The draft of 2026-08-06 made it sixteen random bytes chosen by the issuer and called
//! it *the anti-replay handle*, which is [[D64]]'s fault exactly: a name a caller can choose is a name
//! a caller can duplicate, and this is the one structure whose whole purpose is to be a proof.
//!
//! ⛔ **And nothing here records where anything was fetched.** The draft's `capabilityCid` — *"which
//! capability, and where it was read"* — is [[D64.1]] arriving in a redemption, and it was redundant as
//! well: its stated job was stopping a capability naming itself into a different one, which a derived
//! id does by construction. The predecessor is named by its **branch id**, which a verifier computes
//! from the record it holds rather than believing from the redemption.

use crate::framing::transcript;
use crate::info::{admit_cap_domain, admit_redeem_domain, capability_id_domain};
use crate::wire::derived_id;
use wisy_crypto::error::Result;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// Which door a capability opens. ⓘ Compared against the predecessor's `join`, never inferred from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitMode {
    /// The channel's gate signed it.
    Gate,
    /// A member the predecessor's policy permits to admit signed it.
    Invite,
}

impl AdmitMode {
    /// The token this mode is written as, in a signing transcript and on a record.
    pub fn as_wire(&self) -> &'static str {
        match self {
            AdmitMode::Gate => "gate",
            AdmitMode::Invite => "invite",
        }
    }
}

/// An admission capability: who may enter, through which door, inside which window.
///
/// ⚠⚠ **`issuer` is mandatory**, and that is a correction rather than a detail. Optional meant *if
/// absent, assume the gate* — a verifier inferring an authority from a **missing field**, which is the
/// shape of every downgrade in this protocol. ⓘ It can be mandatory because a gate has an issuer: the
/// gate. In [`AdmitMode::Gate`] this is the fingerprint of the policy's gate verify key; in
/// [`AdmitMode::Invite`] it is the issuing member's DID.
pub struct AdmitCapability<'a> {
    /// Capability format version.
    pub v: u16,
    /// The founder half of the channel identity (D10 — both halves, always).
    pub founded_by: &'a str,
    /// The channel half of the channel identity.
    pub channel_id: &'a str,
    /// The one DID this authorises, and nobody else.
    pub joiner_did: &'a str,
    /// Which door.
    pub mode: AdmitMode,
    /// The gate key's fingerprint, or the issuing member's DID.
    pub issuer: &'a str,
    /// The admission arithmetic this was issued under.
    ///
    /// ⚡ Compared against the **predecessor's** `rulesVersion`, so a capability issued under one
    /// arithmetic is never redeemed under another.
    pub rules_version: u16,
    /// The start of the window, judged against the **bundle's signed instant**.
    pub not_before: u64,
    /// The end of the window. ⚠ The only revocation a gate capability has short of rotating the gate:
    /// whether a code has been redeemed before needs agreement about the set of redemptions, which is
    /// the consensus this protocol refuses to build.
    pub not_after: u64,
}

/// The bytes a capability's signature covers.
///
/// ⓘ No capability id in here, which is what lets the id be derived **from** these bytes.
pub fn capability_signing_transcript(c: &AdmitCapability) -> Vec<u8> {
    transcript(admit_cap_domain())
        .u64(c.v as u64)
        .text(c.founded_by)
        .text(c.channel_id)
        .text(c.joiner_did)
        .text(c.mode.as_wire())
        .text(c.issuer)
        .u64(c.rules_version as u64)
        .u64(c.not_before)
        .u64(c.not_after)
        .into_bytes()
}

/// A capability's derived name.
///
/// ⚡⚡ **Computed, never supplied** — [[D64]]'s first clause reaching admission. ⓘ Same boundary as a
/// branch id: unrelabelable rather than unchooseable. An issuer picks every field it is taken over;
/// what nobody else can do is give an unchanged signed capability a second name.
pub fn capability_id(c: &AdmitCapability) -> String {
    derived_id(capability_id_domain(), &capability_signing_transcript(c))
}

/// Sign a capability. ⓘ The key is the gate's unsealed seed, or the issuing member's identity key.
pub fn sign_capability(signing: &Ed25519KeyPair, c: &AdmitCapability) -> [u8; 64] {
    signing.sign(&capability_signing_transcript(c))
}

/// Verify a capability's signature against the key the **predecessor's signed policy** names.
///
/// ⚠ This proves the bytes are intact and that whoever holds that key issued them. Whether that key is
/// the channel's gate, or a member `mayAdmit` permits, is
/// [`crate::transition::verify_epoch_transition`]'s — and both, or neither means anything.
pub fn verify_capability(
    issuer_public: &[u8; 32],
    c: &AdmitCapability,
    signature: &[u8; 64],
) -> Result<()> {
    verify(issuer_public, &capability_signing_transcript(c), signature)
}

/// One capability spent at exactly one transition.
///
/// ⚠⚠ **`next_member_set_hash` is what stops a member carrying a valid redemption inside a mint that
/// also removes somebody.** The redemption is the joiner's statement about the membership they are
/// joining; binding the exact resulting set means a minter cannot bundle a departure they have no
/// standing to report into a transition somebody else authorised. ⓘ The member-carried case
/// `SelfAdmissionIsNotJustThemselves` never covered.
pub struct Redemption<'a> {
    /// Redemption format version.
    pub v: u16,
    /// The founder half of the channel identity.
    pub founded_by: &'a str,
    /// The channel half.
    pub channel_id: &'a str,
    /// The joiner — and the signer. These are the same party by rule, not by convention.
    pub joiner_did: &'a str,
    /// Which capability is being spent, by its **derived** id.
    pub capability_id: &'a str,
    /// The branch id of the one predecessor this redemption is good for.
    ///
    /// ⚡⚡ **Compared against a value the verifier computes**, never against a caller's account of
    /// where something was fetched. That is the whole of [[D64.1]] here: the draft compared this to
    /// *"the address the predecessor was actually fetched at"*, which no engine knows and none should
    /// be told.
    pub previous_branch_id: &'a str,
    /// The height being minted.
    pub epoch_number: u64,
    /// The exact membership the transition results in.
    pub next_member_set_hash: &'a str,
    /// When the joiner signed it. ⓘ Not a window — the window is the capability's.
    pub issued_at: u64,
}

/// The bytes a redemption's signature covers.
pub fn redemption_signing_transcript(r: &Redemption) -> Vec<u8> {
    transcript(admit_redeem_domain())
        .u64(r.v as u64)
        .text(r.founded_by)
        .text(r.channel_id)
        .text(r.joiner_did)
        .text(r.capability_id)
        .text(r.previous_branch_id)
        .u64(r.epoch_number)
        .text(r.next_member_set_hash)
        .u64(r.issued_at)
        .into_bytes()
}

/// Sign a redemption with the joiner's **own** identity signing key.
pub fn sign_redemption(signing: &Ed25519KeyPair, r: &Redemption) -> [u8; 64] {
    signing.sign(&redemption_signing_transcript(r))
}

/// Verify a redemption against the identity key this engine has **anchored** for the joiner.
///
/// ⚠ For a first-ever joiner that key is anchored rather than independently verified — [[D56.1]]'s
/// residual, unchanged here and not made worse.
pub fn verify_redemption(
    joiner_public: &[u8; 32],
    r: &Redemption,
    signature: &[u8; 64],
) -> Result<()> {
    verify(joiner_public, &redemption_signing_transcript(r), signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wisy_crypto::error::CryptoError;

    /// ⓘ Fixed seeds rather than fresh keys: these tests are about which bytes a signature covers, and
    /// a fixed seed makes a failure reproducible instead of one-in-a-run.
    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[seed; 32])
    }

    fn cap<'a>(joiner: &'a str, channel: &'a str) -> AdmitCapability<'a> {
        AdmitCapability {
            v: 1,
            founded_by: "did:plc:alice",
            channel_id: channel,
            joiner_did: joiner,
            mode: AdmitMode::Gate,
            issuer: "gate-fp",
            rules_version: 1,
            not_before: 1_000,
            not_after: 2_000,
        }
    }

    #[test]
    fn a_capability_is_named_by_what_it_says_and_by_nothing_else() {
        // ⚡⚡ Two capabilities agreeing on every signed field are **one** capability, and two that
        // disagree anywhere can never share a name. That is the whole of what the sixteen random
        // bytes were supposed to provide, minus the part where the issuer chose it.
        let a = cap("did:plc:zzz", "chan");
        assert_eq!(
            capability_id(&a),
            capability_id(&cap("did:plc:zzz", "chan"))
        );

        for different in [
            cap("did:plc:yyy", "chan"),
            cap("did:plc:zzz", "other"),
            AdmitCapability {
                mode: AdmitMode::Invite,
                ..cap("did:plc:zzz", "chan")
            },
            AdmitCapability {
                issuer: "another-gate",
                ..cap("did:plc:zzz", "chan")
            },
            AdmitCapability {
                rules_version: 2,
                ..cap("did:plc:zzz", "chan")
            },
            AdmitCapability {
                not_after: 2_001,
                ..cap("did:plc:zzz", "chan")
            },
        ] {
            assert_ne!(capability_id(&a), capability_id(&different));
        }
    }

    #[test]
    fn a_capability_verifies_only_under_the_key_that_issued_it() {
        let gate = key(1);
        let stranger = key(2);
        let c = cap("did:plc:zzz", "chan");
        let sig = sign_capability(&gate, &c);

        verify_capability(&gate.public_bytes(), &c, &sig).unwrap();
        assert_eq!(
            verify_capability(&stranger.public_bytes(), &c, &sig).err(),
            Some(CryptoError::BadSignature)
        );
        // ⚡ And a capability for somebody else is not this one, however good the signature is.
        assert_eq!(
            verify_capability(&gate.public_bytes(), &cap("did:plc:yyy", "chan"), &sig).err(),
            Some(CryptoError::BadSignature)
        );
    }

    #[test]
    fn a_redemption_names_one_transition_and_will_not_travel() {
        let joiner = key(3);
        let base = Redemption {
            v: 1,
            founded_by: "did:plc:alice",
            channel_id: "chan",
            joiner_did: "did:plc:zzz",
            capability_id: "cap-1",
            previous_branch_id: "branch-1",
            epoch_number: 2,
            next_member_set_hash: "set-2",
            issued_at: 1_500,
        };
        let sig = sign_redemption(&joiner, &base);
        verify_redemption(&joiner.public_bytes(), &base, &sig).unwrap();

        // ⛔ Every coordinate is load-bearing: the same signature over a different predecessor, a
        // different height or a different resulting membership is not a signature at all.
        for moved in [
            Redemption {
                previous_branch_id: "branch-2",
                ..base
            },
            Redemption {
                epoch_number: 3,
                ..base
            },
            Redemption {
                next_member_set_hash: "set-3",
                ..base
            },
            Redemption {
                capability_id: "cap-2",
                ..base
            },
        ] {
            assert_eq!(
                verify_redemption(&joiner.public_bytes(), &moved, &sig).err(),
                Some(CryptoError::BadSignature)
            );
        }
    }

    #[test]
    fn a_capability_and_a_redemption_never_stand_in_for_each_other() {
        // ⚠ Two heads over overlapping coordinates, and this is why there are two: one head would
        // let a document signed as permission be spent as an entry, or the reverse.
        let signer = key(4);
        let c = cap("did:plc:zzz", "chan");
        let r = Redemption {
            v: 1,
            founded_by: "did:plc:alice",
            channel_id: "chan",
            joiner_did: "did:plc:zzz",
            capability_id: "cap-1",
            previous_branch_id: "branch-1",
            epoch_number: 2,
            next_member_set_hash: "set-2",
            issued_at: 1_500,
        };
        assert_ne!(
            capability_signing_transcript(&c),
            redemption_signing_transcript(&r)
        );
        let cap_sig = sign_capability(&signer, &c);
        assert_eq!(
            verify_redemption(&signer.public_bytes(), &r, &cap_sig).err(),
            Some(CryptoError::BadSignature)
        );
    }
}
