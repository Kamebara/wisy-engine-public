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
//!   height and no predecessor**, so it survives a delay and a **rebase** — which is what makes a
//!   portable admission ([[D62.1]]) re-mintable by the joiner alone, with nobody online.
//!
//!   ⚠⚠ **It does not survive a rotation, and an earlier draft of this sentence said it did.** A
//!   capability is good for exactly as long as the authority that signed it is still the authority: a
//!   gate capability dies when the gate key is rotated out of the policy, and an invite capability dies
//!   when the issuer's identity key is rotated or their `mayAdmit` is taken away. ⇒ *outstanding
//!   invitations are reissued after a rotation*, which is the honest cost of the alternative being
//!   worse — see [`AdmitCapability::issuer_signing_fp`].
//!
//!   ⛔ **And it must survive everything else, which the first attempt at that sentence did not
//!   allow.** The field naming the issuer's key was an `issuerIdentityRecordId`, and a record id is a
//!   hash of a whole identity record — device list, `identitySeq` and all. A member who adds a phone
//!   or revokes a laptop publishes a *new record id with the same signing key*, so binding to it would
//!   have cancelled every outstanding invitation on a hardware change: a rule about **authority**
//!   answered with a fact about **inventory**. ⇒ the field is the signing key's own fingerprint.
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

/// The only capability format this build reads.
///
/// ⚡ A version field nothing compares is [[D64.1]]'s fault in miniature: an unread field in a security
/// structure is one a reader eventually mistakes for a checked one. ⇒ an unknown version is a **named
/// refusal**, not a document read under rules it never claimed.
pub const CAPABILITY_VERSION: u16 = 1;

/// The only redemption format this build reads. ⓘ Separate from [`CAPABILITY_VERSION`] because the two
/// documents are separately revisable — sharing a constant would be sharing a fate they do not have.
pub const REDEMPTION_VERSION: u16 = 1;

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
    /// **Which key of the issuer's** signed it: the Base64 SHA-256 of that Ed25519 signing public key
    /// — [`crate::identity::Fingerprints::signing`] — and empty for [`AdmitMode::Gate`], where the
    /// issuer *is* a key and publishes no identity record at all.
    ///
    /// ⚠⚠ **A DID does not name a key, and an invite signed by "the issuer" is a document with two
    /// wrong readings.** Verify under the issuer's *current* key and a rotation kills every invitation
    /// outstanding — including ones the issuer is still standing behind. Accept **any** key the DID
    /// ever held and a stolen retired key writes fresh invitations and backdates them into a window
    /// that has not closed, for ever. ⇒ the capability says which key, so neither reading is available:
    /// it is checked against the key the issuer's **current, verified, non-retired** identity record
    /// publishes, and against no other.
    ///
    /// ⛔ **A fingerprint, and the first draft of this field was a record id.** They are not two
    /// spellings of one thing: [`crate::wire::identity_record_id`] hashes the record's whole signed
    /// transcript, `device_keys` and `identity_seq` included, so *adding a phone* mints a new record id
    /// while the signing key is untouched. Binding an invitation to that would revoke every outstanding
    /// one on a hardware change — **over-binding**, and precisely the rule one paragraph up says must
    /// not happen. ⇒ this names the key, which is the thing whose change is the rotation.
    ///
    /// ⛔ **And it is not `identityFp`, which this was called for one commit.** That name is taken, by
    /// [`crate::identity::Fingerprints::identity`] — a hash over the DID, the suite, the version and
    /// **both** public keys — so a field carrying `Fingerprints::signing` under it is a value whose own
    /// name points at a different, defined one. ⓘ A reader comparing the wrong fingerprint of the two
    /// gets a mismatch on every honest invitation, and the name is what would have told them.
    ///
    /// ⚡ A retired historical key still reads old messages — that is what forward secrecy's key
    /// retention is for — and it authorises **no new admission**. The two are different questions and
    /// this is where they stop sharing an answer.
    ///
    /// ⓘ And it needs no locator, which retires [[D64.3]]'s hint for this one path: a fingerprint says
    /// *which authority*, and the issuer's current verified record supplies the key. Nothing has to be
    /// found by the name.
    pub issuer_signing_fp: &'a str,
    /// The admission arithmetic this was issued under.
    ///
    /// ⚡ Compared against the **predecessor's** `rulesVersion`, so a capability issued under one
    /// arithmetic is never redeemed under another.
    pub rules_version: u16,
    /// The start of the window, judged against the **bundle's signed instant**.
    ///
    /// ⚠⚠ **Both ends are bounded by [`crate::instant::MAX_INSTANT`], and the ruling named only
    /// `notAfter`.** That is this module's call, stated so it can be struck: the argument is about an
    /// **instant being representable**, not about the end of a window, so a `notBefore` above the bound
    /// is the identical document that cannot be read back — and a rule that catches one of two
    /// identical cases is one somebody later has to discover.
    pub not_before: u64,
    /// The end of the window. ⚠ The only revocation a gate capability has short of rotating the gate:
    /// whether a code has been redeemed before needs agreement about the set of redemptions, which is
    /// the consensus this protocol refuses to build.
    pub not_after: u64,
    /// Which signing-authority rule the **issuer's** signature is judged under
    /// ([`crate::delegation::rule_for`]), or `None` for the identity-only rule.
    ///
    /// ⚡ Not the same number as [`Self::v`] beside it, and deliberately a second field. `v` is the
    /// capability's *shape*; this is *who may have signed this shape*. Folding them would mean every
    /// later change to either one moved the other, and a reader could no longer say which of the two
    /// it does not implement.
    ///
    /// ⓘ Under [`AdmitMode::Gate`] the signer is the gate's own key rather than an account, so this
    /// is always `None` there: there is no identity record to delegate from.
    pub authority_version: Option<u16>,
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
        .text(c.issuer_signing_fp)
        .u64(c.rules_version as u64)
        .u64(c.not_before)
        .u64(c.not_after)
        .declared_authority(c.authority_version)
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
    // ⛔ **No `issuedAt`, and it was here.** It was in the signing transcript and read by no decision:
    // the window is the capability's and is judged against the bundle's signed instant, so an instant
    // *the joiner chooses* proves no new fact — it is a value a reader eventually mistakes for a
    // checked one, which is the same fault `EngineLocatedBundle` was deleted for (D64.1). ⇒ removed
    // rather than enforced, because there is nothing to enforce it against.
    /// Which signing-authority rule the **joiner's** signature is judged under, or `None` for the
    /// identity-only rule.
    ///
    /// ⚡ Carried separately from the capability's, because they are two parties. An invitation
    /// issued by somebody's laptop can be redeemed by a joiner who has only ever had one key, and a
    /// single field would force the two halves of an admission to agree about a rule neither is
    /// stating on the other's behalf.
    pub authority_version: Option<u16>,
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
        .declared_authority(r.authority_version)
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
    use crate::wire::{DeviceListEntry, IdentityHeader};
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
            issuer_signing_fp: "",
            rules_version: 1,
            not_before: 1_000,
            not_after: 2_000,
            authority_version: None,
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

        // ⚡⚡ **Which key signed it is part of what it says.** One issuer under two signing keys is two
        // capabilities — without that, a field that exists precisely to distinguish a live key from a
        // retired one would be invisible to the id, and a redemption naming one could be answered with
        // the other.
        assert_ne!(
            capability_id(&invite("fp-of-key-1")),
            capability_id(&invite("fp-of-key-2"))
        );
    }

    fn invite(fp: &str) -> AdmitCapability<'_> {
        AdmitCapability {
            mode: AdmitMode::Invite,
            issuer: "did:plc:bbb",
            issuer_signing_fp: fp,
            ..cap("did:plc:zzz", "chan")
        }
    }

    #[test]
    fn adding_a_device_does_not_touch_an_outstanding_invitation() {
        // ⛔ **The over-binding, shown as the thing it would have broken.** The first draft of this
        // field was an `issuerIdentityRecordId`, and a record id is a hash of the record's whole signed
        // transcript — device list and `identitySeq` included. So an issuer who adds a phone publishes
        // a **new record id under the same signing key**, and every invitation they had outstanding
        // would have stopped verifying: an authority question answered with an inventory fact.
        let signing = key(11);
        let ecdh = [4u8; 65];
        let fps = crate::identity::fingerprints_from_public(
            "did:plc:bbb",
            &ecdh,
            &signing.public_bytes(),
        );

        let record = |seq: u64, devices: &[DeviceListEntry]| {
            crate::wire::identity_record_id(&IdentityHeader {
                did: "did:plc:bbb",
                handle: None,
                version: 2,
                suite: "wisy-identity-v2",
                ecdh_public: &ecdh,
                signing_public: &signing.public_bytes(),
                fingerprints: &fps,
                created_at: "2026-08-07T00:00:00Z",
                rotated_at: None,
                rotation: None,
                identity_seq: seq,
                device_keys: devices,
                key_version: None,
                authority_version: None,
            })
        };
        let device = |key_id| DeviceListEntry {
            key_id,
            revoked_at: None,
        };

        // ⚡ The premise, asserted rather than assumed: the record id **does** move on a device change.
        assert_ne!(
            record(1, &[device("key-laptop")]),
            record(2, &[device("key-laptop"), device("key-phone")]),
            "a device change mints a new identity record id"
        );

        // ⇒ and the fingerprint does not, so the capability is the same capability: same id, and the
        // signature made before the phone existed still verifies after it.
        let c = invite(&fps.signing);
        let sig = sign_capability(&signing, &c);
        assert_eq!(capability_id(&c), capability_id(&invite(&fps.signing)));
        verify_capability(&signing.public_bytes(), &c, &sig).unwrap();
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
            authority_version: None,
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
            authority_version: None,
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
