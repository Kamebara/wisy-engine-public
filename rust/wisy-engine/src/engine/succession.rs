//! What an account's **own key line** says about a collection head and about a rotation.
//!
//! ⚡⚡ **This is the layer where a string on a record becomes a fact about an account.**
//! `wisy_protocol::authz` can say a head's signature is intact under a key it was handed; it cannot say
//! that key is the account's, because verifying an identity record is this crate's. ⇒ the two types
//! here are what a `wisy-social` answer is allowed to be built from, and neither of them can be
//! asserted.
//!
//! ## ⛔⛔ [`EngineCollectionHead`] — public and sealed, one verification
//!
//! [`HeadRepresentation`] is in the signed transcript and changes **nothing** about how a head is
//! checked: the commitment function, the count, the signature and the binding to a proved signer are
//! identical either way. What the marker buys is that a sealed head and a public head over one
//! collection can never be silently compared — they commit to different id strings, and a reader that
//! folded them would read *these do not match* as tampering rather than as two different questions.
//!
//! ## ⛔⛔ [`VerifiedRotationCheckpoint`] — the one thing a retired key cannot author
//!
//! [[Q39]]'s ruling. Old authority statements do **not** die merely because the issuer rotated, and
//! they do not automatically survive either. A statement stays in force if a head the **successor**
//! signed for carries it forward. Three facts are established here and none of them by the caller:
//!
//! | | checked against |
//! |---|---|
//! | the retiring half was signed by the position it names | that position's proved signer |
//! | the accepting half was signed by the position it names | that position's proved signer |
//! | those two positions are **consecutive** in one account's line | the walked line itself |
//!
//! ⚠⚠ **Consecutive, not merely ordered.** A checkpoint from position 1 to position 5 would let a key
//! retired four rotations ago hand its heads to the current one, skipping every ceremony in between —
//! which is the backdating hole with extra steps. ⓘ An account that rotates three times needs three
//! checkpoints, and each is signed at the moment it is the live one.
//!
//! ⛔ Nothing here reads a clock, a `rotatedAt`, or a DID equality. Continuity is the successor's
//! signature or it is nothing.

use super::*;
use wisy_protocol::authz::{
    check_head_artefact, check_succession_artefact, AcceptedHead, AuthzRefusal, CollectionHead,
    HeadRepresentation, SignatureCheckedHead, SuccessionCheckpoint,
};

/// A collection head **proved** to have been signed by the account it names, at a position of that
/// account's own identity line.
///
/// ⛔⛔ **Private fields, one producer, and the producer is a walk.** There is no way to build one from
/// a DID and a revision — that shape is the whole defect [`VerifiedSigner`] exists to remove, and it
/// would be reintroduced here the moment this type could be typed out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineCollectionHead {
    checked: SignatureCheckedHead,
    signer_seq: u64,
    signer_is_current: bool,
}

impl EngineCollectionHead {
    /// The account whose collection this is — **proved**, not read off the record.
    pub fn owner(&self) -> &str {
        self.checked.owner()
    }
    /// This head's derived name.
    pub fn id(&self) -> &str {
        self.checked.id()
    }
    /// Which collection.
    pub fn collection(&self) -> &[String] {
        self.checked.collection()
    }
    /// The monotonic position.
    pub fn revision(&self) -> u64 {
        self.checked.revision()
    }
    /// The head this one continues.
    pub fn previous(&self) -> Option<&str> {
        self.checked.previous()
    }
    /// How many ids it commits to.
    pub fn count(&self) -> u64 {
        self.checked.count()
    }
    /// Whether the committed ids are public or sealed.
    pub fn representation(&self) -> HeadRepresentation {
        self.checked.representation()
    }
    /// Which position of the owner's line signed it.
    pub fn signer_seq(&self) -> u64 {
        self.signer_seq
    }
    /// Whether that position is still the one the account signs with.
    ///
    /// ⚠ A retired signer's head is **not** refused here. It is history, and whether it is *in force*
    /// is a checkpoint question one layer up — refusing it at this depth would lose an account's whole
    /// past at every rotation.
    pub fn signer_is_current(&self) -> bool {
        self.signer_is_current
    }
    /// The signature-checked half, for a consumer that needs the commitment.
    pub fn checked(&self) -> &SignatureCheckedHead {
        &self.checked
    }
}

/// Verify a collection head against an account's proved identity line.
///
/// ⛔ Three comparisons, and dropping any one is silent: the DID on the record must be the line's, the
/// key that signed must be that position's, and the record must name the position it was signed at.
/// The third is what stops a head signed at position 1 being presented as position 4's work.
pub fn engine_collection_head(
    head: &CollectionHead,
    signature: &[u8; 64],
    signers: &[VerifiedSigner],
) -> std::result::Result<EngineCollectionHead, AuthzRefusal> {
    let signer = signers
        .iter()
        .find(|s| s.did() == head.owner && s.identity_seq() == head.signer_seq)
        .ok_or(AuthzRefusal::WrongIssuer)?;
    // ⚠⚠ The record names the identity record it was signed under. Comparing it is what makes
    // `signer_seq` a fact rather than a hint — without it the field is a number the signer chose and
    // the line lookup above would accept whichever position the signer pointed at.
    if signer.identity_record_id() != head.signer_record_id {
        return Err(AuthzRefusal::WrongIssuer);
    }
    let checked = check_head_artefact(head, signature, signer.signing_public())?;
    Ok(EngineCollectionHead {
        checked,
        signer_seq: signer.identity_seq(),
        signer_is_current: signer.is_current(),
    })
}

/// A rotation checkpoint **proved** to join two consecutive positions of one account's line.
///
/// ⓘ It answers exactly one question, and the question is not *is this statement good*: it is *which
/// collection heads did the key at position N hand forward to the key at position N+1*.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRotationCheckpoint {
    account: String,
    from_seq: u64,
    to_seq: u64,
    heads: Vec<AcceptedHead>,
}

impl VerifiedRotationCheckpoint {
    /// Whose rotation.
    pub fn account(&self) -> &str {
        &self.account
    }
    /// The position left behind.
    pub fn from_seq(&self) -> u64 {
        self.from_seq
    }
    /// The position taken up.
    pub fn to_seq(&self) -> u64 {
        self.to_seq
    }
    /// Every collection head carried forward.
    pub fn heads(&self) -> &[AcceptedHead] {
        &self.heads
    }

    /// The head this checkpoint carries forward for `collection`, if it carries one at all.
    ///
    /// ⛔⛔ **`None` is not an empty collection.** It means the rotation did not hand this collection
    /// forward, which is [`AuthzRefusal::RecoveryRequired`] and never an absence of records. The two
    /// readings differ by an account's entire authority.
    pub fn carried(&self, collection: &[String]) -> Option<&AcceptedHead> {
        self.heads.iter().find(|h| h.collection == collection)
    }
}

/// Verify both halves of a rotation checkpoint against an account's proved identity line.
///
/// ⛔ Refuses unless the two positions are **consecutive**: a checkpoint that skips a rotation would
/// let a long-retired key hand its heads straight to the current one, which is the backdating this
/// ceremony exists to close.
pub fn verify_rotation_checkpoint(
    c: &SuccessionCheckpoint,
    retiring: &[u8; 64],
    accepting: &[u8; 64],
    signers: &[VerifiedSigner],
) -> std::result::Result<VerifiedRotationCheckpoint, AuthzRefusal> {
    let at = |seq: u64, record_id: &str| -> std::result::Result<&VerifiedSigner, AuthzRefusal> {
        let signer = signers
            .iter()
            .find(|s| s.did() == c.account && s.identity_seq() == seq)
            .ok_or(AuthzRefusal::WrongIssuer)?;
        if signer.identity_record_id() != record_id {
            return Err(AuthzRefusal::WrongIssuer);
        }
        Ok(signer)
    };
    let from = at(c.from_seq, c.from_record_id)?;
    let to = at(c.to_seq, c.to_record_id)?;

    // ⛔⛔ Consecutive in the walked line, which is a stronger statement than `to_seq > from_seq`: the
    // line's own sequence numbers need not be dense, so *the next record* is the fact and the
    // arithmetic is not.
    if from.retired_at_seq() != Some(to.identity_seq()) {
        return Err(AuthzRefusal::ChainBroken);
    }

    let checked = check_succession_artefact(
        c,
        retiring,
        from.signing_public(),
        accepting,
        to.signing_public(),
    )?;
    Ok(VerifiedRotationCheckpoint {
        account: checked.account().to_string(),
        from_seq: checked.from_seq(),
        to_seq: checked.to_seq(),
        heads: checked.heads().to_vec(),
    })
}
