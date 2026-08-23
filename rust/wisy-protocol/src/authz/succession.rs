//! The rotation checkpoint: **what a retiring key hands forward, signed by the key that replaces it.**
//!
//! ## ⛔⛔ Why no field inside a statement could ever have done this
//!
//! [[Q39]]'s first option was a position field — write the `identitySeq` the statement was signed at
//! into the statement, and a reader can tell a live signature from a backdated one. It does not work,
//! and the measurement is in `wisy-social/tests/heads.rs`: **a transcript is a function of its fields
//! alone**, so a retired key signing the same statement after a rotation produces *byte-identical*
//! bytes to the honest one, and a position it never held is no harder to write than the true one. No
//! field a signer chooses can date that signer's own signature.
//!
//! ⇒ the binding has to come from something the retired key **cannot author afterwards**, and there is
//! exactly one such thing: a signature under the **successor's** key. That is this module.
//!
//! ## ⚡⚡ O(collections), not O(statements)
//!
//! The obvious alternative is for the successor to re-sign every statement the account ever made,
//! which is unbounded and grows for ever. A checkpoint commits to one **head per collection**, so it
//! is proportional to how many collections an account keeps — a handful — and it is signed once, at
//! the rotation, rather than chased afterwards.
//!
//! ⓘ It inherits that option's real weakness: whatever the account has lost, it cannot hand forward.
//! ⚡ What changes is that the loss becomes **visible** — a collection absent from the checkpoint is
//! absent, and a reader can say *this needs recovery* rather than silently reading stale authority as
//! current. That distinction is [`super::AuthzRefusal::RecoveryRequired`], and it is the whole reason
//! the variant exists.
//!
//! ## ⛔⛔ Both halves, and neither alone is a checkpoint
//!
//! | half | signed by | what it establishes |
//! |---|---|---|
//! | [`SuccessionCheckpoint`] | the **retiring** key | *these are the heads I was holding when I stopped* |
//! | the acceptance | the **successor** key | *and I, who exist only after the rotation, take them* |
//!
//! ⚠⚠ The retiring half alone proves nothing about **when** it was written, for exactly the reason at
//! the top of this file. The acceptance alone proves nothing about **what** was held, because the
//! successor is not the party who held it. ⇒ two heads in [`crate::info`], two signatures, and a
//! verifier that has both or has nothing.
//!
//! ## ⓘ Deliberately not here
//!
//! Whether the two keys really are one account's consecutive positions — that needs a verified
//! identity line, which is `wisy_engine`'s. This module carries bytes and signatures; it never learns
//! whose they are.

use super::{check_text, check_version, AuthzRefusal, MAX_SCOPE_DEPTH};
use crate::framing::transcript;
use crate::info::{authz_succession_accept_domain, authz_succession_domain};
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// The most collections one checkpoint may hand forward.
///
/// ⚠ A verifier bound, not an issuer's preference. An account with more collections than this cannot
/// rotate in one checkpoint, which is a refusal rather than an unbounded walk over somebody's input.
pub const MAX_ACCEPTED_HEADS: usize = 64;

/// One collection head a retiring key hands forward.
///
/// ⚡ The head's **derived id**, not merely its revision. A revision number alone would let any head at
/// that height be presented as the accepted one — including one the retired key signs afterwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedHead {
    /// Which collection, outermost segment first.
    pub collection: Vec<String>,
    /// That head's monotonic position.
    pub revision: u64,
    /// That head's derived id — see [`super::head_id`].
    pub head_id: String,
}

impl AcceptedHead {
    fn check(&self) -> Result<(), AuthzRefusal> {
        if self.collection.is_empty() || self.collection.len() > MAX_SCOPE_DEPTH {
            return Err(AuthzRefusal::ScopeTooLarge);
        }
        for segment in &self.collection {
            check_text("accepted.collection", segment)?;
        }
        check_text("accepted.headId", &self.head_id)
    }
}

/// The retiring half of a rotation checkpoint.
pub struct SuccessionCheckpoint<'a> {
    /// Format version — see [`super::AUTHZ_VERSION`].
    pub v: u16,
    /// The account. ⓘ One account throughout — a rotation changes the key and never the DID, which is
    /// the entire difficulty this ceremony exists for.
    pub account: &'a str,
    /// The identity record being left behind, by derived id.
    pub from_record_id: &'a str,
    /// Its position in the account's line.
    pub from_seq: u64,
    /// The identity record being taken up, by derived id.
    pub to_record_id: &'a str,
    /// Its position.
    pub to_seq: u64,
    /// Every collection head this key hands forward.
    ///
    /// ⛔⛔ **Ordered as given and signed as given.** Sorting here would be a verifier deciding what a
    /// signature covered after it was made — the rule [`crate::policy::Policy::excluded`] states, and
    /// the opposite of [`super::live_set_commitment`]'s, which is a commitment over a *set* by
    /// definition. ⓘ Duplicate collections are refused rather than reconciled.
    pub heads: &'a [AcceptedHead],
    /// Which signing-authority rule the signatures are judged under, or `None`.
    pub authority_version: Option<u16>,
}

/// Whether a checkpoint is a shape this build reads, judged before any signature.
pub fn check_succession(c: &SuccessionCheckpoint) -> Result<(), AuthzRefusal> {
    check_version(c.v)?;
    check_text("succession.account", c.account)?;
    check_text("succession.fromRecordId", c.from_record_id)?;
    check_text("succession.toRecordId", c.to_record_id)?;
    // ⛔ A checkpoint that goes backwards or stands still is not a rotation. The line's own walk
    // enforces strict increase; this says the checkpoint agrees with it before anything is compared.
    if c.to_seq <= c.from_seq {
        return Err(AuthzRefusal::Malformed("succession.toSeq"));
    }
    if c.from_record_id == c.to_record_id {
        return Err(AuthzRefusal::Malformed("succession.toRecordId"));
    }
    if c.heads.len() > MAX_ACCEPTED_HEADS {
        return Err(AuthzRefusal::ScopeTooLarge);
    }
    for head in c.heads {
        head.check()?;
    }
    // ⛔⛔ One entry per collection. Two entries naming one collection at different revisions is a
    // checkpoint that says two things, and a reader picking between them would be ranking rivals.
    for (at, head) in c.heads.iter().enumerate() {
        if c.heads[..at]
            .iter()
            .any(|h| h.collection == head.collection)
        {
            return Err(AuthzRefusal::AmbiguousAuthority);
        }
    }
    Ok(())
}

fn body(c: &SuccessionCheckpoint, domain: &str) -> Vec<u8> {
    let w = transcript(domain)
        .u64(c.v as u64)
        .text(c.account)
        .text(c.from_record_id)
        .u64(c.from_seq)
        .text(c.to_record_id)
        .u64(c.to_seq)
        .u64(c.heads.len() as u64);
    c.heads
        .iter()
        .fold(w, |w, h| {
            w.texts(&h.collection).u64(h.revision).text(&h.head_id)
        })
        .declared_authority(c.authority_version)
        .into_bytes()
}

/// The bytes the **retiring** key signs.
pub fn succession_signing_transcript(c: &SuccessionCheckpoint) -> Vec<u8> {
    body(c, authz_succession_domain())
}

/// The bytes the **successor** signs — the same fields under a different head, plus the retiring
/// signature itself.
///
/// ⚡⚡ **The retiring signature is inside what the successor signs**, so the acceptance is over *this
/// particular* handover rather than over its contents. Without it, one acceptance would cover every
/// retiring signature the old key ever made over the same fields, and the old key could produce a
/// second one at leisure.
pub fn succession_accept_transcript(c: &SuccessionCheckpoint, retiring: &[u8; 64]) -> Vec<u8> {
    let mut bytes = body(c, authz_succession_accept_domain());
    bytes.extend_from_slice(&transcript("").field(retiring).into_bytes());
    bytes
}

/// Sign the retiring half.
pub fn sign_succession(retiring: &Ed25519KeyPair, c: &SuccessionCheckpoint) -> [u8; 64] {
    retiring.sign(&succession_signing_transcript(c))
}

/// Sign the accepting half, over the retiring signature.
pub fn accept_succession(
    successor: &Ed25519KeyPair,
    c: &SuccessionCheckpoint,
    retiring: &[u8; 64],
) -> [u8; 64] {
    successor.sign(&succession_accept_transcript(c, retiring))
}

/// A checkpoint whose **both** signatures verified under the two keys they were checked against.
///
/// ⛔⛔ Not authority evidence. Whether those two keys are one account's consecutive identity
/// positions is `wisy_engine`'s to establish, and until it has, this is two good signatures by
/// somebody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheckedCheckpoint {
    account: String,
    from_record_id: String,
    from_seq: u64,
    to_record_id: String,
    to_seq: u64,
    heads: Vec<AcceptedHead>,
    retiring_key: [u8; 32],
    successor_key: [u8; 32],
}

impl SignatureCheckedCheckpoint {
    /// The account it names.
    pub fn account(&self) -> &str {
        &self.account
    }
    /// The identity record left behind.
    pub fn from_record_id(&self) -> &str {
        &self.from_record_id
    }
    /// Its position.
    pub fn from_seq(&self) -> u64 {
        self.from_seq
    }
    /// The identity record taken up.
    pub fn to_record_id(&self) -> &str {
        &self.to_record_id
    }
    /// Its position.
    pub fn to_seq(&self) -> u64 {
        self.to_seq
    }
    /// The heads handed forward.
    pub fn heads(&self) -> &[AcceptedHead] {
        &self.heads
    }
    /// The key that signed the retiring half.
    pub fn retiring_key(&self) -> &[u8; 32] {
        &self.retiring_key
    }
    /// The key that signed the acceptance.
    pub fn successor_key(&self) -> &[u8; 32] {
        &self.successor_key
    }
}

/// Read a checkpoint and check **both** halves.
///
/// ⛔ There is deliberately no single-half variant. A function that verified the retiring signature and
/// left the acceptance to the caller would be the position field all over again, one call along.
pub fn check_succession_artefact(
    c: &SuccessionCheckpoint,
    retiring: &[u8; 64],
    retiring_key: &[u8; 32],
    accepting: &[u8; 64],
    successor_key: &[u8; 32],
) -> Result<SignatureCheckedCheckpoint, AuthzRefusal> {
    check_succession(c)?;
    // ⛔ A checkpoint both halves of which are the same key is not a ceremony — it is one party
    // asserting its own succession, which is what the successor's signature exists to rule out.
    if retiring_key == successor_key {
        return Err(AuthzRefusal::WrongIssuer);
    }
    verify(retiring_key, &succession_signing_transcript(c), retiring)
        .map_err(|_| AuthzRefusal::SignatureInvalid)?;
    verify(
        successor_key,
        &succession_accept_transcript(c, retiring),
        accepting,
    )
    .map_err(|_| AuthzRefusal::SignatureInvalid)?;
    Ok(SignatureCheckedCheckpoint {
        account: c.account.to_string(),
        from_record_id: c.from_record_id.to_string(),
        from_seq: c.from_seq,
        to_record_id: c.to_record_id.to_string(),
        to_seq: c.to_seq,
        heads: c.heads.to_vec(),
        retiring_key: *retiring_key,
        successor_key: *successor_key,
    })
}
