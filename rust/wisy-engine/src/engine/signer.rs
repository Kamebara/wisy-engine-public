//! Which key an account signs with, as something the Engine **proves** and nobody asserts.
//!
//! ## ⛔⛔ The hole this module closes
//!
//! Every authorisation artefact in `wisy_protocol::authz` used to be verified like this:
//!
//! ```ignore
//! verify_claim_artefact(&claim, &signature, issuer_public, now, …)
//! ```
//!
//! — where `claim.issuer` is a DID **string on the record** and `issuer_public` is a **key the caller
//! passed**. Nothing anywhere compared them. So Mallory wrote the founder's DID into `issuer`, signed
//! with her own key, handed her own public key in, and the result was a *verified* claim, grant,
//! withdrawal or policy attributed to the founder. Four of them, all green as attacks on `60bea37`;
//! `wisy-social/tests/bypasses.rs` records the verdicts.
//!
//! ⇒ [`VerifiedSigner`] is the missing fact. It says *this key is the one this DID signs with, at this
//! position in its identity line*, and it can only come out of a walk over identity records this engine
//! verified one by one.
//!
//! ## ⚡⚡ The window is a position, not a clock
//!
//! An identity record carries `rotatedAt`, and every timestamp in this workspace is documented as
//! display-only: it is a **claim by the signer**, so deriving *the key was live then* from it would be
//! reading somebody's assertion as a fact about their own authority. What is signed and checkable is
//! [`EngineIdentityRecord::identity_seq`] — monotonic, covered by the record's signature, and
//! continued link by link. ⇒ a signer is live **at its own position and every position up to the next
//! record's**, and [`VerifiedSigner::retired_at_seq`] is where it stops.
//!
//! ⓘ Which makes the honest answer to *may this key sign a new statement* exactly one comparison: is
//! there a later record. Anything finer needs a signed clock, and there is not one.

use super::*;

/// A key that has been **proved** to be one an account signs with.
///
/// ⛔⛔ **Private fields, one producer, and the producer is the walk.** There is no `new`, no
/// `From<(String, [u8; 32])>`, and no public function anywhere that takes a raw DID and a raw key and
/// hands one of these back — that shape is the whole defect this type exists to remove, and adding it
/// back with a careful name would remove nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSigner {
    did: String,
    signing_public: [u8; 32],
    identity_record_id: String,
    identity_fp: String,
    identity_seq: u64,
    retired_at_seq: Option<u64>,
}

impl VerifiedSigner {
    /// The account this key belongs to.
    pub fn did(&self) -> &str {
        &self.did
    }
    /// The key itself.
    pub fn signing_public(&self) -> &[u8; 32] {
        &self.signing_public
    }
    /// The derived id of the identity record that carries it. ⚡ Derived from the verified transcript,
    /// so it names bytes somebody signed rather than a row somebody served.
    pub fn identity_record_id(&self) -> &str {
        &self.identity_record_id
    }
    /// The identity fingerprint at that record — what a Shadow Seal compares.
    pub fn identity_fp(&self) -> &str {
        &self.identity_fp
    }
    /// Where it sits in the account's own line.
    pub fn identity_seq(&self) -> u64 {
        self.identity_seq
    }
    /// The position of the record that replaced it, or `None` while it is the one in force.
    pub fn retired_at_seq(&self) -> Option<u64> {
        self.retired_at_seq
    }
    /// Whether this is the key the account signs with **now**.
    ///
    /// ⚠ A retired key's past signatures stay checkable — that is what makes an account's history
    /// survive a rotation. What it may not do is make a new statement.
    pub fn is_current(&self) -> bool {
        self.retired_at_seq.is_none()
    }
}

/// Verify a DID's whole identity line and answer one proved signer per record, oldest first.
///
/// ⛔⛔ **Complete, genesis first, or nothing** — the same rule the Space founder line already keeps,
/// for the same reason: a partial line cannot tell *this is not the account's key* from *further back
/// than I hold*, and reading the second as the first is how a retired key keeps its authority.
///
/// ⛔ A fork is refused rather than resolved. Two records at one position, or a sequence that does not
/// strictly increase, is a contest — and **ranking rivals is how the identity resolver was broken**
/// (`b70d30a`). A verifier counts and reports.
pub fn verified_signers(line: &[EngineIdentityRecord]) -> Result<Vec<VerifiedSigner>> {
    let first = line.first().ok_or(EngineError::Invalid(
        "an identity line with no records proves nothing about any key",
    ))?;
    if first.rotation.is_some() {
        return Err(EngineError::Invalid(
            "an identity line must start at the record that continues nothing",
        ));
    }
    let did = first.did.clone();

    let mut out: Vec<VerifiedSigner> = Vec::with_capacity(line.len());
    for (at, record) in line.iter().enumerate() {
        if record.did != did {
            return Err(EngineError::Invalid(
                "an identity line must be one account's, and these records name two",
            ));
        }
        let fp = match at {
            0 => verify_identity_record(record)?,
            _ => verify_identity_successor(&line[at - 1], record)?,
        };
        if let Some(previous) = out.last() {
            // ⚡ Strictly increasing. A line that repeats or goes backwards is either two rival records
            // or a replay, and both are contests this must not pick a winner in.
            if record.identity_seq <= previous.identity_seq {
                return Err(EngineError::Invalid(
                    "an identity line's sequence must increase, and this one does not",
                ));
            }
        }
        out.push(VerifiedSigner {
            did: did.clone(),
            signing_public: to_array::<32>(
                &record.signing_public,
                "an identity key must be 32 bytes",
            )?,
            identity_record_id: verified_record_id(record)?,
            identity_fp: fp.identity,
            identity_seq: record.identity_seq,
            retired_at_seq: None,
        });
    }

    // ⓘ Filled in afterwards rather than looked ahead for: the retirement of a key is the *existence*
    // of the next record, which is a fact about the line and not about the record itself.
    for at in 0..out.len().saturating_sub(1) {
        out[at].retired_at_seq = Some(out[at + 1].identity_seq);
    }
    Ok(out)
}

/// The key an account signs with now.
///
/// ⛔ Refuses an unresolved or forked line rather than falling back — see [`verified_signers`].
pub fn current_signer(line: &[EngineIdentityRecord]) -> Result<VerifiedSigner> {
    let mut signers = verified_signers(line)?;
    signers
        .pop()
        .ok_or(EngineError::Invalid("this identity line proves no key"))
}

/// The signer at one position in an account's line — for reading a statement as **history**.
///
/// ⚡ It answers about a key that is very probably retired, and says so through
/// [`VerifiedSigner::is_current`] rather than by refusing. ⓘ What consumes it decides: an artefact
/// producer that makes authorisation evidence refuses a retired signer, and one that reads history
/// does not.
pub fn signer_at_seq(line: &[EngineIdentityRecord], identity_seq: u64) -> Result<VerifiedSigner> {
    verified_signers(line)?
        .into_iter()
        .find(|s| s.identity_seq == identity_seq)
        .ok_or(EngineError::Invalid(
            "this identity line holds no record at that position",
        ))
}
