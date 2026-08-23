//! A **coverage witness**, and what a rotation carried forward — the two things a definitive negative
//! and a retired key's authority respectively rest on.
//!
//! ## ⛔⛔ A witness is a derived bundle, never a second authority record
//!
//! [[Q34]]'s ruling, in as many words: do not mint a second authoritative record family merely because
//! a proof is needed. ⇒ [`VerifiedCoverage`] is a **signed head plus the material a verifier
//! recomputes from**, and it publishes nothing. A reader that already fetched a collection and its
//! head holds everything the proof is made of.
//!
//! ⓘ v1 recomputes the whole canonical enumeration. A compact Merkle non-membership proof can replace
//! that later **without touching authority semantics**, because the semantics are *this head commits
//! to this set* and how a reader checks that sits inside no signature.
//!
//! ## ⚡⚡ What a definitive negative actually costs
//!
//! Measured on the evaluator's own short-circuits, `tests/heads.rs`:
//!
//! | | a definitive **no** needs |
//! |---|---|
//! | `AllOf` | **one** branch decided no ⇒ one named issuer's current proof |
//! | `AnyOf` | **every** branch decided ⇒ every named issuer's |
//!
//! ⚡ Finite only because a leaf names a specific issuer — a second reason [[Q35]] was right to refuse
//! an *any issuer* expression, which would put a definitive negative out of reach by construction.
//!
//! ## ⛔⛔ And where a definitive negative must stay impossible
//!
//! A head can only ever be signed by the account whose repository it lives in. ⇒ an authority-owned
//! registry is provable exactly when the **authority writes it itself**; where the set is spread
//! across other accounts' repositories, nobody can sign for all of it and the honest answer is
//! permanently [`crate::Verdict::Undecided`]. ⓘ That is the same boundary as the atomicity one — see
//! [`crate::MutationPlan`] — and it is not a coincidence: both are *one commit, one repository*.
//!
//! ## ⛔⛔ [`CarriedForward`] — what a retired key still speaks for
//!
//! [[Q39]]'s ruling built out. A statement signed at a retired position is in force only if a
//! rotation checkpoint the **successor** signed carries the collection it lives in, **and** the
//! statement's own derived id is inside the head that checkpoint names. Two halves, and the second is
//! not decoration: without it, the checkpoint would carry a collection rather than its contents, and a
//! retired key could add to that collection afterwards.

use wisy_engine::{EngineCollectionHead, VerifiedRotationCheckpoint};
use wisy_protocol::authz::{coverage_unit, AuthzRefusal, CoverageDomain, CoverageUnit};

/// A proof that one issuer's collection of one kind was enumerated to the end, within a stated domain.
///
/// ⛔⛔ **Private field, one producer.** The unit inside carries an issuer, and a caller who could type
/// one out could earn a definitive negative about anybody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCoverage {
    unit: CoverageUnit,
}

impl VerifiedCoverage {
    /// The proof, in the shape an evaluation reads.
    pub fn unit(&self) -> &CoverageUnit {
        &self.unit
    }
    /// Whose collection was enumerated.
    pub fn issuer(&self) -> &str {
        self.unit.issuer()
    }
    /// Which kind of statement.
    pub fn kind(&self) -> &str {
        self.unit.kind()
    }
    /// The head revision it was proved at.
    pub fn revision(&self) -> u64 {
        self.unit.revision()
    }
}

/// Build a coverage witness from a head this reader proved and the ids it actually enumerated.
///
/// ## ⚡⚡ Why this takes an Engine-proved head and not a [`VerifiedCollectionHead`]
///
/// A [`VerifiedCollectionHead`] is bound to the **Space authority**, which is right for the
/// authority's own collections and wrong here. A policy leaf names *whichever issuer's word counts*,
/// and that issuer is usually not the Space's founder — so a coverage proof about them is over
/// **their own** repository. What has to be established is that the head's owner really is that
/// account, which is precisely what [`wisy_engine::engine_collection_head`] proves and nothing else
/// does.
///
/// ⛔ Refused, never weakened, when the enumeration and the head's commitment or count disagree. A
/// witness that is *nearly* complete is exactly the thing that must not earn a definitive negative.
///
/// ⛔⛔ And refused when the head was signed by a key its account has retired. [[Q39]] applies here
/// exactly as it does to a policy: a retired key's head is in force only through a rotation the
/// successor signed, and that path is [`carried_forward`] rather than this one — otherwise a rotated
/// account's stale head would keep earning definitive negatives for ever.
pub fn verified_coverage(
    head: &EngineCollectionHead,
    kind: impl Into<String>,
    domain: CoverageDomain,
    enumerated: &[String],
) -> Result<VerifiedCoverage, AuthzRefusal> {
    if !head.signer_is_current() {
        return Err(AuthzRefusal::RecoveryRequired);
    }
    Ok(VerifiedCoverage {
        unit: coverage_unit(head.checked(), kind, domain, enumerated)?,
    })
}

/// What one rotation carried forward for one collection, with the head's own contents proved.
///
/// ⓘ Its shape is a consequence of the ruling rather than a design choice: the checkpoint names a
/// collection **and** a head id, and the head commits to a set — so a proof that a statement survived
/// a rotation is exactly *this checkpoint, this head, these ids.*
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarriedForward {
    collection: Vec<String>,
    from_seq: u64,
    to_seq: u64,
    head_id: String,
    members: Vec<String>,
}

impl CarriedForward {
    /// Which collection was carried.
    pub fn collection(&self) -> &[String] {
        &self.collection
    }
    /// The position that handed it on.
    pub fn from_seq(&self) -> u64 {
        self.from_seq
    }
    /// The position that took it up.
    pub fn to_seq(&self) -> u64 {
        self.to_seq
    }
    /// The head the checkpoint named.
    pub fn head_id(&self) -> &str {
        &self.head_id
    }
    /// Whether a statement of this derived id survived the rotation.
    ///
    /// ⛔⛔ **This is where a backdated statement dies.** A retired key can sign a statement whose
    /// bytes are identical to one it signed while live, and no reader can tell the two apart. What it
    /// cannot do is get that statement's id into a head the **successor** already signed for.
    pub fn holds(&self, statement_id: &str) -> bool {
        self.members.iter().any(|m| m == statement_id)
    }
}

/// Prove what a verified rotation carried forward for one collection.
///
/// ⛔ Three refusals, and each is a different sentence:
///
/// | | |
/// |---|---|
/// | the checkpoint does not name this collection | [`AuthzRefusal::RecoveryRequired`] — the authority did not survive the rotation |
/// | it names a **different** head | [`AuthzRefusal::Superseded`] — this is not the head that was handed on |
/// | the enumeration does not match the head | [`AuthzRefusal::MissingEvidence`] — an incomplete read, not a conclusion about the collection |
pub fn carried_forward(
    checkpoint: &VerifiedRotationCheckpoint,
    head: &EngineCollectionHead,
    enumerated: &[String],
) -> Result<CarriedForward, AuthzRefusal> {
    if head.owner() != checkpoint.account() {
        return Err(AuthzRefusal::WrongIssuer);
    }
    let accepted = checkpoint
        .carried(head.collection())
        .ok_or(AuthzRefusal::RecoveryRequired)?;
    if accepted.head_id != head.id() {
        return Err(AuthzRefusal::Superseded {
            by: accepted.head_id.clone(),
        });
    }
    if !head.checked().covers(enumerated) {
        return Err(AuthzRefusal::MissingEvidence(
            "an enumeration matching the carried head's commitment and count",
        ));
    }
    let mut members: Vec<String> = enumerated.to_vec();
    members.sort();
    members.dedup();
    Ok(CarriedForward {
        collection: head.collection().to_vec(),
        from_seq: checkpoint.from_seq(),
        to_seq: checkpoint.to_seq(),
        head_id: head.id().to_string(),
        members,
    })
}
