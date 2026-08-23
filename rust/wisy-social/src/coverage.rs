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
//!
//! ⛔⛔ **One hop is not continuity.** A carriage proves what position *N* handed to position *N+1*. An
//! account at position 3 whose collection was carried `1 → 2` and then dropped at `2 → 3` has **lost**
//! it, and a resolver that found the first hop and stopped would treat a head signed two rotations ago
//! as current authority. ⇒ [`carriage`] walks every adjacency from the signing position to the current
//! one and refuses a gap, an omission or a rival.

use wisy_engine::{EngineCollectionHead, VerifiedRotationCheckpoint};
use wisy_protocol::authz::{AuthzRefusal, CoverageDomain, CoverageUnit};

use crate::artefact::VerifiedClaim;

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

/// What a collection **is** — the fact a caller must not be allowed to assert about somebody else's
/// records.
///
/// ## ⛔⛔ The laundering this closes, and it was live on `05859af`
///
/// The producer used to be `verified_coverage(head, kind, domain, ids)`: a signed head, plus a `kind`
/// and a [`CoverageDomain`] the **caller chose**. Three attacks fell straight out of that, and all
/// three earned a definitive negative — a false *no* about a real authority, which is an authorisation
/// bypass in the direction people forget to look:
///
/// | | |
/// |---|---|
/// | a trusted issuer's head over a **different, empty** collection, declared `kind = membership` | the leaf is decided *no*, and the issuer never filed membership there at all |
/// | the caller holds every committed **id** and no record **bodies** | ids alone say a set has five members, not what any of them says |
/// | a head over one section, declared `WholeCollection` | a narrow survey answering a question about everything above it |
///
/// ⇒ `kind` and `domain` are **fields of the family**, and a family names the collection it is filed
/// in. Nothing a caller passes to [`verified_coverage`] decides what the records mean.
///
/// ## ⛔⛔ There is no public constructor, and that is the honest state of [[Q34]]
///
/// A family is a statement about a **record layout**: *this collection holds this claim kind, and it
/// holds all of them.* That is exactly what Q34 has not ruled on — no NSID, no record name, no filing
/// rule. So there is nothing here for a verifier to check, and inventing one would be the caller's
/// word wearing a type's name.
///
/// ⇒ until a concrete record-family verifier exists, **no `ClaimFamily` can be built outside this
/// crate**, so no [`VerifiedCoverage`] can, so no coverage-derived
/// [`NotAdmitted`](crate::Verdict::NotAdmitted) can reach a product. ⓘ The mechanism stays, verified
/// and reachable in tests, which is what the ruling asked for: a verified-but-not-authoritative
/// surface rather than a deleted one.
///
/// ## ⚡⚡ Q34.3 — what a survey of the **real** signed records found, 2026-08-23
///
/// Three of this type's four facts can already be derived from something signed. Only one cannot, and
/// naming it is the whole of what is left here:
///
/// | field | where it comes from today |
/// |---|---|
/// | `kind` | ⚡ **derived**, from the audience's own signed policy expression — see [`crate::audience_snapshot`]. It was a constant this crate picked, which was the bypass that round closed. |
/// | `domain` | ⚡ **derived**: a generation is over the whole collection or it is a number about part of one, so [`CoverageDomain::WholeCollection`] is the only value that reaches a generation at all. |
/// | `collection` | ⛔⛔ **the caller's, and there is nothing signed to compare it against.** This is Q34, and it is now the *only* field of this type that is. |
/// | the head over it | ⚡ already a proved [`crate::VerifiedCollectionHead`]. |
///
/// ## ⛔⛔ Q34.4 — one collection path was never going to be enough, 2026-08-24
///
/// The survey above narrowed the gap to *name one collection*, and reading `8f2da8e` back showed that
/// was measured against a producer that could only ever hold **one** family. The settled product's
/// audiences read several at once — membership, supporter, a paid entitlement, a role, a label,
/// combined with `AllOf` and `AnyOf` — and that producer answered every one of them with a safe
/// refusal. Safe, and unbuildable.
///
/// ⇒ [`crate::audience_snapshot`] takes a family **per leaf** now, derives the required set from the
/// audience's own signed expression, and commits to all of them. ⛔⛔ **What that changes about Q34 is
/// the size of the answer, not its state:** it is no longer *one collection path*, it is *a concrete
/// record-family adapter and a wire schema per semantic family the product needs*. Nothing here became
/// publicly reachable, and nothing should be reported as though it had.
///
/// ⛔⛔ **And a Space has no membership record to point that collection at.** Its signed records are a
/// genesis, a profile and a policy ([`wisy_protocol::space`]) — and a policy says *which keys speak for
/// this Space*, which is authority and not membership. Nothing anywhere lists a Space's members.
///
/// ⛔⛔ **A Channel does have one — and it is deliberately not wired here.** The signed epoch bundle
/// carries a canonical `memberSet`, its hash, and a monotonic `epochNumber`, all verified by
/// `wisy_engine::verify_epoch_bundle`. It is real, live and published. But a Channel epoch **already
/// distributes its own keys** ([`wisy_protocol::epoch`]), so making it feed an audience generation
/// would give one question two authorities — the fault this whole layer is shaped against — and it
/// would need a resource path and an authority token a Channel does not have, which is schema this
/// build must not invent.
///
/// ⇒ **nothing became publicly reachable this round, and that is the measurement rather than a
/// shortfall.**
///
/// ## ⛔⛔ Q34.5 — the issuer is **inside** the family, 2026-08-24
///
/// It was not, and the missing field was reachable as a lookup collision one layer up: a family was
/// `(collection, kind, domain)`, so *whose* records these are lived only in the head that happened to
/// be offered beside it. ⇒ [`crate::audience_snapshot`] could match a family against a policy leaf on
/// the **claim kind alone**, and two different accounts' `membership` were one key.
///
/// ⇒ a family now names its issuer, and every consumer compares it: [`verified_coverage`] against the
/// head's owner, [`crate::verified_family_head`] against the head's owner *and* against the policy
/// leaf. ⓘ It costs nothing here — a family was always a statement about **one account's** record
/// layout, and the field was implied by the collection path rather than absent from the idea.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimFamily {
    issuer: String,
    collection: Vec<String>,
    kind: String,
    domain: CoverageDomain,
}

impl ClaimFamily {
    /// Whose records these are — the account whose repository the collection lives in.
    ///
    /// ⛔⛔ A leaf of a policy names *whose word counts*, and that issuer is usually **not** the Space's
    /// founder. Matching a family to a leaf without this is matching on the claim kind, which two
    /// unrelated accounts share by writing the same word.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The collection this family is filed in — compared against the head, never assumed.
    pub fn collection(&self) -> &[String] {
        &self.collection
    }
    /// The claim kind it holds.
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// How far a complete enumeration of it reaches.
    pub fn domain(&self) -> &CoverageDomain {
        &self.domain
    }

    /// ⛔ Crate-internal, and it stays that way until a record family is named and verified. ⓘ The
    /// eventual public shape is one named function per family (`space_membership_family(space)`), each
    /// carrying the filing rule its records actually follow — never a free constructor.
    ///
    /// ⚠⚠ **Unused outside `cfg(test)`, and that is the state rather than an oversight.** The `allow`
    /// is scoped to `not(test)` so the day a real family lands the compiler stops carrying it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn declared(
        issuer: impl Into<String>,
        collection: Vec<String>,
        kind: impl Into<String>,
        domain: CoverageDomain,
    ) -> Self {
        ClaimFamily {
            issuer: issuer.into(),
            collection,
            kind: kind.into(),
            domain,
        }
    }
}

/// Build a coverage witness from a **family**, a head this reader proved, and the record **bodies**
/// it enumerated.
///
/// ## ⚡⚡ Why this takes an Engine-proved head and not a [`VerifiedCollectionHead`]
///
/// A [`VerifiedCollectionHead`](crate::VerifiedCollectionHead) is bound to the **Space authority**,
/// which is right for the authority's own collections and wrong here. A policy leaf names *whichever
/// issuer's word counts*, and that issuer is usually not the Space's founder — so a coverage proof
/// about them is over **their own** repository. What has to be established is that the head's owner
/// really is that account, which is precisely what [`wisy_engine::engine_collection_head`] proves.
///
/// ## ⛔⛔ Bodies, not ids
///
/// The enumeration is recomputed from the **derived ids of proved records**, so a reader that holds a
/// head and a list of id strings earns nothing. That is not pedantry: a `VerifiedClaim` has already
/// been shape-checked, signature-checked, bound to a proved current signer, and checked for
/// withdrawal — and only that establishes *what is in the collection* rather than *how many things
/// are*. ⓘ It is also what makes the count check meaningful: a body a reader cannot fetch or cannot
/// verify leaves the enumeration short, and short is refused.
///
/// ⛔ Five refusals, each a different sentence:
///
/// | | |
/// |---|---|
/// | the head is not over the family's collection | [`AuthzRefusal::ScopeNotNarrowed`] |
/// | a body is not this collection owner's | [`AuthzRefusal::WrongIssuer`] |
/// | a body is not of the family's kind | [`AuthzRefusal::ScopeNotNarrowed`] |
/// | the head was signed by a retired key | [`AuthzRefusal::RecoveryRequired`] — [[Q39]]'s path is [`carried_forward`], not this one |
/// | the bodies do not reconstruct the head's commitment and count | [`AuthzRefusal::MissingEvidence`] |
pub fn verified_coverage(
    family: &ClaimFamily,
    head: &EngineCollectionHead,
    bodies: &[&VerifiedClaim],
) -> Result<VerifiedCoverage, AuthzRefusal> {
    if !head.signer_is_current() {
        return Err(AuthzRefusal::RecoveryRequired);
    }
    // ⛔⛔ The head has to be over *the family's own collection*. Without this a trusted issuer's head
    // over anything at all — an empty collection they keep for something else entirely — becomes a
    // complete survey of whatever the caller says it is.
    if head.collection() != family.collection() {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    // ⛔⛔ The family names whose records it describes, and the Engine has proved whose repository this
    // head is over. A family answering a leaf that reads issuer A, offered beside issuer B's head, is
    // a survey of the wrong account — and the body loop below would not catch it, because it compares
    // bodies against the **head's** owner rather than against the family's.
    if head.owner() != family.issuer() {
        return Err(AuthzRefusal::WrongIssuer);
    }
    if let CoverageDomain::Within(scope) = family.domain() {
        scope.check()?;
    }
    let mut ids: Vec<String> = Vec::with_capacity(bodies.len());
    for body in bodies {
        // ⛔ A record in this collection is this account's own statement. A body issued by somebody
        // else is either a reader mixing two collections or a collection that is not what the family
        // says it is, and neither may quietly become part of a survey.
        if body.issuer() != head.owner() {
            return Err(AuthzRefusal::WrongIssuer);
        }
        if body.kind() != family.kind() {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
        ids.push(body.id().to_string());
    }
    if !head.checked().covers(&ids) {
        return Err(AuthzRefusal::MissingEvidence(
            "a verified record body for every id this head commits to",
        ));
    }
    Ok(VerifiedCoverage {
        unit: wisy_protocol::authz::coverage_unit(
            head.checked(),
            family.kind(),
            family.domain().clone(),
            &ids,
        )?,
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

/// Every hop of the **unbroken** carriage of one collection, from the position that signed a
/// statement to the position the account signs with now.
///
/// ## ⛔⛔ The rule, and why one hop was never it
///
/// A [`CarriedForward`] answers *what did position N hand to position N+1*. An account at position 3
/// may have carried a collection `1 → 2` and dropped it at `2 → 3`, and a resolver that found the
/// first hop and stopped would still be reading a head signed at position 1 as the account's current
/// word. ⇒ **every identity adjacency between the two positions has to be covered.** A gap, an
/// omission or a rival is a refusal, never a shorter answer.
///
/// | | |
/// |---|---|
/// | no carriage leaves a position on the way | [`AuthzRefusal::RecoveryRequired`] — the authority stops there and only a re-issue mends it |
/// | two carriages leave one position disagreeing about what was handed on | [`AuthzRefusal::AmbiguousAuthority`] — ⛔⛔ a contest, and **listing order decides nothing** |
/// | a carriage overshoots the current position | [`AuthzRefusal::ChainBroken`] |
///
/// ⓘ Terminating without a visit set: [`wisy_engine::verify_rotation_checkpoint`] only ever produces
/// hops whose `to_seq` is strictly above their `from_seq` and consecutive in the walked line, so the
/// cursor rises on every step. The explicit bound below is a backstop against that guarantee moving,
/// not a substitute for it.
pub(crate) fn carriage<'a>(
    carried: &'a [CarriedForward],
    collection: &[String],
    from_seq: u64,
    current_seq: u64,
) -> Result<Vec<&'a CarriedForward>, AuthzRefusal> {
    let mut chain: Vec<&CarriedForward> = Vec::new();
    let mut at = from_seq;
    while at != current_seq {
        let mut hops = carried
            .iter()
            .filter(|c| c.collection() == collection && c.from_seq() == at);
        let hop = hops.next().ok_or(AuthzRefusal::RecoveryRequired)?;
        // ⛔⛔ Two checkpoints leaving one position and disagreeing about what was carried. Nothing
        // here picks a winner — the same sentence as the policy resolver's rival scan, and for the
        // same reason: an answer that depends on which record a repository listed first is not an
        // answer.
        if hops.any(|rival| rival.to_seq() != hop.to_seq() || rival.head_id() != hop.head_id()) {
            return Err(AuthzRefusal::AmbiguousAuthority);
        }
        if hop.to_seq() > current_seq || chain.len() > carried.len() {
            return Err(AuthzRefusal::ChainBroken);
        }
        at = hop.to_seq();
        chain.push(hop);
    }
    Ok(chain)
}
