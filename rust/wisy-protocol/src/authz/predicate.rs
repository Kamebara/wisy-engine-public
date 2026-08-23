//! A bounded expression over evidence, and an answer that is allowed to be **I cannot say**.
//!
//! ⚡⚡ **Three values, and the third one is the entire reason this module is not a `bool`.** A reader
//! that has not been given a claim knows nothing about whether it exists. Answering *no* would make an
//! incomplete view indistinguishable from a genuine refusal — which is the same fault as *absence means
//! removal*, and it is how somebody gets shown a locked door because their network was slow.
//!
//! ## ⚡⚡ How *not satisfied* is earned rather than assumed
//!
//! [`CoverageUnit`] is a proof, checked against a **signed head**, that one issuer's collection of one
//! kind was enumerated to the end within a stated domain. A leaf covered by such a proof and finding
//! nothing is a **real negative**. A leaf nothing covers is [`Outcome::Undecided`].
//!
//! ⛔ **That is why there is no `complete: bool` here.** A flag saying *my evidence is complete* is a
//! claim the caller makes about everything at once, and it is wrong the first time one issuer was
//! fetched and another was not. The proof is per `(issuer, kind, domain)` because the fetching is.
//!
//! ⛔⛔ **And it used to be per *kind alone*, which was not a gap but a bug.** A leaf names a kind
//! **and an issuer**; a survey keyed on the kind therefore earned a negative about an issuer nobody
//! had looked at, and a real claim from that issuer satisfied the very same leaf. See [`CoverageUnit`].
//!
//! ## ⛔⛔ There is no negation, and that is a decision rather than an omission
//!
//! `Not(HasClaim(...))` would mean *this person does not hold X* — a statement no reader can make from
//! evidence, because evidence only ever shows what **is**. Under an incomplete view every negation is
//! trivially satisfiable by withholding a record, so a policy could be passed by an outage. ⇒ absence
//! is never a positive condition here. ⓘ A product that needs *not a supporter* expresses it as an
//! audience that does not include them, which is a statement somebody signs.
//!
//! ## The bounds, and why an expression has them at all
//!
//! A predicate is authored by one party and evaluated by another, on that other party's machine. It is
//! therefore input. [`super::MAX_PREDICATE_DEPTH`] and [`super::MAX_PREDICATE_NODES`] make the walk
//! finite before it starts, and [`super::MAX_EVIDENCE`] does the same for what it walks over.

use super::{
    check_text, AuthzRefusal, Scope, MAX_EVIDENCE, MAX_PREDICATE_DEPTH, MAX_PREDICATE_NODES,
};

/// A policy expression. ⓘ Carried inside something already signed — this module never signs one, and a
/// predicate that arrived unsigned authorises nothing however it evaluates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Predicate {
    /// Satisfied by everybody, including a subject with no evidence at all.
    ///
    /// ⓘ Explicit rather than spelled as an empty [`Predicate::AllOf`]. A vacuous truth that has to be
    /// *derived* from an empty list is one an author writes by accident.
    Anyone,
    /// Satisfied by exactly this subject.
    Account(String),
    /// Satisfied by a live claim of this kind, by this issuer, in a scope containing the question's.
    ///
    /// ⚠⚠ **The issuer is part of the predicate and is never inferred.** A policy that accepted *a
    /// claim of this kind, by anybody* is one a subject satisfies by writing it about themselves — the
    /// self-attestation hole, closed here by construction rather than by a rule somebody remembers.
    Claim {
        /// The opaque kind token.
        kind: String,
        /// Whose word counts.
        issuer: String,
        /// The scope the claim must cover.
        scope: Scope,
    },
    /// Satisfied when every branch is.
    AllOf(Vec<Predicate>),
    /// Satisfied when any branch is.
    AnyOf(Vec<Predicate>),
}

/// One verified live claim, reduced to what an evaluation reads.
///
/// ⛔⛔ **Private fields, and the only way in is [`From<&VerifiedClaim>`].** They were public, and that
/// made the self-attestation hole this module congratulates itself on closing reachable anyway: the
/// [`Predicate::Claim`] leaf names the issuer whose word counts, and a caller who can write
/// `EvidenceClaim { issuer: "did:the:one:that:counts", .. }` has satisfied it without anybody signing
/// anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceClaim {
    kind: String,
    issuer: String,
    scope: Scope,
}

impl From<&super::SignatureCheckedClaim> for EvidenceClaim {
    fn from(c: &super::SignatureCheckedClaim) -> Self {
        EvidenceClaim {
            kind: c.kind().to_string(),
            issuer: c.issuer().to_string(),
            scope: c.scope().clone(),
        }
    }
}

/// How far a coverage proof reaches — **stated in the type, never assumed from a comment.**
///
/// ⚡⚡ A signed head says what a collection contains. Whether that collection *is* the whole of an
/// issuer's statements of one kind, or only the part of it under one scope, is a fact about how the
/// issuer files its records — and it is a fact the verifier must be told rather than infer. ⇒ two
/// variants, chosen by whoever builds the proof, and the evaluator applies whichever it was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageDomain {
    /// The head commits to **every** statement of this kind by this issuer, at any scope.
    ///
    /// ⓘ Only honest when the issuer keeps one collection per kind and files nothing of that kind
    /// anywhere else. That is a property of the record layout, which is why it is declared here.
    WholeCollection,
    /// The head commits only to statements at or inside this scope.
    ///
    /// ⛔⛔ **A narrow proof never answers a broad question.** A survey of one section says nothing
    /// about the Space above it, and a reader that let it would earn a definitive negative from
    /// evidence that never looked where the question pointed.
    Within(Scope),
}

/// What a definitive negative is earned in: **one issuer, one kind, one domain, at one head.**
///
/// ## ⛔⛔ The unit that replaced a wrong one, and the old one was bug-shaped
///
/// This used to be `CoverageObservation(kind)` — a bare kind a caller asserted it had surveyed. A
/// [`Predicate::Claim`] leaf names a kind **and an issuer**, so a reader that enumerated issuer A's
/// collection to the end and marked the kind observed got [`Outcome::NotSatisfied`] on a branch naming
/// issuer **B, whom it never looked at** — and a genuine claim from B satisfies that same branch, so
/// the negative was not merely unearned, it was **wrong**. Measured on `574e04a`, `tests/heads.rs`.
///
/// ⓘ It was unreachable as a product *no* only because [`crate::authz`]'s consumer had already
/// collapsed the negative verdict away, which is precisely what earning it back would undo. ⇒ the unit
/// changed before the variant returned.
///
/// ## ⚡ Five fields, and each one is a way the old shape was wrong
///
/// | | |
/// |---|---|
/// | issuer | whose collection was enumerated — the field whose absence was the bug |
/// | kind | which statements |
/// | domain | how far the proof reaches ([`CoverageDomain`]) |
/// | revision | which head it was proved at, so a stale proof is a comparable thing |
/// | root | the commitment the enumeration was checked against |
///
/// ⓘ The **subject** is deliberately not here: an [`Evidence`] is about one subject by construction,
/// so the query the absence is being checked against is already the verifier's input.
///
/// ## ⛔⛔ Private fields, and the only producer is a check against a signed head
///
/// [`super::head::coverage_unit`] takes a [`super::SignatureCheckedHead`] and the ids a reader
/// actually enumerated, and refuses unless the two agree. There is no constructor that takes an
/// issuer and a promise. ⚠ That producer is still a **mechanism** surface — a signature-checked head's
/// `owner` is a string the record chose — so the authoritative path is `wisy_social`, which binds the
/// head to a proved signer first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageUnit {
    pub(super) issuer: String,
    pub(super) kind: String,
    pub(super) domain: CoverageDomain,
    pub(super) revision: u64,
    pub(super) root: [u8; 32],
}

impl CoverageUnit {
    /// Whose collection was enumerated.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// Which kind of statement.
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// How far it reaches.
    pub fn domain(&self) -> &CoverageDomain {
        &self.domain
    }
    /// The head revision it was proved at.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// The commitment the enumeration was checked against.
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// Whether this proof answers a leaf naming `kind`, `issuer` and `scope`.
    fn answers(&self, kind: &str, issuer: &str, scope: &Scope) -> bool {
        self.kind == kind
            && self.issuer == issuer
            && match &self.domain {
                CoverageDomain::WholeCollection => true,
                CoverageDomain::Within(domain) => scope.is_within(domain),
            }
    }
}

/// What a reader holds, and what it can vouch it looked for.
///
/// ⛔ Built rather than declared: [`Evidence::about`] starts with **nothing known**, which is the safe
/// default — an `Evidence` a caller could fill in by struct literal is an `Evidence` whose coverage
/// list is whatever suited the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    subject: String,
    claims: Vec<EvidenceClaim>,
    coverage: Vec<CoverageUnit>,
}

impl Evidence {
    /// A reader that knows who it is asking about and **nothing else**.
    ///
    /// ⚡ Nothing surveyed, so every claim leaf answers [`Outcome::Undecided`] until somebody says what
    /// they looked for. Unknown is the honest starting point and the only safe one.
    pub fn about(subject: impl Into<String>) -> Self {
        Evidence {
            subject: subject.into(),
            claims: Vec::new(),
            coverage: Vec::new(),
        }
    }

    /// Add a claim whose signature this reader checked.
    ///
    /// ⛔⛔ **Signature-checked is not issuer-proved, and this is a mechanism surface.** The `issuer`
    /// that lands in the evidence is the string on the record; whether the key that signed it belongs
    /// to that DID is established by identity verification, which this crate does not do. ⇒ the
    /// authoritative path is `wisy_social::Evidence`, whose `with` takes a claim already bound to a
    /// proved signer, and which is the only kind of evidence a product verdict accepts.
    pub fn with(mut self, claim: &super::SignatureCheckedClaim) -> Self {
        self.claims.push(EvidenceClaim::from(claim));
        self
    }

    /// Add a coverage proof — the one thing that turns an absence into a *no*.
    ///
    /// ⚠ Mechanism, like [`Self::with`] beside it: the unit's issuer came from a head whose `owner` is
    /// a string the record chose. The authoritative path is `wisy_social::Evidence::covered`, which
    /// takes one bound to a proved signer.
    pub fn covered(mut self, proof: CoverageUnit) -> Self {
        self.coverage.push(proof);
        self
    }

    /// Who is being asked about.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

/// What an evaluation concluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The evidence satisfies the policy.
    Satisfied,
    /// The evidence is complete enough to say it does not.
    NotSatisfied,
    /// Neither, and the stated reason why.
    Undecided(AuthzRefusal),
}

impl Predicate {
    fn walk(&self, depth: usize, nodes: &mut usize) -> Result<(), AuthzRefusal> {
        *nodes += 1;
        if depth > MAX_PREDICATE_DEPTH || *nodes > MAX_PREDICATE_NODES {
            return Err(AuthzRefusal::PredicateTooLarge);
        }
        match self {
            Predicate::Anyone => Ok(()),
            Predicate::Account(did) => check_text("predicate.account", did),
            Predicate::Claim {
                kind,
                issuer,
                scope,
            } => {
                check_text("predicate.kind", kind)?;
                check_text("predicate.issuer", issuer)?;
                scope.check()
            }
            Predicate::AllOf(branches) | Predicate::AnyOf(branches) => {
                // ⛔ An empty combinator is refused rather than given a vacuous answer. `AllOf([])`
                // would admit everybody and `AnyOf([])` nobody, and neither is a thing an author
                // writes on purpose — [`Predicate::Anyone`] exists for the one of those two that has
                // a legitimate meaning.
                if branches.is_empty() {
                    return Err(AuthzRefusal::Malformed("predicate.branches"));
                }
                branches.iter().try_for_each(|b| b.walk(depth + 1, nodes))
            }
        }
    }

    /// Whether this is a shape this build will evaluate, checked before any evidence is touched.
    pub fn check(&self) -> Result<(), AuthzRefusal> {
        let mut nodes = 0;
        self.walk(1, &mut nodes)
    }
}

/// Whether `evidence` satisfies `policy`.
///
/// ⚡ The bounds are checked first and once, so the recursion below is over an expression already known
/// to be finite — a walk that checks its own limit as it goes is one that has already begun.
pub fn evaluate(policy: &Predicate, evidence: &Evidence) -> Outcome {
    if let Err(refusal) = policy.check() {
        return Outcome::Undecided(refusal);
    }
    if evidence.claims.len() > MAX_EVIDENCE || evidence.coverage.len() > MAX_EVIDENCE {
        return Outcome::Undecided(AuthzRefusal::PredicateTooLarge);
    }
    decide(policy, evidence)
}

fn decide(policy: &Predicate, evidence: &Evidence) -> Outcome {
    match policy {
        Predicate::Anyone => Outcome::Satisfied,
        Predicate::Account(did) => {
            if *did == evidence.subject {
                Outcome::Satisfied
            } else {
                // ⓘ A real negative with no survey needed: who the subject is was given, not fetched.
                Outcome::NotSatisfied
            }
        }
        Predicate::Claim {
            kind,
            issuer,
            scope,
        } => {
            let held = evidence
                .claims
                .iter()
                .any(|c| c.kind == *kind && c.issuer == *issuer && scope.is_within(&c.scope));
            if held {
                Outcome::Satisfied
            } else if evidence
                .coverage
                .iter()
                .any(|u| u.answers(kind, issuer, scope))
            {
                // ⛔⛔ **Per `(issuer, kind, domain)`, and every one of the three is load-bearing.** A
                // proof about issuer A cannot answer a leaf naming issuer B; a proof about one kind
                // cannot answer another; and a proof over a narrow scope cannot answer a question
                // about a wider one. The shape this replaced had only the kind, and earned a *wrong*
                // negative on all three counts.
                Outcome::NotSatisfied
            } else {
                Outcome::Undecided(AuthzRefusal::MissingEvidence(
                    "a coverage proof for this issuer, kind and scope",
                ))
            }
        }
        Predicate::AllOf(branches) => {
            let mut undecided = None;
            for branch in branches {
                match decide(branch, evidence) {
                    // ⚡ One certain failure ends it, whatever is unknown elsewhere: an `allOf` with a
                    // branch that is definitely false is definitely false. Waiting for the rest would
                    // report *undecided* about something already decided.
                    Outcome::NotSatisfied => return Outcome::NotSatisfied,
                    Outcome::Undecided(r) => undecided = undecided.or(Some(r)),
                    Outcome::Satisfied => {}
                }
            }
            match undecided {
                Some(r) => Outcome::Undecided(r),
                None => Outcome::Satisfied,
            }
        }
        Predicate::AnyOf(branches) => {
            let mut undecided = None;
            for branch in branches {
                match decide(branch, evidence) {
                    // ⚡ The mirror: one certain success ends it. A door somebody can already open is
                    // open, however much of the rest of the policy is unknown.
                    Outcome::Satisfied => return Outcome::Satisfied,
                    Outcome::Undecided(r) => undecided = undecided.or(Some(r)),
                    Outcome::NotSatisfied => {}
                }
            }
            match undecided {
                Some(r) => Outcome::Undecided(r),
                None => Outcome::NotSatisfied,
            }
        }
    }
}
