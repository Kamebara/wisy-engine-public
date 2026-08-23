//! A bounded expression over evidence, and an answer that is allowed to be **I cannot say**.
//!
//! ⚡⚡ **Three values, and the third one is the entire reason this module is not a `bool`.** A reader
//! that has not been given a claim knows nothing about whether it exists. Answering *no* would make an
//! incomplete view indistinguishable from a genuine refusal — which is the same fault as *absence means
//! removal*, and it is how somebody gets shown a locked door because their network was slow.
//!
//! ## ⚡⚡ How *not satisfied* is earned rather than assumed
//!
//! [`Evidence::surveyed`] is the list of claim kinds the caller went looking for and can vouch it saw
//! all of. A leaf naming a surveyed kind and finding nothing is a **real negative**. A leaf naming a
//! kind nobody looked for is [`Outcome::Undecided`].
//!
//! ⛔ **That is why there is no `complete: bool` here.** A flag saying *my evidence is complete* is a
//! claim the caller makes about everything at once, and it is wrong the first time one kind was fetched
//! and another was not. The survey is per kind because the fetching is.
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

/// A reader's statement that it went looking for one claim kind and saw everything there was.
///
/// ⚠⚠ **An observation, and the type is named that way because it is not a proof.** Nothing in this
/// crate can verify that a reader's survey was exhaustive — that would need the producer of the index
/// to sign a coverage statement, which is a record shape nobody has ruled on ([[Q34]], [[Q36]]). What
/// this type buys is that a caller cannot pass one *by accident*: the old field took a bare
/// `Vec<String>`, so a list assembled from an index's silence looked exactly like a survey somebody
/// had actually done.
///
/// ⛔⛔ **A failed fetch, an empty page and a server that answered `[]` are all *not* coverage.** The
/// only thing that goes in here is a kind this reader itself enumerated to the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageObservation {
    kind: String,
}

impl CoverageObservation {
    /// Record that this reader enumerated `kind` to the end and holds every claim of it there was.
    ///
    /// ⚠ The word *observed* is doing the work: the caller is asserting it, and no signature backs it.
    pub fn observed(kind: impl Into<String>) -> Self {
        CoverageObservation { kind: kind.into() }
    }

    /// Which kind was surveyed.
    pub fn kind(&self) -> &str {
        &self.kind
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
    surveyed: Vec<String>,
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
            surveyed: Vec::new(),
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

    /// Record that a kind was surveyed exhaustively — the one thing that turns an absence into a *no*.
    pub fn covering(mut self, observed: CoverageObservation) -> Self {
        self.surveyed.push(observed.kind);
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
    if evidence.claims.len() > MAX_EVIDENCE || evidence.surveyed.len() > MAX_EVIDENCE {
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
            } else if evidence.surveyed.iter().any(|k| k == kind) {
                Outcome::NotSatisfied
            } else {
                Outcome::Undecided(AuthzRefusal::MissingEvidence("claim kind not surveyed"))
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
