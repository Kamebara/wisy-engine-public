//! One verifier answer, for every adapter.
//!
//! ⚡⚡ **One result type, consumed by Web, Mobile and Core alike.** Three surfaces each deriving their
//! own conclusion from the same evidence is three trust rules, and the third one is always the one
//! nobody tested. ⇒ [`audience_verdict`] answers, and an adapter renders.
//!
//! ## ⛔⛔ Two things this function used to take that it must not
//!
//! It took `policy: &Predicate` — a bare expression, so the audience was whatever the calling code
//! passed. That was closed by [`crate::HistoricallyVerifiedPolicy`]. It then took a *verified* policy
//! and never asked whether that revision was the one in force, so an authority's own replaced policy
//! could be replayed over the one that replaced it. That is closed by [`crate::CurrentAudiencePolicy`],
//! which is now the only thing an [`EffectiveAudience`] can be built from.
//!
//! ## ⛔⛔ The definitive *no* is back, and only because the thing that earns it exists
//!
//! [`Verdict::NotAdmitted`] was removed in an earlier round and the removal was right: a negative
//! answer rested entirely on `CoverageObservation` — a caller's word that it had surveyed a *kind* —
//! and nothing signed one. Worse than unsigned, it was **keyed wrong**: a leaf names a kind *and an
//! issuer*, so a complete survey of issuer A earned a negative about issuer B, whom the reader had
//! never looked at. Not unearned; **wrong**.
//!
//! ⇒ [[Q36]]'s ruling changed the unit before the variant returned. A negative now needs a
//! [`crate::VerifiedCoverage`]: an enumeration recomputed against a **signed head**, keyed on
//! `(issuer, kind, domain)`, bound to a proved signer. ⓘ *I looked and found nothing* and *I could not
//! look* are finally different sentences, because only the first can be proved.
//!
//! ## ⛔⛔ And the unit alone was still not enough — the caller was naming what it had surveyed
//!
//! The producer took the `kind` and the [`wisy_protocol::authz::CoverageDomain`] as **arguments**. So
//! any signed head at all became a complete survey of whatever the caller said it was: an unrelated
//! empty collection decided a membership leaf *no*, a list of committed ids with no record bodies
//! earned the same, and a survey of one section answered about the Space above it. Three false
//! negatives about real authorities.
//!
//! ⇒ those two fields belong to a [`crate::ClaimFamily`], which names the collection they are true
//! of — and a family is a statement about a **record layout**, which is exactly what [[Q34]] has not
//! ruled on. **There is therefore no public constructor**, no consumer can build a
//! [`crate::VerifiedCoverage`], and no coverage-derived [`Verdict::NotAdmitted`] can reach a product
//! today.
//!
//! ⓘ What still can: a [`Predicate::Account`] leaf, where the subject was **given** rather than
//! fetched, so no survey exists to be forged. The variant stays for that, and for the concrete
//! record-family verifier when there is a record to verify.
//!
//! ⚠⚠ **A `NotAdmitted` an outage can produce is worse than none at all**, and that has not changed —
//! it is what the head, the recomputation and the domain marker are all for. An index that answered
//! `[]` still reaches [`Verdict::Undecided`], because `[]` is not a commitment anybody signed.
//!
//! ## ⚡ What a definitive negative costs, from the evaluator's own short-circuits
//!
//! `AllOf` needs **one** named issuer's proof: one branch decided *no* ends it. `AnyOf` needs **every**
//! named issuer's, because every branch has to be decided. ⓘ Finite only because a leaf names a
//! specific issuer — a second reason [[Q35]] was right to refuse an *any issuer* expression.
//!
//! ## ⚡⚡ Inheritance is an intersection, so broadening is unrepresentable
//!
//! The settled rule is that a child may inherit or narrow its parent's audience and **never silently
//! broaden it**. The obvious build is to let a child state its own audience and then check it against
//! the parent's — and *check* is the weak word: it needs a comparison over two arbitrary expressions,
//! which is undecidable in general and merely hard in the cases that matter.
//!
//! ⇒ [`inherit`] returns the **conjunction**. A conjunction admits nobody the parent did not, by
//! construction, whatever the child says. ⓘ It costs one thing, stated rather than hidden: a child
//! cannot *re-admit* somebody the parent excludes. That is the rule, not a limitation of it.

use wisy_protocol::authz::{evaluate, AuthzRefusal, Outcome, Predicate};

use crate::artefact::Evidence;
use crate::policy::CurrentAudiencePolicy;

/// What a verifier concluded about one subject and one object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The policy is satisfied.
    Admitted,
    /// The policy is **not** satisfied, and the evidence was complete enough to say so.
    ///
    /// ⛔⛔ Reachable only through a [`crate::VerifiedCoverage`], or from a leaf that needs no survey
    /// at all ([`Predicate::Account`], where the subject was given rather than fetched). ⓘ A reader
    /// that simply saw no records reaches [`Verdict::Undecided`] and always will.
    ///
    /// ⚠⚠ **And the first of those two routes is closed today**, because a [`crate::VerifiedCoverage`]
    /// needs a [`crate::ClaimFamily`] and no consumer can build one. See the module header.
    NotAdmitted,
    /// It could not be decided, and why.
    ///
    /// ⚠⚠ **A surface must not render this as a refusal.** *I could not decide* and *no* are different
    /// answers, and showing a locked door for the first is how an outage becomes an accusation.
    Undecided(AuthzRefusal),
}

/// One or more current policies that together decide an object.
///
/// ⓘ Its only constructors are [`From<&CurrentAudiencePolicy>`] and [`inherit`], so the expression a
/// verdict is taken over is always a resolved head or the conjunction of resolved heads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveAudience {
    resource: Vec<String>,
    policy: Predicate,
    policy_ids: Vec<String>,
    revision: u64,
}

impl From<&CurrentAudiencePolicy> for EffectiveAudience {
    fn from(p: &CurrentAudiencePolicy) -> Self {
        EffectiveAudience {
            resource: p.resource().to_vec(),
            policy: p.expression().clone(),
            policy_ids: vec![p.id().to_string()],
            revision: p.revision(),
        }
    }
}

impl EffectiveAudience {
    /// What this audience governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }

    /// The revision of the innermost policy that decided it.
    ///
    /// ⓘ The innermost rather than the outermost: it is the one a caller edits, and the whole chain is
    /// already named by [`Self::identity`].
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The derived names of every policy in the chain, outermost first.
    pub fn policy_ids(&self) -> &[String] {
        &self.policy_ids
    }

    /// The expression admission is actually decided by.
    ///
    /// ⚡ Exposed so a re-keying rule can be derived from **what this audience reads** rather than
    /// from a constant beside it — see [`crate::audience_generation`].
    pub fn expression(&self) -> &Predicate {
        &self.policy
    }

    /// The name this audience is bound by — a commitment over that ordered chain.
    ///
    /// ⚡⚡ **This is what a ciphertext is bound to, and it is a path rather than a number.** Two
    /// different inheritance chains ending at revision 3 are two audiences; a binding over the number
    /// alone would make them one, and an object sealed for a section would open under the Space's own
    /// audience. ⓘ The commitment function is
    /// [`wisy_protocol::envelope::audience_identity`] — this crate holds no key and computes no
    /// digest of its own.
    pub fn identity(&self) -> String {
        wisy_protocol::envelope::audience_identity(&self.policy_ids)
    }
}

/// Whether `outer` is a prefix of `inner` — containment over segments, one way only.
fn contains(outer: &[String], inner: &[String]) -> bool {
    outer.len() <= inner.len() && outer.iter().zip(inner).all(|(a, b)| a == b)
}

/// The effective audience of a child, given its parent's.
///
/// ⛔ The child must be **inside** the parent, or this is two unrelated policies being multiplied
/// together — refused as [`AuthzRefusal::ScopeNotNarrowed`].
///
/// ⓘ The parent is an [`EffectiveAudience`] rather than a single policy, so nesting **accumulates**: a
/// Space, then a section, then a topic is two calls and the conjunction keeps every level. A version
/// taking two policies could only ever narrow one step, and a caller wanting three would have
/// re-derived the chain by hand.
pub fn inherit(
    parent: &EffectiveAudience,
    child: &CurrentAudiencePolicy,
) -> Result<EffectiveAudience, AuthzRefusal> {
    if !contains(&parent.resource, child.resource()) {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    let mut policy_ids = parent.policy_ids.clone();
    policy_ids.push(child.id().to_string());
    Ok(EffectiveAudience {
        resource: child.resource().to_vec(),
        policy: Predicate::AllOf(vec![parent.policy.clone(), child.expression().clone()]),
        policy_ids,
        revision: child.revision(),
    })
}

/// Everything one audience decision needs, and nothing it does not.
///
/// ⓘ No fetcher, no clock, no server handle. Every field is a fact the caller already established —
/// which is what makes two readers holding the same inputs produce the same verdict.
pub struct AudienceQuestion<'a> {
    /// The resolved audience in force, bound to the authority that wrote it.
    pub audience: &'a EffectiveAudience,
    /// The object, as a scope path.
    pub resource: &'a [String],
    /// The claims whose authors this reader **proved**, and the kinds it surveyed.
    pub evidence: &'a Evidence,
    /// The instant being asked about.
    ///
    /// ⚠ Carried because every window in this stack is judged against an explicit instant and never a
    /// wall clock. ⓘ Each artefact's own window was checked when it was verified.
    pub now_ms: u64,
}

/// Whether the subject is in the object's audience.
pub fn audience_verdict(q: &AudienceQuestion) -> Verdict {
    // ⚠⚠ The policy has to be about *this* object. A policy signed for a Space answers about a section
    // inside it; one signed for a different branch answers about nothing here.
    if !contains(&q.audience.resource, q.resource) {
        return Verdict::Undecided(AuthzRefusal::MissingEvidence(
            "no policy from an authority over this resource",
        ));
    }
    match evaluate(&q.audience.policy, q.evidence.raw()) {
        Outcome::Satisfied => Verdict::Admitted,
        // ⇒ **No longer collapsed**, because the evaluator's `NotSatisfied` is no longer earned by a
        // caller's word about a kind. It now needs a proof keyed on `(issuer, kind, domain)` and
        // recomputed against a signed head, and an evidence set holding no such proof still lands in
        // the arm below. See the module header for the round that removed this variant and the ruling
        // that brought it back.
        Outcome::NotSatisfied => Verdict::NotAdmitted,
        Outcome::Undecided(refusal) => Verdict::Undecided(refusal),
    }
}
