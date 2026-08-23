//! One verifier answer, for every adapter — and inheritance that cannot broaden.
//!
//! ⚡⚡ **One result type, consumed by Web, Mobile and Core alike.** Three surfaces each deriving their
//! own conclusion from the same evidence is three trust rules, and the third one is always the one
//! nobody tested. ⇒ [`audience_verdict`] answers, and an adapter renders.
//!
//! ## ⚡⚡ Inheritance is an intersection, so broadening is unrepresentable
//!
//! The settled rule is that a child may inherit or narrow its parent's audience and **never silently
//! broaden it**. The obvious build is to let a child state its own audience and then check it against
//! the parent's — and *check* is the weak word: it needs a comparison over two arbitrary expressions,
//! which is undecidable in general and merely hard in the cases that matter.
//!
//! ⇒ [`inherit`] returns `AllOf([parent, child])`. A conjunction admits nobody the parent did not, by
//! construction, whatever the child says. There is no comparison to get wrong, and no rule left for a
//! later implementation to forget — the same move as length-prefixing a transcript instead of
//! forbidding a separator.
//!
//! ⓘ It costs one thing, stated rather than hidden: a child cannot *re-admit* somebody the parent
//! excludes. That is the rule, not a limitation of it.

use crate::authority::VerifiedAuthority;
use wisy_protocol::authz::{evaluate, AuthzRefusal, Evidence, Outcome, Predicate};

/// What a verifier concluded about one subject and one object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The policy is satisfied.
    Admitted,
    /// The evidence is complete enough to say it is not.
    NotAdmitted,
    /// Neither, and why. ⚠⚠ **A surface must not render this as a refusal.** *I could not decide* and
    /// *no* are different answers, and showing a locked door for the first one is how an outage
    /// becomes an accusation.
    Undecided(AuthzRefusal),
}

/// Everything one audience decision needs, and nothing it does not.
///
/// ⓘ No fetcher, no clock, no server handle. Every field is a fact the caller already established —
/// which is what makes two readers holding the same inputs produce the same verdict.
pub struct AudienceQuestion<'a> {
    /// Who currently speaks for the object's scope, as the Engine verified it.
    pub authority: &'a VerifiedAuthority,
    /// The object, as a scope path.
    pub resource: &'a [String],
    /// The audience expression the authority published.
    pub policy: &'a Predicate,
    /// The verified live claims about the subject, and the kinds the reader surveyed.
    pub evidence: &'a Evidence,
    /// The instant being asked about.
    pub now_ms: u64,
}

/// Whether the subject is in the object's audience.
///
/// ⚠⚠ **The authority is checked against the resource first, and that is a product rule the Engine
/// could not have.** An audience expression is only somebody's to write if they speak for the thing
/// it is about; a policy signed by an authority over a different Space is not a stricter policy or a
/// looser one, it is **not this object's policy at all**.
pub fn audience_verdict(q: &AudienceQuestion) -> Verdict {
    if !q.authority.governs(q.resource) {
        // ⓘ Undecided rather than NotAdmitted: this reader has been handed the wrong policy, which
        // says nothing whatever about whether the subject belongs. Answering *no* would turn a
        // wiring mistake into a statement about a person.
        return Verdict::Undecided(AuthzRefusal::MissingEvidence(
            "no policy from an authority over this resource",
        ));
    }
    match evaluate(q.policy, q.evidence) {
        Outcome::Satisfied => Verdict::Admitted,
        Outcome::NotSatisfied => Verdict::NotAdmitted,
        Outcome::Undecided(refusal) => Verdict::Undecided(refusal),
    }
}

/// The effective audience of a child, given its parent's.
///
/// ⚡⚡ **A conjunction, so a child can only ever narrow.** See this module's header: the alternative is
/// a comparison between two arbitrary expressions, and this is the shape that makes the comparison
/// unnecessary.
pub fn inherit(parent: &Predicate, child: &Predicate) -> Predicate {
    Predicate::AllOf(vec![parent.clone(), child.clone()])
}
