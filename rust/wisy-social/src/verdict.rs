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
//! ## ⛔⛔ And there is no definitive *no* in this build
//!
//! [`Verdict`] has two values, not three. A negative answer here would rest entirely on
//! [`wisy_protocol::authz::CoverageObservation`] — a caller's word that it surveyed a kind to the end —
//! and nothing signs one ([[Q36]]). ⇒ *I looked and found nothing* and *I could not look* both come
//! back as [`Verdict::Undecided`], and the type does not offer a way to say otherwise.
//!
//! ⚠⚠ **This is a real loss and it is the right one.** A `NotAdmitted` that an outage can produce is
//! worse than no `NotAdmitted` at all: it turns a server being slow into a statement about a person.
//! The variant returns when a coverage proof exists to earn it.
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
    /// It is not satisfied, or could not be decided, and why.
    ///
    /// ⚠⚠ **A surface must not render this as a refusal.** *I could not decide* and *no* are different
    /// answers, and showing a locked door for the first is how an outage becomes an accusation. See
    /// this module's header for why there is no third value.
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
}

impl From<&CurrentAudiencePolicy> for EffectiveAudience {
    fn from(p: &CurrentAudiencePolicy) -> Self {
        EffectiveAudience {
            resource: p.resource().to_vec(),
            policy: p.expression().clone(),
        }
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
    Ok(EffectiveAudience {
        resource: child.resource().to_vec(),
        policy: Predicate::AllOf(vec![parent.policy.clone(), child.expression().clone()]),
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
        // ⛔⛔ **Collapsed on purpose.** The evaluator's `NotSatisfied` is earned by a survey nothing
        // signs, so promoting it to a product *no* would let a reader's incomplete view — or an index
        // that simply answered `[]` — become a statement about a person. See the module header.
        Outcome::NotSatisfied => Verdict::Undecided(AuthzRefusal::MissingEvidence(
            "a proof that this reader saw every claim there was",
        )),
        Outcome::Undecided(refusal) => Verdict::Undecided(refusal),
    }
}
