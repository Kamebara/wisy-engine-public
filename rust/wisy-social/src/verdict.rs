//! One verifier answer, for every adapter — and an audience policy nobody can invent.
//!
//! ⚡⚡ **One result type, consumed by Web, Mobile and Core alike.** Three surfaces each deriving their
//! own conclusion from the same evidence is three trust rules, and the third one is always the one
//! nobody tested. ⇒ [`audience_verdict`] answers, and an adapter renders.
//!
//! ## ⛔⛔ The seam this module used to be
//!
//! `audience_verdict` took `policy: &Predicate` — a bare expression. Every check under it was exact,
//! and the thing being checked was **whatever the calling code passed**. Nothing said the party who
//! governs the object had ever written that expression, nothing bound it to the object, and nothing
//! stopped an old policy being presented after the one that replaced it. ⓘ The module even documented
//! that a predicate *arrived unsigned authorises nothing however it evaluates* — and then took one.
//!
//! ⇒ [`VerifiedAudiencePolicy`] is the only thing that reaches the verdict, and the only way to build
//! one is [`VerifiedAudiencePolicy::of`], which requires:
//!
//! 1. a [`VerifiedAuthority`] — the Engine's proved answer to *who governs this*;
//! 2. a [`wisy_protocol::authz::VerifiedPolicy`] — a signature this crate did not check by eye;
//! 3. that the policy's **issuer is that authority**;
//! 4. that the policy's **resource is one that authority governs**;
//! 5. that the object being asked about is **inside the policy's own resource**.
//!
//! ⚠⚠ Four and five are two different checks and dropping either is silent. Without four, anybody who
//! speaks for any Space writes policy for every Space. Without five, a policy signed for one section
//! answers about a different one.
//!
//! ## ⚡⚡ Inheritance is an intersection, so broadening is unrepresentable
//!
//! The settled rule is that a child may inherit or narrow its parent's audience and **never silently
//! broaden it**. The obvious build is to let a child state its own audience and then check it against
//! the parent's — and *check* is the weak word: it needs a comparison over two arbitrary expressions,
//! which is undecidable in general and merely hard in the cases that matter.
//!
//! ⇒ [`inherit`] takes two **verified** policies and returns an [`EffectiveAudience`] that is their
//! conjunction. A conjunction admits nobody the parent did not, by construction, whatever the child
//! says. ⓘ It takes verified policies rather than expressions for the reason above: an `inherit` over
//! bare predicates is the same hole in a second doorway.
//!
//! ⓘ It costs one thing, stated rather than hidden: a child cannot *re-admit* somebody the parent
//! excludes. That is the rule, not a limitation of it.

use crate::authority::VerifiedAuthority;
use wisy_protocol::authz::{evaluate, AuthzRefusal, Evidence, Outcome, Predicate, VerifiedPolicy};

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

/// A policy that the party who governs the resource actually signed.
///
/// ⛔ Private field, one constructor. See the module header for the four bindings it enforces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAudiencePolicy {
    resource: Vec<String>,
    revision: u64,
    policy: Predicate,
}

impl VerifiedAudiencePolicy {
    /// Bind a verified policy statement to the authority that governs its resource.
    pub fn of(
        authority: &VerifiedAuthority,
        policy: &VerifiedPolicy,
    ) -> Result<Self, AuthzRefusal> {
        // ⓘ `WrongIssuer` rather than `MissingEvidence`: the signature is intact and its author is who
        // they say they are — they are simply not the party whose word decides this resource.
        if policy.issuer() != authority.did() {
            return Err(AuthzRefusal::WrongIssuer);
        }
        if !authority.governs(policy.resource()) {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
        Ok(VerifiedAudiencePolicy {
            resource: policy.resource().to_vec(),
            revision: policy.revision(),
            policy: policy.policy().clone(),
        })
    }

    /// What this policy governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }

    /// Which revision of that resource's policy it is.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// One or more verified policies that together decide an object.
///
/// ⓘ Its only constructors are [`From<&VerifiedAudiencePolicy>`] and [`inherit`], so the expression a
/// verdict is taken over is always something signed or the conjunction of things that were.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveAudience {
    resource: Vec<String>,
    policy: Predicate,
}

impl From<&VerifiedAudiencePolicy> for EffectiveAudience {
    fn from(p: &VerifiedAudiencePolicy) -> Self {
        EffectiveAudience {
            resource: p.resource.clone(),
            policy: p.policy.clone(),
        }
    }
}

/// The effective audience of a child, given its parent's.
///
/// ⚡⚡ **A conjunction, so a child can only ever narrow.** See this module's header: the alternative is
/// a comparison between two arbitrary expressions, and this is the shape that makes the comparison
/// unnecessary.
///
/// ⛔ The child must be **inside** the parent, or this is two unrelated policies being multiplied
/// together — refused as [`AuthzRefusal::ScopeNotNarrowed`].
/// ⓘ The parent is an [`EffectiveAudience`] rather than a single policy, so nesting **accumulates**:
/// a Space, then a section, then a topic is two calls and the conjunction keeps every level. A
/// version taking two policies could only ever narrow one step, and a caller wanting three would have
/// re-derived the chain by hand.
pub fn inherit(
    parent: &EffectiveAudience,
    child: &VerifiedAudiencePolicy,
) -> Result<EffectiveAudience, AuthzRefusal> {
    if !(parent.resource.len() <= child.resource.len()
        && parent
            .resource
            .iter()
            .zip(&child.resource)
            .all(|(a, b)| a == b))
    {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    Ok(EffectiveAudience {
        resource: child.resource.clone(),
        policy: Predicate::AllOf(vec![parent.policy.clone(), child.policy.clone()]),
    })
}

/// Everything one audience decision needs, and nothing it does not.
///
/// ⓘ No fetcher, no clock, no server handle. Every field is a fact the caller already established —
/// which is what makes two readers holding the same inputs produce the same verdict.
pub struct AudienceQuestion<'a> {
    /// The signed audience in force, bound to the authority that wrote it.
    pub audience: &'a EffectiveAudience,
    /// The object, as a scope path.
    pub resource: &'a [String],
    /// The verified live claims about the subject, and the kinds the reader surveyed.
    pub evidence: &'a Evidence,
    /// The instant being asked about.
    ///
    /// ⚠ Carried because every window in this stack is judged against an explicit instant and never a
    /// wall clock. ⓘ The policy's own window was checked when it was verified.
    pub now_ms: u64,
}

/// Whether the subject is in the object's audience.
pub fn audience_verdict(q: &AudienceQuestion) -> Verdict {
    // ⚠⚠ The policy has to be about *this* object. A policy signed for a Space answers about a section
    // inside it; one signed for a different branch answers about nothing here, and saying *not
    // admitted* from it would turn a wiring mistake into a statement about a person.
    let covers = q.audience.resource.len() <= q.resource.len()
        && q.audience
            .resource
            .iter()
            .zip(q.resource)
            .all(|(a, b)| a == b);
    if !covers {
        return Verdict::Undecided(AuthzRefusal::MissingEvidence(
            "no policy from an authority over this resource",
        ));
    }
    match evaluate(&q.audience.policy, q.evidence) {
        Outcome::Satisfied => Verdict::Admitted,
        Outcome::NotSatisfied => Verdict::NotAdmitted,
        Outcome::Undecided(refusal) => Verdict::Undecided(refusal),
    }
}
