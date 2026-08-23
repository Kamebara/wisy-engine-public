//! Which audience policy is the one **in force** — a question a signature cannot answer alone.
//!
//! ## ⛔⛔ A number inside a signature is not rollback protection
//!
//! [`wisy_protocol::authz::PolicyStatement`] binds a `revision`, and the round that added it wrote
//! that this stopped a replaced policy being presented as the current one. It did not. Nothing read
//! the number. The authority signed revision 1 (`Anyone`) and then revision 2 (nobody); a caller
//! handed the verdict revision 1 and got `Admitted`. Measured green on `60bea37`,
//! `tests/bypasses.rs`.
//!
//! ⚠⚠ **The comment claiming the protection was the protection**, which is the same fault as a type
//! called verified that any caller could mint — one layer up, and written by the same hand.
//!
//! ## ⇒ Two types, because they are two different claims
//!
//! - [`HistoricallyVerifiedPolicy`] — *this authority signed this expression for this resource at this
//!   revision.* True for ever, about a moment. Not a licence.
//! - [`CurrentAudiencePolicy`] — *and it is the highest revision this reader can establish.* The only
//!   thing [`crate::audience_verdict`] takes.
//!
//! ## ⚡ The resolver, and what it can honestly promise
//!
//! [`current_audience_policy`] takes every policy a reader holds for one resource and:
//!
//! | | |
//! |---|---|
//! | two revisions, one authority | the **higher** decides; the lower stays history |
//! | two policies at **one** revision | [`AuthzRefusal::AmbiguousAuthority`] — a contest, and nothing here picks a winner |
//! | a head **below** what this reader already proved | [`AuthzRefusal::Superseded`] — a rollback, refused |
//! | nothing at all | [`AuthzRefusal::MissingEvidence`] |
//!
//! ⛔⛔ **Ranking rivals is how the identity resolver was broken** (`b70d30a`): a forged low key won
//! permanently because the code chose before it verified. Every candidate here is bound to the proved
//! authority *before* any comparison, and a tie is reported rather than resolved.
//!
//! ## ⚠⚠ The honest residual, named rather than hidden
//!
//! [`PolicyRevisionFloor`] is what this reader has itself established, carried forward — the same
//! shape, and the same guarantee, as the Space authority floor: **monotonic, and the only direction is
//! forward.** What it cannot do is protect a reader's *first* sight of a resource. A reader that has
//! never seen revision 2 and is served only revision 1 has no way to know 2 exists; that needs a
//! signed head, or a coverage proof, and both need a record shape nobody has ruled on ([[Q34]],
//! [[Q36]]). ⇒ trust-on-first-observation, exactly as everywhere else in this workspace, said out loud
//! rather than papered over.

use wisy_protocol::authz::{AuthzRefusal, Predicate, SignatureCheckedPolicy};

use crate::authority::VerifiedAuthority;

/// A policy the authority over its resource really signed.
///
/// ⛔ Bound to that authority by **key**, not by DID string — the fault that made an attacker-signed
/// policy in the founder's name the Space's audience.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricallyVerifiedPolicy {
    resource: Vec<String>,
    revision: u64,
    policy: Predicate,
}

impl HistoricallyVerifiedPolicy {
    /// Bind a signature-checked policy to the authority that governs its resource.
    ///
    /// ⚠⚠ **Three checks, and dropping any one of them is silent.** Without the DID comparison the
    /// statement is about somebody else; without the **key** comparison anybody can write anybody's
    /// name into `issuer`; without the containment check a policy signed for one branch decides a
    /// sibling it never mentioned.
    pub fn of(
        authority: &VerifiedAuthority,
        policy: &SignatureCheckedPolicy,
    ) -> Result<Self, AuthzRefusal> {
        if policy.issuer() != authority.did() || policy.signer_key() != authority.signing_public() {
            return Err(AuthzRefusal::WrongIssuer);
        }
        if !authority.governs(policy.resource()) {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
        Ok(HistoricallyVerifiedPolicy {
            resource: policy.resource().to_vec(),
            revision: policy.revision(),
            policy: policy.policy().clone(),
        })
    }

    /// What it governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
    /// Which revision of that resource's policy it is.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// The highest revision one reader has established for one resource, carried forward.
///
/// ⚡⚡ **Monotonic, and the only direction is forward.** Same rule as the Space authority floor, and
/// for the same reason: the copy an attacker would rather a reader used is always the *older* one, so
/// there is no newest-wins here and no timestamp to lie about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRevisionFloor {
    resource: Vec<String>,
    revision: u64,
}

impl PolicyRevisionFloor {
    /// What it is about.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
    /// The revision already proved.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Fold another floor into this one, keeping the further-along of the two.
    ///
    /// ⛔ A floor about a different resource is refused rather than dropped: it is a caller mixing two
    /// stores, and there is no reading of it that is safe to ignore.
    pub fn merge(&self, other: &PolicyRevisionFloor) -> Result<PolicyRevisionFloor, AuthzRefusal> {
        if self.resource != other.resource {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
        Ok(PolicyRevisionFloor {
            resource: self.resource.clone(),
            revision: self.revision.max(other.revision),
        })
    }
}

/// The policy in force for a resource, as far as this reader can establish it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentAudiencePolicy {
    resource: Vec<String>,
    revision: u64,
    policy: Predicate,
}

impl CurrentAudiencePolicy {
    /// What it governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
    /// Which revision decided.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// The floor to carry forward, so this reader can never be walked back below what it just proved.
    pub fn floor(&self) -> PolicyRevisionFloor {
        PolicyRevisionFloor {
            resource: self.resource.clone(),
            revision: self.revision,
        }
    }
    pub(crate) fn expression(&self) -> &Predicate {
        &self.policy
    }
}

/// Resolve the policy in force from what a reader holds — the **only** producer of
/// [`CurrentAudiencePolicy`].
///
/// See this module's header for the four outcomes and the residual.
pub fn current_audience_policy(
    authority: &VerifiedAuthority,
    held: &[SignatureCheckedPolicy],
    floor: Option<&PolicyRevisionFloor>,
    _now_ms: u64,
) -> Result<CurrentAudiencePolicy, AuthzRefusal> {
    // ⛔ Bound before compared, every one of them. Choosing a head among candidates that had not yet
    // been proved to be this authority's is the shape that broke the identity resolver.
    let bound: Vec<HistoricallyVerifiedPolicy> = held
        .iter()
        .map(|p| HistoricallyVerifiedPolicy::of(authority, p))
        .collect::<Result<_, _>>()?;

    let first = bound.first().ok_or(AuthzRefusal::MissingEvidence(
        "any policy at all for this resource",
    ))?;
    // ⓘ One resource per resolution. Two resources in one call is a caller asking two questions and
    // getting one answer, which is how a Space's policy ends up deciding a section.
    if bound.iter().any(|p| p.resource != first.resource) {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    if let Some(f) = floor {
        if f.resource != first.resource {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
    }

    let top = bound.iter().map(|p| p.revision).max().expect("non-empty");
    let mut rivals = bound.iter().filter(|p| p.revision == top);
    let head = rivals.next().expect("non-empty");
    if let Some(other) = rivals.next() {
        // ⚡ Byte-identical restatements of one policy are not a contest — a repository serving the
        // same record twice is an ordinary thing and must not brick a Space.
        if other.policy != head.policy {
            return Err(AuthzRefusal::AmbiguousAuthority);
        }
    }

    if let Some(f) = floor {
        if top < f.revision {
            return Err(AuthzRefusal::Superseded {
                by: f.revision.to_string(),
            });
        }
    }

    Ok(CurrentAudiencePolicy {
        resource: head.resource.clone(),
        revision: head.revision,
        policy: head.policy.clone(),
    })
}
