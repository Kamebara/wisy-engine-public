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
//! ## ⛔⛔ A bag of records is not all one thing, and the first cut treated it as two
//!
//! Two faults, both measured on `88382f7` in `tests/resolver.rs`:
//!
//! - **The rival scan read a pair, not a set.** It took the first top-revision candidate as the head
//!   and compared it with exactly one other. Given `A, A, B` — a duplicate in front of a genuine
//!   rival — it returned `A` and never looked at `B`, so **whichever contestant a repository listed
//!   first won**. Reversing the order returned `AmbiguousAuthority`. An answer that depends on
//!   listing order is the ranking-before-verifying shape one level along.
//! - **One unbindable record ended the question.** Every candidate went through `collect::<Result<_,
//!   _>>()?`, so a stranger who published a policy with the authority's DID written on it made the
//!   authority's own policy unresolvable — **a denial of service by writing somebody else's name
//!   down.**
//!
//! ⇒ [`VerifiedRevocation::authorises`](crate::VerifiedRevocation::authorises) already settled this
//! second question one layer over, and in the same words: *a stranger's withdrawal is not a weaker
//! withdrawal, it is not one at all*, ignored rather than raised, because raising it would let anybody
//! make a target unreadable by publishing rubbish. The same sentence decides here.
//!
//! ## ⚡⚡ Ignoring and refusing are two different sentences, and only the account's line separates them
//!
//! *Not this authority's* and *this authority's, under a key it has since retired* look identical from
//! a signature alone, and they must not be treated alike:
//!
//! | the signing key | | |
//! |---|---|---|
//! | never in this account's line | **ignored** | a key that was never theirs says nothing in their name — and a stranger cannot provoke it into an error |
//! | in the line, at a retired position | [`AuthzRefusal::SignerRetired`] | ⛔⛔ **dropping it silently is a downgrade**: revision 2 under the old key and revision 1 under the new one would hand the Space its own superseded policy back |
//! | the current one | a candidate | |
//!
//! ⚠ Which is why this takes the authority's proved identity line and not merely its current key.
//! ⓘ A stranger can never cause the middle row: only the account itself ever held those keys.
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

use wisy_engine::VerifiedSigner;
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
/// `signers` is the authority account's proved identity line, as [`wisy_engine::verified_signers`]
/// returns it. See this module's header for every outcome and for why the line is needed rather than
/// just the current key.
pub fn current_audience_policy(
    authority: &VerifiedAuthority,
    signers: &[VerifiedSigner],
    held: &[SignatureCheckedPolicy],
    floor: Option<&PolicyRevisionFloor>,
) -> Result<CurrentAudiencePolicy, AuthzRefusal> {
    // ⛔ The line has to be *this* authority's, and has to reach the key the Engine proved. Without
    // this a caller could hand in a thinner line and turn the account's own records into noise.
    if !signers.iter().any(|s| {
        s.did() == authority.did()
            && s.signing_public() == authority.signing_public()
            && s.is_current()
    }) {
        return Err(AuthzRefusal::MissingEvidence(
            "this authority's own proved identity line",
        ));
    }

    // ⛔ Bound before compared, every one of them. Choosing a head among candidates that had not yet
    // been proved to be this authority's is the shape that broke the identity resolver.
    let mut bound: Vec<HistoricallyVerifiedPolicy> = Vec::new();
    for p in held {
        if p.issuer() != authority.did() {
            continue; // somebody else's statement about their own resource
        }
        match signers
            .iter()
            .find(|s| s.did() == authority.did() && s.signing_public() == p.signer_key())
        {
            // ⚠⚠ A key this account has never held. Ignored, not raised: see the header — raising it
            // hands a stranger the power to make a Space unreadable.
            None => continue,
            // ⛔⛔ A key this account really held and has since retired. Undecidable here, and
            // silently dropping it is a downgrade, so it stops.
            Some(s) if !s.is_current() => return Err(AuthzRefusal::SignerRetired),
            Some(_) => bound.push(HistoricallyVerifiedPolicy::of(authority, p)?),
        }
    }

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

    // ⛔⛔ **Every top-revision candidate, not the first two.** The version this replaces compared the
    // head with one rival and returned, so a duplicate standing in front of a genuine contestant hid
    // it and the repository's listing order decided the Space's audience.
    let top = bound.iter().map(|p| p.revision).max().expect("non-empty");
    let mut head: Option<&HistoricallyVerifiedPolicy> = None;
    for p in bound.iter().filter(|p| p.revision == top) {
        match head {
            None => head = Some(p),
            // ⚡ Restatements of one policy are not a contest, however many arrive — a repository
            // serving the same record twice is an ordinary thing and must not brick a Space.
            Some(h) if h.policy != p.policy => return Err(AuthzRefusal::AmbiguousAuthority),
            Some(_) => {}
        }
    }
    let head = head.expect("non-empty");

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
