//! A head over **somebody else's** collection, proved to answer one policy leaf — the boundary the
//! Space-authority verifier cannot be stretched to cover.
//!
//! ## ⛔⛔ Why [`crate::VerifiedCollectionHead`] is the wrong type for this, and stretching it was the bug
//!
//! [`VerifiedCollectionHead::of`](crate::VerifiedCollectionHead::of) binds a head to a
//! [`VerifiedAuthority`] — the account that governs the Space — and that is exactly right for the
//! Space's own collections. A policy leaf names **whose word counts**, and the settled product's
//! audiences read leaves whose issuer is not the founder: a paid entitlement issued by a payments
//! account, a label by a moderation service, a role by a delegate.
//!
//! > ⇒ pushing such a head through the Space verifier has only two outcomes and both are wrong. It is
//! > refused, so no external issuer can ever decide a generation; or the check is loosened, and then
//! > the Space's **own** verifier stops proving the thing it exists to prove.
//!
//! ⇒ a second, narrower boundary, which weakens nothing: the head is bound to **its own issuer's**
//! proved identity line, and to the family and the policy leaf it claims to answer.
//!
//! ## ⛔ The four checks, and what each one closes
//!
//! | | |
//! |---|---|
//! | the Engine-proved head's owner is the family's issuer | else a stranger's head is offered as this issuer's word |
//! | the head is over the family's **own** collection | else a trusted issuer's head over an unrelated collection becomes whatever the caller called it — the same laundering [`crate::ClaimFamily`] documents |
//! | the family's kind and domain are the ones a generation may read | a slice of a collection is a number about part of a set, never the set |
//! | a retired signing key is carried forward, hop by hop, to the issuer's current position | [[Q39]]'s rule, unchanged and re-used rather than re-stated |
//!
//! ⚠⚠ **And the scope is deliberately *not* a field here.** A [`crate::ClaimFamily`] is a statement
//! about a **record layout** — one account, one collection, one kind — and a layout has no scope. The
//! scope belongs to the policy **leaf**, which is why two leaves reading one issuer's one kind at two
//! different scopes are two entries of the generation over **one** family. See
//! [`crate::audience_snapshot`].

use wisy_engine::{EngineCollectionHead, VerifiedSigner};
use wisy_protocol::authz::{AuthzRefusal, CoverageDomain};

use crate::coverage::{carriage, ClaimFamily};
use crate::CarriedForward;

/// One claim family and the head over it, proved against **the family's own issuer**.
///
/// ⛔⛔ **Private fields, one producer.** A caller able to type one out could name any issuer beside
/// any collection at any revision, which is the whole of an audience generation — and therefore the
/// whole of who the next content key reaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFamilyHead {
    issuer: String,
    kind: String,
    collection: Vec<String>,
    domain: CoverageDomain,
    head_id: String,
    revision: u64,
}

impl VerifiedFamilyHead {
    /// Whose records these are.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The claim kind the collection holds.
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// Which collection.
    pub fn collection(&self) -> &[String] {
        &self.collection
    }
    /// How far a complete enumeration of it reaches.
    pub fn domain(&self) -> &CoverageDomain {
        &self.domain
    }
    /// The head's derived name.
    ///
    /// ⚡⚡ **In the generation because a revision cannot separate rivals.** Two different signed heads
    /// at revision 4 are two statements about who is in the set; a mark of `4` is the same number for
    /// both, and a generation made only of numbers would name them identically.
    pub fn head_id(&self) -> &str {
        &self.head_id
    }
    /// Its monotonic position.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// Prove one issuer's head over one of its own collections — the **only** producer of
/// [`VerifiedFamilyHead`].
///
/// `signers` is the **issuer's** proved identity line, as [`wisy_engine::verified_signers`] returns
/// it; `carried` is every rotation of that account this reader has verified.
///
/// ⛔⛔ **Not the Space's line and not the Space's authority.** A leaf that reads a payments account's
/// entitlements is answered by that account's repository, signed by that account's key, and carried by
/// that account's rotations. Reaching for the Space's authority here would be asking the wrong account
/// whether a record is current. ⓘ Which account it must be is not the caller's either — it comes from
/// [`ClaimFamily::issuer`], and [`crate::audience_snapshot`] compares that against the **signed policy
/// leaf** before the family is allowed to decide anything.
///
/// ⚠ Domain is checked here rather than at the snapshot, because it is a fact about the family and a
/// [`CoverageDomain::Within`] family can still be perfectly sound evidence for
/// [`crate::verified_coverage`] — it is only a *generation* it cannot answer.
pub fn verified_family_head(
    family: &ClaimFamily,
    signers: &[VerifiedSigner],
    head: &EngineCollectionHead,
    carried: &[CarriedForward],
) -> Result<VerifiedFamilyHead, AuthzRefusal> {
    if head.owner() != family.issuer() {
        return Err(AuthzRefusal::WrongIssuer);
    }
    // ⛔⛔ Equality, never containment. A head over a collection merely *inside* the family's is a
    // narrower set wearing the family's name — the third row of `ClaimFamily`'s own laundering table.
    if head.collection() != family.collection() {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    // ⛔ A generation is over the whole of a collection or it is a number about part of one.
    if !matches!(family.domain(), CoverageDomain::WholeCollection) {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    // ⛔ The line has to be the issuer's own and has to reach the key the Engine proved, exactly as
    // `current_collection_head` requires of the authority's — a thinner line turns a rotated account's
    // history into a current answer.
    let current_seq = signers
        .iter()
        .find(|s| s.did() == family.issuer() && s.is_current())
        .map(|s| s.identity_seq())
        .ok_or(AuthzRefusal::MissingEvidence(
            "this issuer's own proved identity line",
        ))?;
    if !head.signer_is_current() {
        // ⛔⛔ [[Q39]]'s rule, re-used rather than re-stated: an **unbroken** carriage from the position
        // that signed this head to the position the account signs with now, naming **this** head at
        // every hop. One hop is not continuity.
        let chain = carriage(carried, head.collection(), head.signer_seq(), current_seq)?;
        if let Some(hop) = chain.iter().find(|c| c.head_id() != head.id()) {
            return Err(AuthzRefusal::Superseded {
                by: hop.head_id().to_string(),
            });
        }
    }
    Ok(VerifiedFamilyHead {
        issuer: family.issuer().to_string(),
        kind: family.kind().to_string(),
        collection: family.collection().to_vec(),
        domain: family.domain().clone(),
        head_id: head.id().to_string(),
        revision: head.revision(),
    })
}
