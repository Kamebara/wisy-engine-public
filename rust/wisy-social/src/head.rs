//! Which collection head is the one in force — and **saying out loud** when that cannot be known.
//!
//! ## ⛔⛔ A head cannot see its own successor
//!
//! Measured on `574e04a`, and it is the fact this whole module is shaped around. *This is current* and
//! *this was current* are the same bytes: the identical revision-1 record is the head to a reader
//! holding only it, and history to a reader holding revision 2. The answer came from the reader's
//! **set**, never from the signature — and no field the issuer writes changes that, because the issuer
//! chooses every field.
//!
//! ⇒ a head does not remove trust-on-first-observation. It **moves it onto the head**, where it is one
//! object per collection instead of one per record — cheap to carry, and hard to be starved of.
//!
//! ## ⚡⚡ [[Q38]]'s ruling: automatic TOFU, and the API may not hide it
//!
//! The first correctly verified head becomes a **sealed monotonic floor**, and the reader never goes
//! below it again. What that cannot do is make a *first* sight fresh — there is nothing to compare it
//! against, by definition.
//!
//! ⛔⛔ So [`current_collection_head`] does not answer with a head. It answers with a
//! [`HeadObservation`], and the two variants are the whole ruling:
//!
//! | | |
//! |---|---|
//! | [`HeadObservation::FirstSight`] | verified, and **freshness is not established** — a served-old-head attack is indistinguishable from the truth here |
//! | [`HeadObservation::Established`] | at or above a floor this reader itself proved earlier |
//!
//! ⚠⚠ **A caller that wants the head has to say which of the two it is looking at.** Returning
//! `Ok(head)` and documenting the caveat is exactly what the ruling refuses: a caveat in prose is a
//! rule somebody remembers, and this one has to survive being forgotten.
//!
//! ⓘ Core, a relay and a PDS hint are **not** freshness authorities and appear nowhere in this file.
//! Where something was read is not evidence about it ([[D64.1]]).
//!
//! ## ⛔⛔ And a rollback below the floor is refused, not preferred against
//!
//! The copy an attacker would rather a reader used is always the *older* one. There is no
//! newest-wins here and no timestamp to lie about — the same rule, and the same direction, as
//! [`crate::PolicyRevisionFloor`] and the Space authority floor.

use wisy_engine::{EngineCollectionHead, VerifiedSigner};
use wisy_protocol::authz::{AuthzRefusal, HeadRepresentation};

use crate::authority::VerifiedAuthority;
use crate::coverage::carriage;

/// A head proved to be the authority's own, over a collection the authority governs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCollectionHead {
    proof: EngineCollectionHead,
}

impl VerifiedCollectionHead {
    /// Bind an engine-proved head to the authority that governs its collection.
    ///
    /// ⚡ Two checks here rather than three, and the missing one is **already stronger**: a
    /// [`EngineCollectionHead`] only exists because the Engine matched the signing key against a
    /// position of the owner's own walked identity line. Comparing it again against the authority's
    /// *current* key would refuse exactly the heads a rotation checkpoint lawfully carried forward —
    /// the narrowing that [[Q39]]'s ruling makes wrong. ⓘ What stays: the DID must be the authority's,
    /// and the collection must be inside what it governs.
    pub fn of(
        authority: &VerifiedAuthority,
        head: &EngineCollectionHead,
    ) -> Result<Self, AuthzRefusal> {
        if head.owner() != authority.did() {
            return Err(AuthzRefusal::WrongIssuer);
        }
        if !authority.governs(head.collection()) {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
        Ok(VerifiedCollectionHead {
            proof: head.clone(),
        })
    }

    /// Which collection.
    pub fn collection(&self) -> &[String] {
        self.proof.collection()
    }
    /// Its monotonic position.
    pub fn revision(&self) -> u64 {
        self.proof.revision()
    }
    /// Its derived name.
    pub fn id(&self) -> &str {
        self.proof.id()
    }
    /// How many ids it commits to.
    pub fn count(&self) -> u64 {
        self.proof.count()
    }
    /// Whether the committed ids are public or sealed.
    pub fn representation(&self) -> HeadRepresentation {
        self.proof.representation()
    }
    /// The engine's proof, for a coverage witness.
    pub fn proof(&self) -> &EngineCollectionHead {
        &self.proof
    }

    /// The floor to carry forward, so this reader can never be walked back below what it just proved.
    pub fn floor(&self) -> CollectionHeadFloor {
        CollectionHeadFloor {
            collection: self.proof.collection().to_vec(),
            revision: self.proof.revision(),
        }
    }
}

/// The highest head revision one reader has established for one collection, carried forward.
///
/// ⚡⚡ **Monotonic, and the only direction is forward.** ⓘ It is meant to be sealed alongside the
/// account's other reader state — [`wisy_protocol::checkpoint`]'s account key is what makes that
/// possible on a second device, and a floor a host stored in the clear would be a floor an attacker
/// could lower.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectionHeadFloor {
    collection: Vec<String>,
    revision: u64,
}

impl CollectionHeadFloor {
    /// What it is about.
    pub fn collection(&self) -> &[String] {
        &self.collection
    }
    /// The revision already proved.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Fold another floor into this one, keeping the further-along of the two.
    ///
    /// ⛔ A floor about a different collection is refused rather than dropped: it is a caller mixing
    /// two stores, and there is no reading of that which is safe to ignore.
    pub fn merge(&self, other: &CollectionHeadFloor) -> Result<CollectionHeadFloor, AuthzRefusal> {
        if self.collection != other.collection {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
        Ok(CollectionHeadFloor {
            collection: self.collection.clone(),
            revision: self.revision.max(other.revision),
        })
    }
}

/// What a reader established about a collection's head — **including whether it could establish
/// freshness at all.**
/// ⛔⛔ **Both variants are `#[non_exhaustive]`, and that is not tidiness.** They were plain tuple
/// variants, and a consumer holding the `FirstSight` a resolver had just handed it could take the head
/// out and put it straight back into `Established` — **laundering a first sight into an established
/// position**, which is precisely and only what this type exists to prevent. ⓘ Found while writing
/// the compile-fail test for it, not by reading the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadObservation {
    /// Verified, and this reader had nothing to compare it against.
    ///
    /// ⚠⚠ **Not a weaker `Ok`.** Being served a genuine older head is indistinguishable from being
    /// served the newest one here, and it always will be. What the reader does with that is its own —
    /// the ruling is that it is *told*.
    #[non_exhaustive]
    FirstSight {
        /// The head, verified.
        head: VerifiedCollectionHead,
    },
    /// Verified, and at or above a floor this reader itself proved earlier.
    #[non_exhaustive]
    Established {
        /// The head, verified.
        head: VerifiedCollectionHead,
    },
}

impl HeadObservation {
    /// The head, whichever kind of observation this is.
    ///
    /// ⓘ Deliberately a method rather than a field: reaching the head means having matched on — or at
    /// least named — which of the two it came from.
    pub fn head(&self) -> &VerifiedCollectionHead {
        match self {
            HeadObservation::FirstSight { head } | HeadObservation::Established { head } => head,
        }
    }
    /// Whether freshness was established, rather than assumed.
    pub fn is_established(&self) -> bool {
        matches!(self, HeadObservation::Established { .. })
    }
}

/// Resolve the head in force from what a reader holds — the **only** producer of
/// [`HeadObservation`].
///
/// `signers` is the authority account's proved identity line, as [`wisy_engine::verified_signers`]
/// returns it; `carried` is every rotation this reader has verified, as [`crate::CarriedForward`]
/// proves them. See this module's header for the first-sight rule, and [`crate::carriage`] for what a
/// retired key's head is worth.
///
/// ## ⛔⛔ The line is a parameter because *retired* has no meaning without it
///
/// A head carries the position that signed it. Whether that position is still the account's, and how
/// many rotations lie between it and the current one, is a fact about the **account's line** — which
/// this function cannot infer from a bag of heads. ⇒ it takes the line and refuses if the line is not
/// this authority's, exactly as [`crate::current_audience_policy`] does.
pub fn current_collection_head(
    authority: &VerifiedAuthority,
    signers: &[VerifiedSigner],
    held: &[EngineCollectionHead],
    carried: &[crate::CarriedForward],
    floor: Option<&CollectionHeadFloor>,
) -> Result<HeadObservation, AuthzRefusal> {
    // ⛔ The line has to be *this* authority's and has to reach the key the Engine proved, or a caller
    // could hand in a thinner line and turn a rotated account's history into a current answer.
    let current_seq = signers
        .iter()
        .find(|s| {
            s.did() == authority.did()
                && s.signing_public() == authority.signing_public()
                && s.is_current()
        })
        .map(|s| s.identity_seq())
        .ok_or(AuthzRefusal::MissingEvidence(
            "this authority's own proved identity line",
        ))?;

    let mut bound: Vec<VerifiedCollectionHead> = Vec::new();
    let mut recovery_required = false;
    let mut superseded_by: Option<String> = None;
    for h in held {
        // ⓘ Somebody else's head over their own collection. Ignored rather than raised — the same
        // sentence as the policy resolver's, and for the same reason: raising it would let a stranger
        // make a collection unreadable by publishing rubbish with the right DID written on it.
        if h.owner() != authority.did() {
            continue;
        }
        if !h.signer_is_current() {
            // ⛔⛔ A retired key's head. It is in force only if an **unbroken** carriage from the
            // position that signed it to the position the account signs with now names **this** head
            // at every hop. One hop is not continuity: a collection carried `1 → 2` and dropped at
            // `2 → 3` is lost, and answering with it would be reading a two-rotations-old statement as
            // the account's current word.
            match carriage(carried, h.collection(), h.signer_seq(), current_seq) {
                // ⛔⛔ A hop that handed a **different** head on. Named rather than dropped: the
                // reader is not missing evidence in general, it is missing one specific record, and
                // saying which is the difference between *fetch this* and *something is wrong*.
                Ok(chain) => {
                    if let Some(hop) = chain.iter().find(|c| c.head_id() != h.id()) {
                        superseded_by.get_or_insert_with(|| hop.head_id().to_string());
                        continue;
                    }
                }
                // ⛔⛔ A gap or an omission in the carriage. Not an empty collection and not a missing
                // record: the account's authority over it did not survive a rotation, and only a
                // re-issue or a recovery mends that.
                Err(AuthzRefusal::RecoveryRequired) => {
                    recovery_required = true;
                    continue;
                }
                // ⚠⚠ A contest between two checkpoints, or a chain that overshoots. Raised rather than
                // flagged: unlike a gap, there is no reading of it under which some other head is the
                // honest answer.
                Err(other) => return Err(other),
            }
        }
        bound.push(VerifiedCollectionHead::of(authority, h)?);
    }

    let first = match bound.first() {
        Some(first) => first,
        // ⚠⚠ Order matters, and all three sentences are different: *nothing carried it forward*,
        // *the rotation carried a head I have not got*, and *I was given nothing at all*. Reporting
        // the last when either of the first two is true is how a rotation silently empties a
        // collection.
        None if recovery_required => return Err(AuthzRefusal::RecoveryRequired),
        None if superseded_by.is_some() => {
            return Err(AuthzRefusal::Superseded {
                by: superseded_by.expect("checked"),
            })
        }
        None => {
            return Err(AuthzRefusal::MissingEvidence(
                "any head at all for this collection",
            ))
        }
    };
    // ⓘ One collection per resolution — a caller asking two questions and getting one answer is how a
    // Space's head ends up speaking for a section.
    if bound.iter().any(|h| h.collection() != first.collection()) {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    if let Some(f) = floor {
        if f.collection != first.collection() {
            return Err(AuthzRefusal::ScopeNotNarrowed);
        }
    }

    // ⛔⛔ Every top-revision candidate, not the first two — the fault `88382f7` measured one layer
    // over, where a duplicate standing in front of a genuine rival let the repository's listing order
    // decide.
    let top = bound.iter().map(|h| h.revision()).max().expect("non-empty");
    let mut head: Option<&VerifiedCollectionHead> = None;
    for h in bound.iter().filter(|h| h.revision() == top) {
        match head {
            None => head = Some(h),
            // ⚡ A repository serving one record twice is ordinary. Two *different* heads at one
            // revision is a contest, and nothing here picks a winner.
            Some(seen) if seen.id() != h.id() => return Err(AuthzRefusal::AmbiguousAuthority),
            Some(_) => {}
        }
    }
    let head = head.expect("non-empty").clone();

    match floor {
        None => Ok(HeadObservation::FirstSight { head }),
        Some(f) if top < f.revision => Err(AuthzRefusal::Superseded {
            by: f.revision.to_string(),
        }),
        Some(_) => Ok(HeadObservation::Established { head }),
    }
}
