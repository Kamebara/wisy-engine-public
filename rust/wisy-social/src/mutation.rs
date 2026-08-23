//! Changing a collection **and** its head, as one thing an adapter finds hard to split.
//!
//! ## ⚡ The price this was thought to cost, and does not
//!
//! [[Q34.2]]'s first draft said a head is a second write, so every mutation becomes two things that
//! can half-happen. That is **false** where both live in one repository, which is every *per-author*
//! head — and it was a read rather than a guess: `wisy-web/src/services/repo.ts` posts
//! `com.atproto.repo.applyWrites` with a single `repo: session.did` and takes **all the writes or
//! none**, with `swapCommit` closing the read-then-write gap. The pattern is already in use twice,
//! in `features/channels/join.ts` and `features/identity/publish.ts`.
//!
//! ⇒ object and head are **one commit**, and this type is what makes an adapter say so.
//!
//! ## ⛔⛔ The two cases that genuinely cannot be atomic
//!
//! | | why |
//! |---|---|
//! | a **blob** | uploaded before the commit that references it, so *blobs before records* stays a real hazard (`features/spaces/found.ts`) |
//! | a head over a set **other accounts write into** | no commit spans two repositories ⇒ an authority-owned registry is atomic exactly when the authority writes it itself |
//!
//! ⚡⚡ The second is the same boundary as [`crate::verified_coverage`]'s: *one commit, one repository*
//! is simultaneously why a registry can be written atomically and why a definitive negative about
//! somebody else's records stays impossible. One fact, two consequences.
//!
//! ## ⛔⛔ What this type proves, and the claim it used to make that was false
//!
//! The first version of this file said the shape **guaranteed** atomicity, because there is no
//! accessor yielding the object writes without the head write. That is not a guarantee.
//! [`MutationPlan::writes`] returns a slice, and a slice can be indexed, filtered, truncated and sent
//! in two calls. Nothing in Rust stops an adapter posting `&plan.writes()[..1]`.
//!
//! ⇒ the honest split, and both halves are needed:
//!
//! | | who establishes it |
//! |---|---|
//! | the batch is **well formed** — one repository, one collection, no id both written and removed, the head **last** | ⓘ this type, checked in [`mutation_plan`] and unrepresentable otherwise |
//! | the batch is **submitted atomically** — one `applyWrites`, all of it or none | ⛔ the submission adapter, and **only** the adapter |
//!
//! ⚠⚠ **Atomic submission is required, not guaranteed.** There is no submission adapter in this
//! workspace yet, so nothing here has ever exercised the second row — and writing that a type
//! guarantees what only a caller can do is the same fault as a comment that claims to be a check.
//!
//! ⓘ An opaque batch that could not be subsetted was considered and is not reachable without taking
//! [`MutationPlan::writes`] away, which is the one thing an adapter genuinely needs. ⇒ the residual is
//! named here rather than hidden behind a shape that half works.
//!
//! ⓘ No NSID, no rkey, no serialisation. The plan names *what changes* and *in which repository*; the
//! collection's wire names are [[Q34]]'s and are not settled.

use wisy_protocol::authz::{AuthzRefusal, CollectionHead};

/// One write inside a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Write {
    /// Create or replace a record in the collection.
    Put {
        /// Which collection, outermost segment first.
        collection: Vec<String>,
        /// The record's derived id.
        id: String,
    },
    /// Remove a record from the collection.
    Delete {
        /// Which collection.
        collection: Vec<String>,
        /// The record's derived id.
        id: String,
    },
    /// Replace the collection's head.
    ///
    /// ⓘ Always last in a plan, and the ordering is not cosmetic: a reader that somehow saw a partial
    /// commit would see the head last, which is the only order in which a torn write is merely
    /// *stale* rather than *wrong*. ⚠ It cannot happen inside one `applyWrites`; the ordering is what
    /// keeps that true if the transport is ever something weaker.
    Head {
        /// Which collection.
        collection: Vec<String>,
        /// The new head's derived id.
        id: String,
        /// Its monotonic position.
        revision: u64,
    },
}

/// Every write one mutation needs, in one repository, in order.
///
/// ⚠⚠ **A well-formed batch that an adapter must submit atomically.** There is no accessor yielding
/// the object writes on their own, which makes splitting them awkward — and awkward is not
/// impossible. See the module header for the line between what this type proves and what only a
/// single `applyWrites` call can.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationPlan {
    repository: String,
    writes: Vec<Write>,
}

impl MutationPlan {
    /// The repository every write in this plan belongs to.
    ///
    /// ⚠⚠ **Singular, and this one really is structural.** A plan spanning two accounts is
    /// unrepresentable here, which is exactly right: no commit spans two repositories, so a type that
    /// could express one would be promising something the transport cannot do. ⓘ Note what it is
    /// *not*: this says the batch belongs to one commit, not that one commit is what it gets.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Every write, in order, **to be submitted as one commit**.
    ///
    /// ⛔⛔ **The whole slice or the plan means nothing.** A caller that posts a prefix of this has
    /// written objects with no head, or a head over objects that are not there — the very split the
    /// plan exists to describe. Nothing in this signature can stop that; it is stated so an adapter
    /// author reads it rather than infers it.
    pub fn writes(&self) -> &[Write] {
        &self.writes
    }
}

/// Build the plan for a mutation and the head that follows it.
///
/// ⛔ Refuses when the head is not the mutating account's own, or governs a different collection from
/// the records — a plan that mixed two repositories or two collections is the split this type exists
/// to prevent, arriving through the front door.
pub fn mutation_plan(
    repository: &str,
    collection: &[String],
    puts: &[String],
    deletes: &[String],
    head: &CollectionHead,
) -> Result<MutationPlan, AuthzRefusal> {
    if head.owner != repository {
        return Err(AuthzRefusal::WrongIssuer);
    }
    if head.collection != collection {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    // ⛔ One id cannot be both written and removed in one commit. Silently preferring either is a
    // verifier deciding what the caller meant.
    if puts.iter().any(|p| deletes.contains(p)) {
        return Err(AuthzRefusal::AmbiguousAuthority);
    }
    let mut writes: Vec<Write> = Vec::with_capacity(puts.len() + deletes.len() + 1);
    for id in puts {
        writes.push(Write::Put {
            collection: collection.to_vec(),
            id: id.clone(),
        });
    }
    for id in deletes {
        writes.push(Write::Delete {
            collection: collection.to_vec(),
            id: id.clone(),
        });
    }
    writes.push(Write::Head {
        collection: collection.to_vec(),
        id: wisy_protocol::authz::head_id(head),
        revision: head.revision,
    });
    Ok(MutationPlan {
        repository: repository.to_string(),
        writes,
    })
}
