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
//! ## ⛔ Why this is a type rather than a convention
//!
//! An adapter handed `(record, head)` as two values writes them in two calls the first time one of
//! them needs a retry. [`MutationPlan`] hands back **one** list, in order, with no accessor that
//! yields the object write without the head write — so splitting them is a thing an adapter has to
//! set out to do rather than a thing it does by accident.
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
/// ⛔⛔ **There is no accessor that yields the object writes alone.** [`Self::writes`] is the whole
/// list or nothing, which is what makes *both or neither* a property of the shape rather than of an
/// adapter's discipline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationPlan {
    repository: String,
    writes: Vec<Write>,
}

impl MutationPlan {
    /// The repository every write in this plan belongs to.
    ///
    /// ⚠⚠ **Singular, and that is the atomicity guarantee stated as a field.** A plan that spanned two
    /// accounts would be unrepresentable here, which is exactly right: no commit spans two
    /// repositories, so a type that could express one would be promising something the transport
    /// cannot do.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Every write, in order, to go into **one** commit.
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
