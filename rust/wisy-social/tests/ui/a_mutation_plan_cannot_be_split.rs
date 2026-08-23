//! A plan is **built**, never declared — and that is the whole of what this file proves.
//!
//! ⛔⛔ **The version this replaces asserted a guarantee that does not exist.** It also checked that no
//! `object_writes()` accessor existed, and the prose around it said the shape therefore made a split
//! impossible. It does not: `MutationPlan::writes` returns a slice, and a slice can be indexed,
//! truncated and posted in two calls. Atomic submission is something the adapter does, not something
//! the type enforces — so the compile-fail suite asserts only the part that really is structural.

use wisy_social::MutationPlan;

fn main() {
    // ⛔ No constructor, so a plan cannot name a repository it does not write into, skip the head, or
    //    put two collections in one commit. That much the type does decide.
    let _ = MutationPlan {
        repository: "did:plc:me".into(),
        writes: Vec::new(),
    };
}
