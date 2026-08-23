//! An object write and its head write are **one list**, and there is no way to take half of it.
//!
//! ⛔⛔ The design note said a head makes every mutation two things that can half-happen. It is false
//! in one repository — but only because nothing offers an adapter the object writes on their own. An
//! adapter handed `(records, head)` as two values writes them in two calls the first time one of them
//! needs a retry.

use wisy_social::MutationPlan;

fn main() {
    // ⛔ No constructor, so a plan cannot name a repository it does not write into.
    let _ = MutationPlan {
        repository: "did:plc:me".into(),
        writes: Vec::new(),
    };
    // ⛔ And no accessor yields the object writes without the head write.
    let plan = Option::<MutationPlan>::None.unwrap();
    let _ = plan.object_writes();
}
