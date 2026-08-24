//! ⛔⛔ **A draft is finished once, and every way of finishing it twice is a compile error.**
//!
//! An `ObjectDraft` holds one drawn content key and one drawn envelope locator. Finishing it twice
//! would seal two different bodies under **one key and one locator** — two ciphertexts a reader
//! cannot tell apart by their public bytes, and two private headers claiming to be the same envelope.
//! And attaching a file *after* the body was sealed is the very circularity this shape was built to
//! remove: the manifest could no longer travel inside the body it belongs to.
//!
//! ⇒ `finish` takes `self` by value. There is no `finish(&self)`, no `Clone`, no `reset` and no
//! setter for any coordinate — so each of the three attacks below is refused by the borrow checker
//! rather than by a rule somebody has to remember.

use wisy_social::ObjectDraft;

fn main() {
    // ⛔ 1 — two bodies under one key and one locator.
    fn finish_twice(draft: ObjectDraft) {
        let _ = draft.finish(b"one");
        let _ = draft.finish(b"two");
    }

    // ⛔ 2 — an attachment sealed after the body it should have travelled inside.
    fn attach_after_finish(draft: ObjectDraft) {
        let _ = draft.finish(b"body");
        let _ = draft.envelope_id();
    }

    // ⛔ 3 — one draft's key carried onto a second object's coordinates.
    fn reuse_the_draft(draft: ObjectDraft) -> (ObjectDraft, ObjectDraft) {
        (draft, draft)
    }

    let _ = (finish_twice, attach_after_finish, reuse_the_draft);
}
