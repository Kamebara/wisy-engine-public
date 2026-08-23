//! A supporter cannot be written into existence.
//!
//! ⛔⛔ The type's fields were public and its doc called it *one verified relationship*.
//!
//! ⓘ **This file used to carry the ordering case as well, and was proving only that.** The compiler
//! stops at the first type error, so the struct literal below never produced a diagnostic and the
//! `.stderr` pinned the *second* half alone — a test that silently proved half of what it claimed,
//! which is the exact trap the previous round wrote down one file over. The ordering half is now
//! `a_standing_is_not_a_ladder.rs`.

use wisy_social::{ObservedStanding, StandingKind};

fn main() {
    let _ = ObservedStanding {
        kind: StandingKind::Support,
        subject: "did:plc:me".into(),
        issuer: "did:plc:the-space".into(),
        claim_kind: "support".into(),
        scope_path: vec!["space".into()],
        not_before: 0,
        not_after: u64::MAX,
    };
}
