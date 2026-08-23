//! A supporter cannot be written into existence, and standings are not a ladder.
//!
//! ⛔⛔ The type's fields were public and its doc called it *one verified relationship*.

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

    // ⛔ And there is no ordering, so *at least a supporter* cannot be asked.
    let _ = StandingKind::Support < StandingKind::Authority;
}
