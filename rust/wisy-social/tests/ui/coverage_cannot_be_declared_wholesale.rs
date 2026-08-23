//! Evidence is built, never declared — so *I surveyed everything* cannot be the default.
//!
//! ⛔⛔ `Evidence`'s fields were public, which meant its coverage list was whatever suited the answer,
//! and a list assembled from an index's silence looked exactly like a survey somebody had done.

use wisy_protocol::authz::{Evidence, EvidenceClaim};

fn main() {
    let _ = Evidence {
        subject: "did:plc:me".into(),
        claims: Vec::<EvidenceClaim>::new(),
        surveyed: vec!["membership".into(), "entitlement".into()],
    };
}
