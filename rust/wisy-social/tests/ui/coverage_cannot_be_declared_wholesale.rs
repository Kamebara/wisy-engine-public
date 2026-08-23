//! Evidence is built, never declared — so *I surveyed everything* cannot be the default.
//!
//! ⛔⛔ `Evidence`'s fields were public, which meant its coverage list was whatever suited the answer,
//! and a list assembled from an index's silence looked exactly like a survey somebody had done.

use wisy_protocol::authz::{CoverageDomain, CoverageUnit, Evidence, EvidenceClaim};

fn main() {
    // ⛔ The container.
    let _ = Evidence {
        subject: "did:plc:me".into(),
        claims: Vec::<EvidenceClaim>::new(),
        coverage: Vec::<CoverageUnit>::new(),
    };
    // ⛔⛔ And the unit itself, which is the one that matters now: a `CoverageUnit` a caller could type
    //    out names an **issuer**, so it would earn a definitive negative about anybody at all. Its only
    //    producer checks an enumeration against a signed head.
    let _ = CoverageUnit {
        issuer: "did:plc:somebody".into(),
        kind: "membership".into(),
        domain: CoverageDomain::WholeCollection,
        revision: 1,
        root: [0u8; 32],
    };
}
