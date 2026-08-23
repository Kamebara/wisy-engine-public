//! A rotation is **walked**, never asserted — and neither is what it carried forward.
//!
//! ⛔⛔ These two are the whole of [[Q39]] as a shape. A `VerifiedRotationCheckpoint` a caller could
//! type is *my old key handed everything to my new one*, said by the old key alone — which is exactly
//! the backdating the successor's signature exists to rule out. A `CarriedForward` a caller could type
//! is worse: its `holds()` decides whether a statement the retired key signed **after** the rotation
//! counts, so a typed one lets a retired key keep signing for ever.

use wisy_engine::VerifiedRotationCheckpoint;
use wisy_social::{CarriedForward, VerifiedCoverage};

fn main() {
    let _ = VerifiedRotationCheckpoint {
        account: "did:plc:me".into(),
        from_seq: 1,
        to_seq: 2,
        heads: Vec::new(),
    };
    let _ = CarriedForward {
        collection: vec!["space:alpha".to_string()],
        from_seq: 1,
        to_seq: 2,
        head_id: "head:whatever".into(),
        members: vec!["statement:i-signed-this-afterwards".to_string()],
    };
    // ⛔ And a coverage witness, which is what earns a definitive negative about a named issuer.
    let _ = VerifiedCoverage {
        unit: Option::<wisy_protocol::authz::CoverageUnit>::None.unwrap(),
    };
}
