//! A DID and a key cannot be typed into a proved signer.
//!
//! ⛔⛔ **The missing fact all four bypasses went through.** Every artefact verifier checked a
//! signature under a key the caller passed and then copied the DID off the record, with nothing
//! comparing them. `VerifiedSigner` is that comparison, and there is no public function anywhere
//! taking a raw DID and a raw key and handing one back — that shape is the defect, and a careful name
//! on it would remove nothing.

use wisy_engine::VerifiedSigner;

fn main() {
    let _ = VerifiedSigner {
        did: "did:plc:whoever-i-say".into(),
        signing_public: [0u8; 32],
        identity_record_id: "made-up".into(),
        identity_fp: "made-up".into(),
        identity_seq: 1,
        retired_at_seq: None,
    };
}
