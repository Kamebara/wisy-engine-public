//! ⛔⛔ **Nothing that authorises a wrap can be typed out.**
//!
//! This is attack 8 of the envelope round, and it is the one that has to be a compile failure rather
//! than a refusal: the whole rule is *a raw DID, an OAuth session, an index row, a label, a caller's
//! boolean and a bare `Predicate` must never become recipient authority*, and a producer that took any
//! of them would satisfy every runtime test in `tests/envelope.rs` while doing exactly that.
//!
//! ⇒ `AdmittedRecipient` comes out of `recipient_standing`, which computes the verdict itself;
//! `VerifiedDevices` comes out of `verified_devices`, which checks the list against a proved current
//! signer; `AudienceSnapshot` comes out of `audience_snapshot`, which reads a verified head for every
//! claim family the audience's own policy admits on. None of the three has a public constructor, and
//! none of their fields is reachable.

use wisy_social::{AdmittedRecipient, AudienceSnapshot, VerifiedDevices};

fn main() {
    // ⛔ The token that authorises a wrap.
    let _ = AdmittedRecipient {
        did: "did:plc:bob".to_string(),
        identity_record_id: "whatever".to_string(),
    };
    // ⛔ The device list a wrap is bound to.
    let _ = VerifiedDevices {
        did: "did:plc:bob".to_string(),
        identity_record_id: "whatever".to_string(),
        packages: Vec::new(),
    };
    // ⛔⛔ And the generation, which is the one a caller would most like to choose: naming a stale
    //    commitment, or leaving one family's mark behind, is sealing an object under an audience that
    //    has already been re-keyed.
    let _ = AudienceSnapshot {
        audience_id: "whatever".to_string(),
        policy_revision: 1,
        resource: Vec::new(),
        leaves: Vec::new(),
        commitment: "whatever".to_string(),
    };
}
