//! ⛔⛔ **A sealed object cannot be assembled from an envelope and a header a caller was handed.**
//!
//! This is attack 16. `SealedObject::envelope` and `SealedObject::header` are readable — a consumer
//! has to publish the first and read the second — and a type that could then be *reassembled* from
//! them would hand the attacker exactly the move `src/envelope_tests.rs` spends its first three tests
//! refusing: keep one object's opened header, staple another object's published bytes to it, and hand
//! the pair on as one record.
//!
//! ⇒ its producers are `seal_object`, `seal_evidence` — a proved authority, a derived
//! `AudienceGeneration` and a current signer, drawing the content key themselves — and
//! `open_envelope`, which needs the key. There is no fourth way in.

use wisy_protocol::envelope::{OpenedHeader, SealedEnvelope};
use wisy_social::SealedObject;

fn main() {
    fn restaple(envelope: &SealedEnvelope, header: &OpenedHeader) -> SealedObject {
        SealedObject {
            envelope: envelope.clone(),
            header: header.clone(),
        }
    }
    let _ = restaple;
}
