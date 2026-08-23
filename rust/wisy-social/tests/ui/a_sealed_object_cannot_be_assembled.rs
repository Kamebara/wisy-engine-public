//! ⛔⛔ **A sealed object cannot be assembled from a header and a payload a caller was handed.**
//!
//! This is attack 16. `SealedObject::header` and `SealedObject::payload` are readable — a consumer has
//! to publish both — and a type that could then be *reassembled* from them would hand the attacker
//! exactly the move `tests/envelope.rs` spends its first three tests refusing: keep one object's
//! metadata, staple another object's ciphertext to it, and hand the pair on as one record.
//!
//! ⇒ both producers (`seal_object`, `seal_evidence`) take a proved authority, a derived
//! `AudienceGeneration` and a current signer, and draw the content key themselves. There is no third
//! way in.

use wisy_protocol::envelope::SealedPayload;
use wisy_social::{PublicHeader, SealedObject};

fn main() {
    fn restaple(header: &PublicHeader, payload: &SealedPayload) -> SealedObject {
        SealedObject {
            header: header.clone(),
            payload: payload.clone(),
        }
    }
    let _ = restaple;
}
