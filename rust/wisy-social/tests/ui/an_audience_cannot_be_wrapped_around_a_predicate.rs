//! Nor can a bare expression be wrapped into an audience by hand.
//!
//! ⛔ The refusal in `an_unsigned_predicate_cannot_reach_a_verdict.rs` would be worth nothing if the
//! wrapper types could be written out — the caller would simply wrap and carry on.

use wisy_protocol::authz::Predicate;
use wisy_social::{EffectiveAudience, VerifiedAudiencePolicy};

fn main() {
    let anyone = Predicate::Anyone;
    let resource = vec!["space".to_string(), "alpha".to_string()];

    let _ = EffectiveAudience {
        resource: resource.clone(),
        policy: anyone.clone(),
    };
    let _ = VerifiedAudiencePolicy {
        resource,
        revision: 0,
        policy: anyone,
    };
}
