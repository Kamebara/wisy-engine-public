//! *This is the revision in force* cannot be asserted, only resolved.
//!
//! ⛔⛔ **Bypass D, as an absence.** `revision` was inside the signature and nothing read it, so the
//! authority's own replaced policy could be presented over the one that replaced it. Binding a policy
//! to its authority is not enough on its own: a caller that could write `CurrentAudiencePolicy` out
//! would simply declare the old one current. ⇒ its one producer is
//! `wisy_social::current_audience_policy`, which takes everything the reader holds and refuses a
//! contest and a rollback.

use wisy_protocol::authz::Predicate;
use wisy_social::{CurrentAudiencePolicy, HistoricallyVerifiedPolicy, PolicyRevisionFloor};

fn main() {
    let resource = vec!["space".to_string(), "alpha".to_string()];

    let _ = CurrentAudiencePolicy {
        resource: resource.clone(),
        revision: 1,
        policy: Predicate::Anyone,
    };

    let _ = HistoricallyVerifiedPolicy {
        resource: resource.clone(),
        revision: 1,
        policy: Predicate::Anyone,
    };

    let _ = PolicyRevisionFloor {
        resource,
        revision: 0,
    };
}
