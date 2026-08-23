//! A bare expression is not an audience, and there is no way to present one as if it were.
//!
//! ⛔⛔ `audience_verdict` used to take `policy: &Predicate`, so the whole decision came down to a
//! value the calling code chose.

//! ⓘ One seam per file: the compiler stops at the first type error, so a second case in the same
//! file would never be reached and the test would silently prove half of what it claims. The wrapping
//! half is `an_audience_cannot_be_wrapped_around_a_predicate.rs`.

use wisy_protocol::authz::{Evidence, Predicate};
use wisy_social::{audience_verdict, AudienceQuestion};

fn main() {
    let anyone = Predicate::Anyone;
    let evidence = Evidence::about("did:plc:me");
    let resource = vec!["space".to_string(), "alpha".to_string()];

    let _ = audience_verdict(&AudienceQuestion {
        audience: &anyone,
        resource: &resource,
        evidence: &evidence,
        now_ms: 0,
    });
}
