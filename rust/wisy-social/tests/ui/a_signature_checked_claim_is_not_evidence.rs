//! A signature that verified is not a claim whose author is known.
//!
//! ⛔⛔ **The mechanism layer's evidence must not reach a product verdict.**
//! `wisy_protocol::authz::Evidence` takes `SignatureCheckedClaim`s, whose `issuer` is a string the
//! record chose — correct for a layer that cannot read identity records, and exactly what must not
//! decide anything. `wisy_social::Evidence` takes claims already bound to a proved signer, and is the
//! only kind an `AudienceQuestion` accepts.

#![allow(unreachable_code)]

use wisy_protocol::authz::Evidence as RawEvidence;
use wisy_social::{audience_verdict, AudienceQuestion, EffectiveAudience};

fn main() {
    let audience: EffectiveAudience = unimplemented!();
    let resource = vec!["space".to_string(), "alpha".to_string()];
    let raw = RawEvidence::about("did:plc:me");

    let _ = audience_verdict(&AudienceQuestion {
        audience: &audience,
        resource: &resource,
        evidence: &raw,
        now_ms: 0,
    });
}
