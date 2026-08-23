//! **A head proved against one issuer cannot be typed out — the §A boundary, as a compile failure.**
//!
//! ⛔⛔ `VerifiedFamilyHead` is the whole of *whose word decides this audience's next key*. A caller
//! able to write one could name any issuer, over any collection, at any revision, under any head
//! name — which is a generation of its own choosing, and therefore a recipient set of its own
//! choosing.
//!
//! ⇒ private fields, and its only producer is `verified_family_head`, which compares the head's
//! Engine-proved owner against the family's issuer and walks that account's own rotation carriage.
//! ⓘ And there is no way to reach that producer either, because its `ClaimFamily` argument has no
//! public constructor until [[Q34]] names a record layout — see
//! `a_generation_needs_a_family_nobody_can_declare.rs`.

use wisy_social::VerifiedFamilyHead;

fn main() {
    let _ = VerifiedFamilyHead {
        issuer: "did:plc:whoever".to_string(),
        kind: "membership".to_string(),
        collection: vec!["space:alpha".to_string()],
        domain: wisy_protocol::authz::CoverageDomain::WholeCollection,
        head_id: "head-i-liked".to_string(),
        revision: 1,
    };
}
