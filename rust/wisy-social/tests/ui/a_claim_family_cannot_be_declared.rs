//! **What a collection holds is not something a consumer of this crate may say.**
//!
//! ⛔⛔ A `ClaimFamily` names a collection, a claim kind and how far a complete enumeration of it
//! reaches. Those three were arguments to `verified_coverage`, so a caller chose them — and a caller
//! who chooses them turns any signed head at all into *I surveyed their membership records and there
//! are none*, which decides a membership leaf `NotAdmitted` about a real authority.
//!
//! ⓘ This half is the fields. The constructor is
//! `a_claim_family_has_no_constructor.rs` — two files because rustc stops at the first of the two
//! errors, so a single one would assert only whichever it reached.

use wisy_protocol::authz::CoverageDomain;
use wisy_social::ClaimFamily;

fn main() {
    let _ = ClaimFamily {
        issuer: "did:plc:whoever".into(),
        collection: vec!["space:alpha".to_string()],
        kind: "membership".into(),
        domain: CoverageDomain::WholeCollection,
    };
}
