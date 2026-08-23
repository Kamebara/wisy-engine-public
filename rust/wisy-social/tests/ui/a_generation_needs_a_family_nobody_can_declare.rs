//! **An audience generation cannot be derived outside this crate, and that is the honest state of
//! [[Q34]].**
//!
//! ⛔⛔ `audience_snapshot` used to take a bare `VerifiedCollectionHead` and check only that its
//! collection sat *inside* what the audience governs — which every collection of the Space does. So
//! **any** signed head of the issuer's could answer *how many times has this audience been re-keyed*,
//! and the caller chose which one by choosing what to hand in.
//!
//! ⇒ it now needs a `ClaimFamily`, whose only producer is crate-internal until a record layout is
//! named. There is no way to call this at all from out here, and the compiler says so rather than a
//! comment.

use wisy_social::{audience_snapshot, ClaimFamily};

fn main() {
    // ⓘ There is no constructor to call and no literal to write, so the closest a consumer can get is
    //   naming the type in a position that needs a value.
    let family: ClaimFamily = ClaimFamily::declared(
        "did:plc:whoever",
        vec!["space:alpha".to_string()],
        "audience",
        wisy_protocol::authz::CoverageDomain::WholeCollection,
    );
    let _ = audience_snapshot;
    let _ = family;
}
