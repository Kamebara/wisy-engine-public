//! **And there is no function that hands one out either — which is the half that matters.**
//!
//! ⛔⛔ Private fields alone would be met by adding a builder. The reason there is no public
//! constructor is that a family is a statement about a **record layout** — *this collection holds
//! every claim of this kind and nothing else* — and [[Q34]] has not named a record. There is nothing
//! for a verifier to check, so a constructor would be the caller's word wearing a verifier's name.
//!
//! ⇒ until a concrete record-family verifier exists, no consumer can build a `VerifiedCoverage`, so
//! no coverage-derived `Verdict::NotAdmitted` can reach a product.

use wisy_protocol::authz::CoverageDomain;
use wisy_social::ClaimFamily;

fn main() {
    let _ = ClaimFamily::declared(
        "did:plc:whoever",
        vec!["space:alpha".to_string()],
        "membership",
        CoverageDomain::WholeCollection,
    );
}
