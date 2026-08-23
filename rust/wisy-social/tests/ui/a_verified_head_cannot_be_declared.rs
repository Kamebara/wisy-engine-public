//! A head is **proved**, never asserted — and neither is what a reader concluded about one.
//!
//! ⛔⛔ Three shapes, and each would undo a different half of [[Q38]]:
//!
//! - a `VerifiedCollectionHead` a caller could type is *any account's collection at any revision*;
//! - a `CollectionHeadFloor` a caller could type is a floor an attacker can **lower**, which is the
//!   whole of the rollback protection;
//! ⓘ The third — `HeadObservation::Established`, which would launder a first sight into an
//! established position — is its own file, because rustc reports that class of error in an earlier
//! pass and would hide the two privacy errors below.

use wisy_engine::EngineCollectionHead;
use wisy_social::{CollectionHeadFloor, VerifiedCollectionHead};

fn main() {
    let _ = VerifiedCollectionHead {
        proof: Option::<EngineCollectionHead>::None.unwrap(),
    };
    let _ = CollectionHeadFloor {
        collection: vec!["space:alpha".to_string()],
        revision: 9,
    };
}
