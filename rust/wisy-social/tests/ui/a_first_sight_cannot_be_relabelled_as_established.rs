//! **The launder this closes, and it was open until the compile-fail test was written.**
//!
//! ⛔⛔ `HeadObservation` had two plain tuple variants. A consumer holding the `FirstSight` a resolver
//! had just handed it could take the head out and put it straight back into `Established` — turning
//! *I have never seen this collection before* into *I proved this is current*, which is the one thing
//! this type exists to keep unsayable. ⇒ both variants are `#[non_exhaustive]`, so only the resolver
//! builds them; matching on them from outside still works, and that is all a consumer needs.

use wisy_social::{HeadObservation, VerifiedCollectionHead};

fn main() {
    let head = Option::<VerifiedCollectionHead>::None.unwrap();
    let _ = HeadObservation::Established { head };
}
