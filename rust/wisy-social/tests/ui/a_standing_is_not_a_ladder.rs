//! *At least a supporter* is a question with no answer, and cannot be asked.
//!
//! ⛔⛔ Support, Membership, Subscription and Authority are four independent relationships to a Space.
//! Deriving `PartialOrd` would make one of them imply another by arithmetic, which is precisely the
//! inference the settled invariant forbids.

use wisy_social::StandingKind;

fn main() {
    let _ = StandingKind::Support < StandingKind::Authority;
}
