//! A downstream caller cannot type a DID and a key and call the result an authority.
//!
//! ⛔⛔ This is the seam that was open: `from_engine_verified(did, key, scope)` was public, and the
//! precondition lived in its name.

use wisy_social::VerifiedAuthority;

//! ⓘ The field half is `authority_fields_are_private.rs` — one seam per file, since the compiler
//! stops at the first error and a second case here would never be reached.

fn main() {
    let _ = VerifiedAuthority::from_engine_verified("did:plc:me", [0u8; 32], vec!["space".into()]);
}
