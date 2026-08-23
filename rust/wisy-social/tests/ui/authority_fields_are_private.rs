//! And the proof it wraps cannot be put there by hand either.
//!
//! ⛔⛔ Removing the constructor buys nothing if the field is public — the caller writes the struct
//! instead. ⓘ `EngineSpaceAuthority` is likewise unconstructible outside the Engine's walk, which is
//! why this file needs no value to try to put in the field.

#![allow(unreachable_code)]

use wisy_social::VerifiedAuthority;

fn main() {
    let _ = VerifiedAuthority {
        proof: unimplemented!(),
    };
}
