//! And the proof it wraps cannot be put there by hand either.
//!
//! ⛔⛔ Removing the constructor buys nothing if the field is public — the caller writes the struct
//! instead. ⓘ `VerifiedSpaceAuthority` is likewise unconstructible outside the walk, which is why
//! this file needs no value to try to put in the field.

use wisy_protocol::founding::VerifiedSpaceAuthority;
use wisy_social::VerifiedAuthority;

fn main() {
    let _ = VerifiedAuthority {
        proof: VerifiedSpaceAuthority {
            space_id: "made-up".into(),
            founder_did: "did:plc:me".into(),
            founder_signing_public: [0u8; 32],
            scope_path: vec!["space".into(), "made-up".into()],
            standing: wisy_protocol::founding::SpaceFounderStanding::Current,
            chain: Vec::new(),
        },
    };
}
