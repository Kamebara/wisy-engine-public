//! Thirty-two bytes are not an authority, and no downstream type can claim to be one.
//!
//! ⛔⛔ `verify_delegation_chain` used to take `&[&[u8; 32]]`, so *the authority for this resource*
//! was whatever key the caller passed. The trait is sealed: its supertrait is not nameable outside
//! `wisy-protocol`, so this crate cannot add an implementor however confidently it is written.

use wisy_protocol::authz::{verify_delegation_chain, RootAuthority};

struct WhateverISay {
    key: [u8; 32],
    scope: Vec<String>,
}

impl RootAuthority for WhateverISay {
    fn signing_public(&self) -> &[u8; 32] {
        &self.key
    }
    fn scope_path(&self) -> &[String] {
        &self.scope
    }
}

fn main() {
    let raw = [0u8; 32];
    // A bare key is not accepted either.
    let _ = verify_delegation_chain(&[], &[&raw], 0);
}
