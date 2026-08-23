//! ⛔⛔ **The coordinates of a sealed object are not a struct a caller fills in.**
//!
//! `OpenedHeader` is what comes back out of an authenticated decryption, so holding one is proof of
//! having held the content key. A writable one would let an attacker assert the issuer, the resource,
//! the object, the revision, the audience and the generation of a ciphertext they cannot open — which
//! is every transplant `src/envelope_tests.rs` refuses, arriving through the front door.
//!
//! ⓘ Its only producer is `wisy_protocol::envelope::decode_private_header`, which round-trips the
//! bytes through the encoder before it hands one back.

use wisy_protocol::envelope::OpenedHeader;

fn main() {
    let _ = OpenedHeader {
        v: 1,
        issuer: "did:plc:me".to_string(),
        object_id: "article-1".to_string(),
        revision: 1,
    };
}
