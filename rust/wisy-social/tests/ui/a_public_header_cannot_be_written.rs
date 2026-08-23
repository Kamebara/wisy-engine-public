//! ⛔⛔ **The authenticated metadata is not a struct a caller fills in.**
//!
//! `PublicHeader` **is** the AAD — [`wisy_social::PublicHeader::binding`] renders the very bytes
//! AES-GCM authenticates — so a writable one would let an attacker choose the issuer, the resource,
//! the object, the revision, the audience and the generation a ciphertext is bound to, which is every
//! transplant `tests/envelope.rs` refuses, arriving through the front door.

use wisy_social::PublicHeader;

fn main() {
    let _ = PublicHeader {
        v: 1,
        issuer: "did:plc:me".to_string(),
        object_id: "article-1".to_string(),
        revision: 1,
    };
}
