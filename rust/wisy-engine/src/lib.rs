//! Public API of the Wisy engine.
//!
//! This is the single surface every client depends on. Each platform binding — WASM for the web,
//! UniFFI for mobile, napi for Node and the CLI — is a thin wrapper over this crate and adds no
//! cryptography of its own. Keeping the API here means all clients get identical behavior, verified
//! against the same Known-Answer Test vectors.
//!
//! The core object is [`Engine`]: a session identity plus the epoch keys it holds. Private keys and
//! raw epoch keys never cross this boundary — only ciphertext, signatures, and public metadata. All
//! boundary types ([`crate::types`]) are owned plain data, so a binding maps them mechanically.
//!
//! The metadata-privacy references that need no key ([`derive_channel_ref`], [`derive_invitee_ref`])
//! are re-exported as free functions; the epoch-key-derived tag is [`Engine::channel_tag`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod chains;
mod engine;
mod error;
pub mod types;

pub use engine::{
    branch_id, create_dna, create_gate, decode_dna, default_policy, derive_channel_ref,
    derive_invitee_ref, encode_dna, inspect_epoch_transition, issue_gate_capability,
    open_channel_field, seal_channel_field, verified_record_id, verify_epoch_bundle,
    verify_epoch_genesis, verify_identity_record, verify_identity_successor, Engine,
};
pub use error::{EngineError, Result};
pub use types::*;

pub use wisy_protocol::PROTOCOL_VERSION;

/// Every domain-separating string in the protocol, rendered over fixed inputs.
///
/// ⚡⚡ **The surface a fifth implementation is held to.** Takes nothing, cannot fail, and answers one
/// line per registry row rather than per operation — see [`wisy_protocol::conformance`].
pub use wisy_protocol::conformance::{catalog as conformance_catalog, CatalogEntry};
