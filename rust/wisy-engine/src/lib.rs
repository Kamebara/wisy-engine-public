//! Public API of the Wisy engine.
//!
//! This is the single surface every client depends on. Each platform binding — WASM for the web,
//! UniFFI for mobile, napi for Node and the CLI — is a thin wrapper over this crate and adds no
//! cryptography of its own. Keeping the API here means all clients get identical behavior, verified
//! against the same Known-Answer Test vectors.

#![deny(missing_docs)]

pub use wisy_protocol::PROTOCOL_VERSION;

/// Errors returned across the engine API. Never carries secret material.
#[derive(Debug)]
#[non_exhaustive]
pub enum EngineError {
    /// A supplied value was malformed or failed validation.
    Invalid(&'static str),
    /// A cryptographic operation failed (bad signature, failed decrypt, and so on).
    Crypto(&'static str),
    /// The protocol version of an input is not supported by this build.
    UnsupportedVersion(u16),
}

/// Result type for engine operations.
pub type Result<T> = core::result::Result<T, EngineError>;
