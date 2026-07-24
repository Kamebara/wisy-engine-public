//! The Wisy epoch protocol.
//!
//! Epoch-based broadcast encryption with forward secrecy: each membership change starts a new epoch,
//! the epoch key is wrapped per recipient using a hybrid of ECDH P-256 and ML-KEM, and messages are
//! sealed with AES-256-GCM under the current epoch key.
//!
//! Keys are born, stored, and used inside the engine. Only ciphertext and signed public metadata
//! cross the boundary to a binding — this is what makes the "the key was erased" claim honest, because
//! the raw key never enters a garbage-collected host heap.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Long-term identity keys and derivation of the ECDH / ML-KEM keypairs.
pub mod identity {}

/// Epoch lifecycle: creation, per-recipient wrap, and unwrap.
pub mod epoch {}

/// Signed member-set construction and hashing (the epoch recipient authority).
pub mod member_set {}

/// Admission gates (open / question / request / verified / epoch-code).
pub mod admission {}

/// Message sealing and the forward-secure ratchet.
pub mod message {}

/// The wire shapes shared with clients: signed bundle, wrapped key, message envelope.
pub mod wire {}

/// Current protocol version. Bumped only on a breaking change; alpha starts clean at v4.
pub const PROTOCOL_VERSION: u16 = 4;
