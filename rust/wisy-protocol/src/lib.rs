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

pub mod archive;
pub mod capability;
pub mod channel;
pub mod checkpoint;
pub mod conformance;
pub mod coverage;
pub mod delegation;
pub mod device;
pub mod dna;
pub mod enrollment;
pub mod epoch;
pub mod exclusion;
pub mod fork;
pub mod founding;
mod framing;
pub mod gate;
pub mod identity;
pub mod info;
pub mod instant;
pub mod keyring;
pub mod member_set;
pub mod message;
pub mod passphrase;
pub mod policy;
pub mod quote;
pub mod refs;
pub mod renewal;
pub mod sealing;
pub mod self_index;
pub mod space;
pub mod transition;
pub mod wire;
pub mod wrap;

/// Current protocol version.
///
/// ⚠⚠ **No dual read, and no shim.** 4 is refused exactly the way 3 already was: a live chain read
/// under two sets of rules is two answers to one question, and the whole value of a clean break is
/// that there is only one. ⓘ The one thing that survives a later version is an **archive entry** — it
/// is in no chain, one account opens it, it yields one root and is compared with nothing — so the
/// argument that makes the break clean does not reach it, and its decoder may never be dropped (D38.4).
pub const PROTOCOL_VERSION: u16 = 5;
