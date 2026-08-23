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
pub mod attachment;
pub mod authz;
pub mod capability;
pub mod channel;
pub mod checkpoint;
pub mod conformance;
pub mod coverage;
pub mod delegation;
pub mod device;
pub mod dna;
pub mod enrollment;
pub mod envelope;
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

/// The protocol version this build **mints at when the policy needs it** — see
/// [`protocol_version_for`], which is what actually decides an epoch's version.
///
/// ⚠⚠ **This is a ceiling, not a stamp.** Writing it onto every epoch is how a channel that excludes
/// nobody stopped being readable by every shipped client for no reason at all: the shape only changes
/// when the policy carries something the older shape cannot express, so the version is *derived* from
/// the policy rather than applied to it.
pub const PROTOCOL_VERSION: u16 = 6;

/// The version at which an epoch's signed policy transcript carries its **excluded set** (Q32/D3.1).
///
/// ⛔⛔ **This had to be a protocol version and `rulesVersion` was the wrong axis for it.** The two
/// answer different questions — *which admission arithmetic applies* against *which bytes a signature
/// covers* — and a `rulesVersion` bump left [`PROTOCOL_VERSION`] at 5, so a released verifier read the
/// outer boundary as one it supports, could not reproduce the transcript, and reported a perfectly
/// valid record as **`bad signature`**. Measured, not predicted: see `tests/cross-version`. A reader
/// that has not been told a rule must say *I have not been told this rule*; saying *forged* is a lie
/// about the author, and it is the failure mode a version boundary exists to prevent.
pub const PROTOCOL_VERSION_EXCLUSION: u16 = 6;

/// Every epoch version this build can verify and replay. **A version is added here and never removed
/// while any chain still carries it** — history is not rewritten, so dropping one strands it.
///
/// ⓘ A list rather than a range for [`archive::READABLE_ARCHIVE_VERSIONS`]'s reason: *this build reads
/// these* is a published fact about the decoder, and a future shape that genuinely cannot be read is
/// simply never added. ⚠ 3 and 4 are **not** here and never will be: they sign different bytes, this
/// build cannot reproduce them, and pretending otherwise turns *cannot check* into *checked*.
pub const SUPPORTED_EPOCH_VERSIONS: &[u16] = &[5, 6];

/// The lowest version that can carry this policy — the whole of how an epoch's version is chosen.
///
/// ⚡⚡ **Derived, so there is no flag to set wrong and no channel paying for a feature it does not
/// use.** A channel that never excludes anybody stays on 5 and stays readable by every client already
/// in the world; the height that first states a refusal is the height that crosses, because that is
/// the first record whose meaning the old shape cannot hold.
///
/// ⚠ A minter must take the **maximum of this and its predecessor's** version, never this alone:
/// emptying an exclusion list would otherwise walk a channel back to 5, and a version that can go
/// backwards is a channel being talked out of checks its readers have
/// ([`transition::Refusal::ProtocolVersionWentBackwards`]).
pub fn protocol_version_for(policy: &policy::Policy) -> u16 {
    if policy.excluded.is_empty() {
        5
    } else {
        PROTOCOL_VERSION_EXCLUSION
    }
}
