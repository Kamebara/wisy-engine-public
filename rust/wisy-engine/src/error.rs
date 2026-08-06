//! The engine's error type — a stable, binding-friendly surface over the crypto layer's errors.
//!
//! Every message is a fixed `&'static str`, so the type allocates nothing and never carries secret
//! material (no key bytes, no plaintext, no offsets an attacker could use as an oracle).

use wisy_crypto::error::CryptoError;

/// Errors returned across the engine API. Never carries secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {
    /// A supplied value was malformed or failed validation (wrong length, empty input, and so on).
    Invalid(&'static str),
    /// A cryptographic operation failed (bad signature, failed decrypt, and so on).
    Crypto(&'static str),
    /// The protocol version of an input is not supported by this build.
    UnsupportedVersion(u16),
    /// This engine will not allocate what the operation needs, so it did nothing.
    ///
    /// ⚡⚡ **Its own variant, because `Invalid` is a verdict on the input and this is not one.** Every
    /// `Invalid` here says *what you handed in was wrong* — a caller that logged it, gave up on the
    /// message, or told the person their peer had sent something malformed would be right. This says
    /// the opposite: the input may be perfectly good, and what ran out was room on **this device**.
    /// ⇒ the two answers a caller owes are different (forget an epoch, close a channel, come back
    /// later — not *discard this message as bad*), and a fixed string inside `Invalid` was a
    /// distinction only a string comparison could make.
    ///
    /// ⚠⚠ **Nothing was changed by the refusal**, which is what makes retrying meaningful: no chain
    /// was allocated, no key derived, nothing evicted to make room. An eviction would be a choice
    /// about what to forget, and an attacker who can make the engine choose is an attacker choosing.
    ResourceLimit(&'static str),
    /// The platform could not supply randomness, so nothing was generated, sealed or minted.
    ///
    /// ⚡⚡ **Its own variant rather than a `Crypto` message, because a caller acts on it differently.**
    /// Every other failure here says *this input was wrong*; this one says *the machine is not able to
    /// do it right now*, which is the one case where retrying is the sensible answer and telling the
    /// person is the honest one. ⓘ What it replaced was a panic — in a release build with
    /// `panic = "abort"`, a process ending mid-mint.
    RandomnessUnavailable,
}

/// Result type for engine operations.
pub type Result<T> = core::result::Result<T, EngineError>;

impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Decryption => EngineError::Crypto("decryption failed"),
            CryptoError::BadSignature => EngineError::Crypto("bad signature"),
            CryptoError::InvalidInput => EngineError::Invalid("invalid input"),
            CryptoError::InvalidEncoding => EngineError::Invalid("invalid encoding"),
            CryptoError::RandomnessUnavailable => EngineError::RandomnessUnavailable,
            // `CryptoError` is `#[non_exhaustive]`; a future variant maps to a generic crypto failure.
            _ => EngineError::Crypto("crypto error"),
        }
    }
}

impl core::fmt::Display for EngineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EngineError::Invalid(m) => write!(f, "invalid input: {m}"),
            EngineError::Crypto(m) => write!(f, "crypto error: {m}"),
            EngineError::ResourceLimit(m) => write!(f, "resource limit: {m}"),
            EngineError::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            EngineError::RandomnessUnavailable => {
                write!(f, "operating-system randomness is unavailable")
            }
        }
    }
}

impl std::error::Error for EngineError {}
