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
            EngineError::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            EngineError::RandomnessUnavailable => {
                write!(f, "operating-system randomness is unavailable")
            }
        }
    }
}

impl std::error::Error for EngineError {}
