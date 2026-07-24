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
        }
    }
}

impl std::error::Error for EngineError {}
