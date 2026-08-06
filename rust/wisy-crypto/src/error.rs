//! Error type for the crypto primitives.
//!
//! Deliberately coarse: callers only need to know that an operation failed, never *why* in a way
//! that could leak secret-dependent detail (e.g. AEAD authentication failures must be
//! indistinguishable). No secret material is ever carried in an error value.

use core::fmt;

/// A cryptographic operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Authenticated decryption failed (wrong key, tampered ciphertext, or wrong nonce/AAD).
    Decryption,
    /// A provided input had an invalid length or shape (bad key/nonce size, malformed point).
    InvalidInput,
    /// A provided encoding (Base64) was malformed.
    InvalidEncoding,
    /// A signature failed to verify.
    BadSignature,
    /// A seed-derived scalar was not found within the bounded rejection search.
    ///
    /// ⓘ Distinct from [`CryptoError::InvalidInput`] on purpose: the input was fine and the *search*
    /// ran out, which is a different sentence for whoever reads it. Reaching it needs about 2⁻²⁰⁴⁸ of
    /// luck; it exists so the impossible case is a value a caller can hold rather than a dead process.
    DerivationExhausted,
    /// The platform could not supply randomness.
    ///
    /// ⚡ **Coarse on purpose: there is nothing a caller does differently for one failed draw than for
    /// another.** What it replaces is a panic — and in a release build compiled with `panic = "abort"`
    /// a panic inside a key mint is not something a client can report, it is the process ending
    /// mid-operation. See [`crate::random`].
    RandomnessUnavailable,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            CryptoError::Decryption => "authenticated decryption failed",
            CryptoError::InvalidInput => "invalid cryptographic input",
            CryptoError::InvalidEncoding => "invalid base64 encoding",
            CryptoError::BadSignature => "signature verification failed",
            CryptoError::DerivationExhausted => "no valid scalar within the bounded search",
            CryptoError::RandomnessUnavailable => "operating-system randomness is unavailable",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for CryptoError {}

/// Convenience alias for results in this crate.
pub type Result<T> = core::result::Result<T, CryptoError>;
