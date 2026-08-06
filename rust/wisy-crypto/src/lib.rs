//! Cryptographic primitives for the Wisy engine.
//!
//! This crate wraps a small, fixed set of RustCrypto primitives behind a narrow API so the rest of
//! the engine never touches raw algorithm details. Two rules hold everywhere in this crate:
//!
//! 1. Secret material is held in zeroizing types and never leaves this process as plaintext.
//! 2. No secret is ever formatted, logged, or serialized in the clear.
//!
//! Primitives: ECDH on P-256, AES-256-GCM, HKDF-SHA256, SHA-256, Ed25519, and ML-KEM (FIPS 203)
//! for the post-quantum hybrid.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod encoding;
pub mod error;

/// Operating-system randomness — the one door every draw in the engine comes in by.
pub mod random;

/// AES-256-GCM authenticated encryption.
pub mod aead;

/// HKDF-SHA256 key derivation.
pub mod kdf;

/// SHA-256 hashing (member-set hashes, transcript digests).
pub mod hash;

pub use error::{CryptoError, Result};

/// Elliptic-curve Diffie-Hellman over NIST P-256.
pub mod ecdh;

/// Ed25519 signing and verification.
pub mod sign;

/// ML-KEM (FIPS 203) key encapsulation for the post-quantum hybrid.
pub mod mlkem;

/// Deriving a P-256 + ML-KEM pair from one stored seed.
pub mod hybrid;
