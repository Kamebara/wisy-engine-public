//! Sealing bytes under a human secret — a code or an answer somebody types.
//!
//! One operation, in both directions: a fresh salt and nonce, PBKDF2-SHA256 at
//! [`PASSPHRASE_KDF_ITERATIONS`], then AES-256-GCM. The envelope is safe to publish; the secret is
//! never stored, and a wrong one fails closed on the AEAD tag rather than yielding partial bytes.
//!
//! ⚠⚠ **PBKDF2 is a cost and not a wall.** What rides in the envelope must be worth no more than the
//! entropy of what opens it, because the envelope is world-readable and an attacker grinds it offline
//! at their leisure. That sentence is the whole reason this module no longer wraps an epoch key.
//!
//! ⛔⛔ **It used to, and that was the v4 gate.** Two of them: an *epoch-code* gate sealed the raw epoch
//! key under a one-time code, and a *question* gate sealed a channel-wide ECDH private key under a
//! human answer and then wrapped every epoch for its public half. Both delivered a **key**, so passing
//! either bought the channel's history — permanently, invisibly, and for whoever ground the answer
//! months later. [[D32.1a]] reversed it: **a gate authorises entry and never delivers a key.** A gate
//! is now an Ed25519 signing seed, and what a joiner gets for the secret is one signed capability to
//! mint the *next* epoch with a fresh root. ⇒ the ECDH machinery is deleted, and a v4-shaped gate on a
//! protocol-5 policy is refused for its shape, before any signature is looked at.
//!
//! ⓘ What survives is this seal, which is what a gate's signing seed is stored under.

use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::encoding::{b64, b64_decode};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::pbkdf2_passphrase_sha256;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// PBKDF2 iteration count for passphrase seals (OWASP 2023 floor for a world-readable envelope).
pub const PASSPHRASE_KDF_ITERATIONS: u32 = 600_000;

const SALT_LEN: usize = 16;

/// A passphrase-sealed payload (all Base64), safe to store on a public record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseEnvelope {
    /// Base64 PBKDF2 salt (16 bytes).
    pub salt: String,
    /// Base64 AES-GCM nonce (12 bytes).
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
}

/// Seal arbitrary bytes under a passphrase (fresh salt + nonce; PBKDF2 then AES-256-GCM).
pub fn wrap_with_passphrase(raw: &[u8], passphrase: &str) -> Result<PassphraseEnvelope> {
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut salt)?;
    random::fill(&mut iv)?;

    let key = pbkdf2_passphrase_sha256(passphrase, &salt, PASSPHRASE_KDF_ITERATIONS);
    let ciphertext = aead::seal(&key, &iv, raw, &[]);

    Ok(PassphraseEnvelope {
        salt: b64(&salt),
        iv: b64(&iv),
        ciphertext: b64(&ciphertext),
    })
}

/// Open a passphrase envelope. [`CryptoError::Decryption`] on a wrong passphrase (fail-closed);
/// [`CryptoError::InvalidEncoding`] / [`CryptoError::InvalidInput`] on a malformed envelope.
pub fn unwrap_with_passphrase(
    env: &PassphraseEnvelope,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let salt = b64_decode(&env.salt)?;
    let iv_bytes = b64_decode(&env.iv)?;
    let iv: [u8; NONCE_LEN] = iv_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    let ciphertext = b64_decode(&env.ciphertext)?;

    let key = pbkdf2_passphrase_sha256(passphrase, &salt, PASSPHRASE_KDF_ITERATIONS);
    let plaintext = aead::open(&key, &iv, &ciphertext, &[])?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_wrap_roundtrip_and_wrong_passphrase() {
        let env = wrap_with_passphrase(b"secret bytes", "correct horse").unwrap();
        assert_eq!(
            unwrap_with_passphrase(&env, "correct horse")
                .unwrap()
                .as_slice(),
            b"secret bytes"
        );
        assert_eq!(
            unwrap_with_passphrase(&env, "wrong").err(),
            Some(CryptoError::Decryption)
        );
    }
}
