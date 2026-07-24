//! AES-256-GCM authenticated encryption.
//!
//! Matches the reference client's `crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data)`: a
//! 96-bit (12-byte) nonce and a 128-bit (16-byte) authentication tag **appended** to the ciphertext.
//! Optional associated data (AAD) is authenticated but not encrypted.
//!
//! The key is borrowed, never copied into a long-lived owned buffer here; the caller owns key
//! lifetime and zeroization.

use crate::error::{CryptoError, Result};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

/// Size of the AES-256 key, in bytes.
pub const KEY_LEN: usize = 32;
/// Size of the GCM nonce (IV), in bytes.
pub const NONCE_LEN: usize = 12;

/// Encrypt `plaintext` with AES-256-GCM. Returns `ciphertext || tag` (tag is the trailing 16 bytes),
/// matching WebCrypto's output layout. `aad` may be empty.
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES-256 key is exactly 32 bytes");
    let nonce = Nonce::<U12>::from(*nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-GCM encryption is infallible for valid key/nonce sizes")
}

/// Decrypt an AES-256-GCM `ciphertext || tag`. Returns [`CryptoError::Decryption`] on any
/// authentication failure (wrong key, tampered data, wrong nonce/AAD) — indistinguishable by design.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES-256 key is exactly 32 bytes");
    let nonce = Nonce::<U12>::from(*nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decryption)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = [7u8; KEY_LEN];
        let nonce = [3u8; NONCE_LEN];
        let ct = seal(&key, &nonce, b"secret message", b"header");
        // Ciphertext carries the 16-byte tag beyond the plaintext length.
        assert_eq!(ct.len(), b"secret message".len() + 16);
        let pt = open(&key, &nonce, &ct, b"header").unwrap();
        assert_eq!(pt, b"secret message");
    }

    #[test]
    fn wrong_aad_fails_closed() {
        let key = [7u8; KEY_LEN];
        let nonce = [3u8; NONCE_LEN];
        let ct = seal(&key, &nonce, b"secret message", b"header");
        assert_eq!(
            open(&key, &nonce, &ct, b"other"),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let key = [7u8; KEY_LEN];
        let nonce = [3u8; NONCE_LEN];
        let mut ct = seal(&key, &nonce, b"secret message", b"");
        ct[0] ^= 0x01;
        assert_eq!(open(&key, &nonce, &ct, b""), Err(CryptoError::Decryption));
    }

    #[test]
    fn nist_gcm_test_vector() {
        // NIST CAVP AES-256-GCM: 96-bit IV, empty AAD, empty plaintext -> tag only.
        let key = [0u8; KEY_LEN];
        let nonce = [0u8; NONCE_LEN];
        let ct = seal(&key, &nonce, b"", b"");
        // Known authentication tag for this all-zero input.
        let expected_tag = [
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
            0x73, 0x8b,
        ];
        assert_eq!(ct, expected_tag);
    }
}
