//! Sealing a value to yourself, so a record you wrote stays legible to nobody but you.
//!
//! A member's own participation record is addressed by [`crate::refs::derive_channel_ref`], which is
//! one-way on purpose: listing somebody's repository yields opaque references rather than the list of
//! channels they belong to. ⚠ That opacity costs the member the same thing it costs a scanner — they
//! cannot map their own records back to a channel either, so recovering *which channels am I in*
//! becomes a question only an index can answer.
//!
//! The way out is to put the answer on the record under a key derived from the identity scalar. A
//! scanner still sees an opaque reference and a blob; the member recovers the address from their own
//! repository with nothing else present, and — because the scalar is what a DNA backup carries — so
//! does the same person on a machine that has never seen this channel.
//!
//! ⚠ **This is not confidentiality against a member of the channel**, and it is not meant to be. It
//! hides a person's membership graph from everything that handles their repository without being
//! them: a relay, a mirror, a firehose consumer, an index.
//!
//! The domain label is a **wire constant** and is deliberately distinct from every wrap and reference
//! label keyed on the same scalar, so publishing one derived value never helps against another.

use crate::info::self_index_key_info;
use crate::sealing::SealedField;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use zeroize::Zeroizing;

/// AES-256-GCM key for a member's own index, derived from the ECDH private scalar alone.
///
/// The scalar rather than a per-device secret: the point is that the same person recovers the value
/// after restoring their identity somewhere else, and the scalar is precisely what they restore.
fn self_index_key(scalar: &[u8; 32]) -> Zeroizing<[u8; KEY_LEN]> {
    let derived = hkdf_sha256(scalar, &[], &self_index_key_info(), KEY_LEN);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(derived.as_slice());
    key
}

/// Seal a short value — a channel address — so that only this identity can read it back.
///
/// A fresh random nonce per call, so re-asserting the same membership produces different bytes. ⚠ A
/// caller comparing a record against what it is about to write must therefore compare the field's
/// *presence*, never its value.
pub fn seal_self_index(scalar: &[u8; 32], plaintext: &str) -> SealedField {
    let key = self_index_key(scalar);
    let mut iv = [0u8; NONCE_LEN];
    getrandom::fill(&mut iv).expect("OS randomness is available");
    let ciphertext = aead::seal(&key, &iv, plaintext.as_bytes(), &[]);
    SealedField { iv, ciphertext }
}

/// Recover a value sealed to this identity.
///
/// [`CryptoError::Decryption`] under a different identity's key, which is the ordinary case rather
/// than an error: a repository holds records written by exactly one person, but a caller sweeping one
/// after a re-key meets fields its current scalar cannot open. Refusing them one at a time is what
/// lets the rest of the sweep succeed.
pub fn open_self_index(scalar: &[u8; 32], field: &SealedField) -> Result<String> {
    let key = self_index_key(scalar);
    let plaintext = aead::open(&key, &field.iv, &field.ciphertext, &[])?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(seed);
        }
        s
    }

    const URI: &str =
        "at://did:plc:z72i7hdynmk6r22z27h6tvur/ge.shadowcaster.wsync.channel/nyjbadqeeirow";

    #[test]
    fn seals_and_opens_under_the_same_scalar() {
        let sealed = seal_self_index(&scalar(1), URI);
        assert_eq!(open_self_index(&scalar(1), &sealed).unwrap(), URI);
    }

    #[test]
    fn another_identity_cannot_open_it() {
        // The whole claim in one assertion: a repository is world-readable, so a value sealed here is
        // in front of everyone, and the only thing keeping it a member's own business is the scalar.
        let sealed = seal_self_index(&scalar(1), URI);
        assert_eq!(
            open_self_index(&scalar(2), &sealed),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let mut sealed = seal_self_index(&scalar(1), URI);
        sealed.ciphertext[0] ^= 0x01;
        assert_eq!(
            open_self_index(&scalar(1), &sealed),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_nonce_is_fresh_every_time() {
        let a = seal_self_index(&scalar(1), URI);
        let b = seal_self_index(&scalar(1), URI);
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    /// The key is the scalar's alone, and not the channel-field key wearing a different label.
    #[test]
    fn the_label_separates_it_from_the_channel_field_key() {
        use crate::sealing::open_channel_field;

        let sealed = seal_self_index(&scalar(1), URI);
        assert!(open_channel_field("nyjbadqeeirow", &sealed).is_err());
    }

    /// Byte-parity with the deployed TypeScript client, which is what makes this worth putting in the
    /// engine rather than writing twice. Produced by `WEB/src/engine/cryptoPrimitives.ts`
    /// (`deriveSelfIndexKey` + `encryptToSelfIndex`) run verbatim over the scalar below, and pasted:
    /// if the KDF, the label, the empty salt or the nonce placement ever drift, this stops opening —
    /// and with it, every membership record that client already wrote.
    #[test]
    fn opens_a_value_sealed_by_the_reference_client() {
        use wisy_crypto::encoding::b64_decode;

        let iv = b64_decode("U46mZKshE0Je5kmP").unwrap();
        let ciphertext = b64_decode(
            "Ym4yE/JFIBL9zTVmAyxE7q2vD5XGwt9LRj/28cvbgS2eCPKj+tcwOXrMgvV3niUwpkb2aH7NZpGim7TSFhNWzESC5jX8ZkEWXGuyn9ObPqjq5m+w9isCT3Y66pKqOkG+SA==",
        )
        .unwrap();
        let field = SealedField {
            iv: iv.try_into().expect("a 12-byte nonce"),
            ciphertext,
        };
        assert_eq!(open_self_index(&scalar(1), &field).unwrap(), URI);
    }
}
