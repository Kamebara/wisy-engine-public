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
use wisy_crypto::random;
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

/// Seal a short value under a **drawn** account key rather than the identity's scalar.
///
/// ⚡⚡ **The same envelope, a key that can be taken back.** The scalar-derived key below cannot be
/// withdrawn from anyone who has ever held it, which is exactly what stops it being given to a second
/// device; [`crate::keyring`] draws one instead and re-draws it when a device is revoked. ⓘ The two
/// produce identical bytes on the wire — a record says which key it wants in a plaintext `keyVersion`
/// field, because a version inside the seal it selects is a version nobody can read.
pub fn seal_with(key: &[u8; KEY_LEN], plaintext: &str) -> Result<SealedField> {
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    Ok(SealedField {
        iv,
        ciphertext: aead::seal(key, &iv, plaintext.as_bytes(), &[]),
    })
}

/// Recover a value sealed under a drawn account key.
pub fn open_with(key: &[u8; KEY_LEN], field: &SealedField) -> Result<String> {
    let plaintext = aead::open(key, &field.iv, &field.ciphertext, &[])?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)
}

/// Seal a short value — a channel address — so that only this identity can read it back.
///
/// A fresh random nonce per call, so re-asserting the same membership produces different bytes. ⚠ A
/// caller comparing a record against what it is about to write must therefore compare the field's
/// *presence*, never its value.
pub fn seal_self_index(scalar: &[u8; 32], plaintext: &str) -> Result<SealedField> {
    let key = self_index_key(scalar);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&key, &iv, plaintext.as_bytes(), &[]);
    Ok(SealedField { iv, ciphertext })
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
        "at://did:plc:z72i7hdynmk6r22z27h6tvur/network.wisy.alpha.wsync.channel/nyjbadqeeirow";

    #[test]
    fn seals_and_opens_under_the_same_scalar() {
        let sealed = seal_self_index(&scalar(1), URI).unwrap();
        assert_eq!(open_self_index(&scalar(1), &sealed).unwrap(), URI);
    }

    #[test]
    fn another_identity_cannot_open_it() {
        // The whole claim in one assertion: a repository is world-readable, so a value sealed here is
        // in front of everyone, and the only thing keeping it a member's own business is the scalar.
        let sealed = seal_self_index(&scalar(1), URI).unwrap();
        assert_eq!(
            open_self_index(&scalar(2), &sealed),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let mut sealed = seal_self_index(&scalar(1), URI).unwrap();
        sealed.ciphertext[0] ^= 0x01;
        assert_eq!(
            open_self_index(&scalar(1), &sealed),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_nonce_is_fresh_every_time() {
        let a = seal_self_index(&scalar(1), URI).unwrap();
        let b = seal_self_index(&scalar(1), URI).unwrap();
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    /// The key is the scalar's alone, and not the channel-field key wearing a different label.
    #[test]
    fn the_label_separates_it_from_the_channel_field_key() {
        use crate::sealing::open_channel_field;

        let sealed = seal_self_index(&scalar(1), URI).unwrap();
        assert!(open_channel_field("nyjbadqeeirow", &sealed).is_err());
    }

    /// ⚠⚠ **A ciphertext from the frozen client stood here and protocol 5 ended it** — twice over. The
    /// `self-index` label moved to `wisy|v5|`, and the scalar it is keyed on is no longer a stored DNA
    /// value but a draw from the `identitySeed`. Nothing that client sealed opens under this key.
    ///
    /// ⓘ What it proved is not dropped, it changed hands: the same composition is pinned in
    /// `tests/kat/protocol5.json` and reproduced by `tests/kat/reference.mts`, which is a second
    /// author rather than a frozen one — see `tests/kat/README.md`.
    #[test]
    fn a_value_survives_a_restore_and_nothing_else_about_the_machine() {
        // ⓘ The claim the primitive exists for, with nothing left over: the key is a function of the
        // scalar alone, so a fresh engine on a machine that has never seen the channel reads it.
        let sealed = seal_self_index(&scalar(1), URI).unwrap();
        assert_eq!(open_self_index(&scalar(1), &sealed).unwrap(), URI);
        assert!(open_self_index(&scalar(2), &sealed).is_err());
    }
}
