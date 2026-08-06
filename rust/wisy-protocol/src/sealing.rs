//! Sealing the readable display fields of a world-readable record.
//!
//! A channel's name, description, tags and note sit on a record anyone can list — and, where the
//! server federates, one that rides the firehose past anyone running a consumer. They are sealed
//! under a key derived from the **channelId alone**, which is the record's own rkey.
//!
//! ⚠ The channelId is the right key material and an epoch key would be the wrong one. The record is
//! written once and never re-encrypted, but a member who joins at epoch M does not hold epoch 1's key
//! — that is forward secrecy working — so an epoch-sealed title would be permanently unreadable to
//! every later joiner. Deriving from the channelId has no bootstrap, rotation or joiner problem, and
//! it matches the trust boundary exactly: knowing the channelId is already the way in.
//!
//! **Honest residual**, the same one [`crate::refs::derive_channel_ref`] carries: anyone who learns
//! the channelId — an invitee, a former member, a passer-by on a listed channel — can open these
//! fields. This is not confidentiality against a reader of the record. It is confidentiality against
//! everything that handles a channel *without* its record: an index, a log, a relay, a mirror. Worth
//! stating plainly, because the same reader who could see a plaintext name also sees the rkey that
//! opens a sealed one — which is exactly why sealing costs nothing and is therefore not a choice.
//!
//! The domain label is a **wire constant**: a value sealed by one client must open on every other.
//!
//! ⚠⚠ **D10 does not reach this key, and that is a decision rather than an omission.** Every other
//! channel-naming derivation gained the founder ([`crate::channel`]) because an rkey collision there is
//! a collision of an *address* or of a *domain* — two channels landing on one membership record, one
//! archive prefix, one commitment context. Here the key is derived from a value that is **public and is
//! itself the capability**: anyone who knows the channelId can already open these fields, so two
//! same-rkey channels sharing one field key grants nobody anything they did not already have. ⇒ adding
//! the founder would buy no separation and would cost the byte-parity vector below, which is the only
//! thing standing between this primitive and a silent drift from the client that wrote every field
//! already published.

use crate::info::channel_name_key_info;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// A sealed display field, as it sits on the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedField {
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
}

/// AES-256-GCM key for one channel's display fields, derived from the channelId alone.
///
/// Domain-separated from every reference and wrap label, so publishing one derived value never helps
/// against another.
fn channel_field_key(channel_id: &str) -> Zeroizing<[u8; KEY_LEN]> {
    let derived = hkdf_sha256(
        channel_id.as_bytes(),
        &[],
        &channel_name_key_info(),
        KEY_LEN,
    );
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(derived.as_slice());
    key
}

/// Seal one display field under the channelId-derived key.
///
/// A fresh random nonce per call — never derived, never reused. Callers seal each field separately
/// (name, description, tags, note), which is what lets a reader recover the ones it can and drop the
/// ones it cannot.
pub fn seal_channel_field(channel_id: &str, plaintext: &str) -> Result<SealedField> {
    let key = channel_field_key(channel_id);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&key, &iv, plaintext.as_bytes(), &[]);
    Ok(SealedField { iv, ciphertext })
}

/// Recover one display field. Needs only the channelId, which every participant already has.
///
/// [`CryptoError::Decryption`] on a wrong channelId or tampered bytes — indistinguishable by design,
/// and the caller's cue that this record belongs to a channel it cannot name.
pub fn open_channel_field(channel_id: &str, field: &SealedField) -> Result<String> {
    let key = channel_field_key(channel_id);
    let plaintext = aead::open(&key, &field.iv, &field.ciphertext, &[])?;
    String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens_with_the_channel_id() {
        let sealed = seal_channel_field("nyjbadqeeirow", "Ghost Market").unwrap();
        assert_eq!(
            open_channel_field("nyjbadqeeirow", &sealed).unwrap(),
            "Ghost Market"
        );
    }

    #[test]
    fn a_wrong_channel_id_fails_closed() {
        let sealed = seal_channel_field("nyjbadqeeirow", "Ghost Market").unwrap();
        assert_eq!(
            open_channel_field("someotherchannel", &sealed),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let mut sealed = seal_channel_field("chan", "a name").unwrap();
        sealed.ciphertext[0] ^= 0x01;
        assert_eq!(
            open_channel_field("chan", &sealed),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_nonce_is_fresh_every_time() {
        // Same input twice must not produce the same bytes; a derived or reused nonce under one key
        // is the classic AES-GCM break, so this is worth asserting rather than assuming.
        let a = seal_channel_field("chan", "a name").unwrap();
        let b = seal_channel_field("chan", "a name").unwrap();
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn holds_text_a_channel_name_actually_contains() {
        for name in ["ნიკა", "🔒 שלום", "a".repeat(200).as_str()] {
            let sealed = seal_channel_field("chan", name).unwrap();
            assert_eq!(open_channel_field("chan", &sealed).unwrap(), name);
        }
    }

    /// Byte-parity with the deployed TypeScript client, which is the whole point of moving this
    /// primitive into the engine. Produced by `WEB/src/engine/cryptoPrimitives.ts`
    /// ⚠⚠ **A ciphertext from the frozen client stood here and protocol 5 ended it** — the KDF, the
    /// empty salt and the nonce placement are all untouched, but the `channel-name` label moved from
    /// `shadowcaster|v1|` to `wisy|v5|`, so nothing that client sealed opens under this key.
    ///
    /// ⓘ What it proved is not dropped, it changed hands: the same composition is pinned in
    /// `tests/kat/protocol5.json` and reproduced by `tests/kat/reference.mts`, which is a second
    /// author rather than a frozen one — see `tests/kat/README.md`.
    #[test]
    fn a_wrong_channel_id_is_the_same_answer_as_a_tampered_field() {
        // ⓘ The property left to assert here: the two failures are indistinguishable, which is what
        // lets a sweep over a world-readable repository drop what it cannot name without saying why.
        let sealed = seal_channel_field("nyjbadqeeirow", "Ghost Market").unwrap();
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 0xff;
        assert_eq!(
            open_channel_field("someotherchannel", &sealed),
            open_channel_field("nyjbadqeeirow", &tampered)
        );
    }
}
