//! Quoting a message from an epoch the conversation has left.
//!
//! ⚡⚡ **The reply is not the quote, and that is the whole of this module.** A reply written today is
//! sealed on the chain's current tip, so everybody in the channel now — including whoever joined after
//! the message being answered — can read it. The **fragment of the old message** it carries cannot be:
//! printing it on the tip would republish, in the clear to that newcomer, exactly the history the
//! forward-secrecy rule excluded them from. So the fragment is sealed a second time, under the epoch
//! its parent was written in, and travels inside the reply as ciphertext its reader may or may not
//! hold the key to. ⇒ a newcomer reads the answer and sees the quotation as locked history, which is
//! the honest picture rather than a hole.
//!
//! ⚡⚡ **A snippet is not a message and never takes a ratchet position.** A position is a place in a
//! conversation, and writing one into an epoch the chain has left is what [`crate::message`]'s send
//! rule refuses — an epoch whose chain state was dropped, or whose root came back from the History
//! Vault, restarts its counter, and a restarted counter writes a second ciphertext at a coordinate one
//! key has already used. ⇒ a snippet draws a 16-byte salt, derives a key of its own from the
//! historical root, spends nothing and leaves no state behind.
//!
//! ```text
//! salt      = 16 random bytes, base64
//! quoteKey  = HKDF(historicalEpochRoot, quote-key(branchId, salt))   -> AES-256-GCM key
//! AAD       = transcript(quote-aad) ‖ version ‖ branchTag ‖ parent(sender, keyId, pos) ‖ author ‖ salt
//! signature = Ed25519(authorDevice, transcript(quote-sig) ‖ …the whole sealed quote…)
//! ```
//!
//! ⚠⚠ **The AAD names the parent, so a snippet cannot be moved to a different message.** Re-attached
//! under another parent it fails to open, and re-signed it fails to open too — the coordinate is bound
//! to the ciphertext, not merely carried beside it.
//!
//! ⚠ **And the signature is here for [`crate::message`]'s reason (Q24).** Every member of the parent's
//! epoch holds its root, so opening a snippet proves the group and nothing about the person. Who wrote
//! a quotation is a claim about a person, so it is signed by a device.

use crate::device::DeviceKeyPair;
use crate::framing::transcript;
use crate::info::{quote_aad_domain, quote_key_info, quote_signature_domain};
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::Result;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::sign::{verify, KEY_LEN as SIGN_KEY_LEN, SIG_LEN};
use zeroize::Zeroizing;

/// How many bytes of salt a snippet draws. ⓘ 16 is the collision margin, not the key length: the key
/// is 32 bytes out of HKDF either way, and what the salt has to do is never repeat.
pub const QUOTE_SALT_LEN: usize = 16;

/// The message a quotation points at, as everything here names it.
///
/// ⓘ Borrowed rather than owned, and one type rather than four arguments in four orders: a coordinate
/// written out twice is a coordinate that can be written out differently.
#[derive(Clone, Copy, Debug)]
pub struct QuotedParent<'a> {
    /// The branch the parent message was filed under — proof of holding that epoch's root.
    pub branch_tag: &'a str,
    /// The parent's sender.
    pub sender_did: &'a str,
    /// The device key the parent was sent from.
    pub sender_key_id: &'a str,
    /// The parent's position on its chain.
    pub pos: u64,
}

/// The one-off AES-256-GCM key one snippet is sealed under.
pub fn quote_key(raw_epoch_key: &[u8], branch_id: &str, salt: &str) -> Zeroizing<[u8; KEY_LEN]> {
    let okm = hkdf_sha256(
        raw_epoch_key,
        &[],
        &quote_key_info(branch_id, salt),
        KEY_LEN,
    );
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&okm);
    out
}

/// AAD binding a snippet to the parent it quotes and the author who wrote it.
pub fn quote_aad(
    protocol_version: u16,
    parent: &QuotedParent,
    author_did: &str,
    author_key_id: &str,
    salt: &str,
) -> Vec<u8> {
    transcript(quote_aad_domain())
        .u64(protocol_version as u64)
        .text(parent.branch_tag)
        .text(parent.sender_did)
        .text(parent.sender_key_id)
        .u64(parent.pos)
        .text(author_did)
        .text(author_key_id)
        .text(salt)
        .into_bytes()
}

/// One sealed quotation exactly as it travels — and exactly what its author's device signs.
pub struct SealedQuote<'a> {
    /// The protocol version it was written under. ⚡ Signed although it does not travel, for
    /// [`crate::message::SealedMessage`]'s reason: the same bytes under a later version's rules are a
    /// different statement.
    pub protocol_version: u16,
    /// The parent this fragment is quoted from.
    pub parent: QuotedParent<'a>,
    /// Who wrote the quotation.
    pub author_did: &'a str,
    /// The author's sending device key.
    pub author_key_id: &'a str,
    /// The base64 salt this snippet's key was derived with.
    pub salt: &'a str,
    /// The AES-GCM nonce.
    pub iv: &'a [u8],
    /// The AES-GCM `ciphertext || tag`.
    pub ciphertext: &'a [u8],
}

/// The canonical bytes a quotation's device signature covers.
pub fn quote_signing_transcript(q: &SealedQuote) -> Vec<u8> {
    transcript(quote_signature_domain())
        .u64(q.protocol_version as u64)
        .text(q.parent.branch_tag)
        .text(q.parent.sender_did)
        .text(q.parent.sender_key_id)
        .u64(q.parent.pos)
        .text(q.author_did)
        .text(q.author_key_id)
        .text(q.salt)
        .field(q.iv)
        .field(q.ciphertext)
        .into_bytes()
}

/// Sign a sealed quotation with the author's own device key.
pub fn sign_quote(device: &DeviceKeyPair, q: &SealedQuote) -> [u8; SIG_LEN] {
    device.sign(&quote_signing_transcript(q))
}

/// Verify a quotation's device signature.
///
/// ⚠ `signing_public` must be resolved through the historical branch's own pinned device snapshot,
/// never from anything travelling beside the quote — a verify key an author supplies verifies whatever
/// that author wrote.
pub fn verify_quote(
    signing_public: &[u8; SIGN_KEY_LEN],
    q: &SealedQuote,
    signature: &[u8; SIG_LEN],
) -> Result<()> {
    verify(signing_public, &quote_signing_transcript(q), signature)
}

/// Seal one fragment under a key derived from the historical epoch root.
pub fn seal_quote(
    quote_key: &[u8; KEY_LEN],
    q: &SealedQuote,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = quote_aad(
        q.protocol_version,
        &q.parent,
        q.author_did,
        q.author_key_id,
        q.salt,
    );
    aead::seal(quote_key, nonce, plaintext, &aad)
}

/// Open one fragment. Fails if the key, the parent coordinate or the author do not match.
pub fn open_quote(
    quote_key: &[u8; KEY_LEN],
    q: &SealedQuote,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let aad = quote_aad(
        q.protocol_version,
        &q.parent,
        q.author_did,
        q.author_key_id,
        q.salt,
    );
    aead::open(quote_key, nonce, q.ciphertext, &aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: QuotedParent = QuotedParent {
        branch_tag: "tag",
        sender_did: "did:plc:alice",
        sender_key_id: "kA",
        pos: 3,
    };

    fn sealed<'a>(salt: &'a str, iv: &'a [u8], ciphertext: &'a [u8]) -> SealedQuote<'a> {
        SealedQuote {
            protocol_version: 5,
            parent: PARENT,
            author_did: "did:plc:bob",
            author_key_id: "kB",
            salt,
            iv,
            ciphertext,
        }
    }

    #[test]
    fn a_salt_makes_the_key_its_own() {
        let root = [7u8; 32];
        assert_ne!(
            *quote_key(&root, "branch", "s1"),
            *quote_key(&root, "branch", "s2")
        );
        // ⓘ And the branch takes part, so one root reused across two records does not derive one key.
        assert_ne!(
            *quote_key(&root, "left", "s1"),
            *quote_key(&root, "right", "s1")
        );
    }

    #[test]
    fn a_snippet_cannot_be_moved_to_another_parent() {
        // ⚠⚠ The attack this AAD exists for: a fragment of an old private message re-attached under a
        // parent the reader *can* see, so the quotation reads as an answer to something else. The
        // coordinate is bound to the ciphertext, so it does not open at all.
        let key = *quote_key(&[3u8; 32], "branch", "salt");
        let iv = [1u8; NONCE_LEN];
        let q = sealed("salt", &iv, &[]);
        let ciphertext = seal_quote(&key, &q, &iv, b"the fragment");
        assert_eq!(
            open_quote(&key, &sealed("salt", &iv, &ciphertext), &iv).unwrap(),
            b"the fragment"
        );

        let moved = SealedQuote {
            parent: QuotedParent { pos: 4, ..PARENT },
            ..sealed("salt", &iv, &ciphertext)
        };
        assert!(open_quote(&key, &moved, &iv).is_err());

        // ⓘ And the same for the author: a fragment cannot be re-signed into somebody else's mouth
        // without also failing to open.
        let reattributed = SealedQuote {
            author_did: "did:plc:mallory",
            ..sealed("salt", &iv, &ciphertext)
        };
        assert!(open_quote(&key, &reattributed, &iv).is_err());
    }
}
