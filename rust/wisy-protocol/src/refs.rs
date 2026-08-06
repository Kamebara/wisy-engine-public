//! Opaque channel references for metadata privacy.
//!
//! These replace plaintext channel URIs on world-readable records so a repo scan can't map records
//! to a channel. Each is a one-way, 128-bit HKDF digest, Base64URL (unpadded). Ported from the
//! reference client's `deriveChannelTag` / `deriveChannelRef` / `deriveInviteeRef`.
//!
//! - [`derive_channel_tag`] — per-epoch, members-only (keyed on the epoch key); rotates each epoch.
//! - [`derive_channel_ref`] — per-channel, participant-derivable (keyed on the channelId); for
//!   records that must be found before a joiner holds any epoch key.
//! - [`derive_invitee_ref`] — per-(channel, invitee); binds both so the invitation graph stays opaque.
//!
//! ⚠⚠ All three name a **channel**, which is `(foundedBy, channelId)` and never the rkey alone — see
//! [`crate::channel`]. An rkey-only reference is one a stranger collides with by choosing a string,
//! and for `channelRef` that collision lands on a membership record and an epoch copy (D10).

use crate::channel::ChannelIdentity;
use crate::info::{branch_tag_info, channel_ref_info, channel_tag_info, invitee_ref_info};
use wisy_crypto::encoding::b64url;
use wisy_crypto::kdf::hkdf_sha256;

/// Bytes of the derived reference (128 bits).
const REF_LEN: usize = 16;

/// Per-epoch opaque channel pseudonym, derived from the raw epoch key.
///
/// ⓘ Infallible again since the labels became length-prefixed: a channel id carrying the label
/// separator no longer has anything to be ambiguous with, so there is nothing left to refuse.
pub fn derive_channel_tag(epoch_key: &[u8], channel: &ChannelIdentity) -> String {
    let bits = hkdf_sha256(epoch_key, &[], &channel_tag_info(channel), REF_LEN);
    b64url(&bits)
}

/// Per-branch opaque pseudonym, derived from the raw epoch key **and the branch it was accepted at**.
///
/// ⚠⚠ **The selector a message is answered by, and the reason it is not [`derive_channel_tag`].** The
/// channel tag is `HKDF(root, channel)` and says nothing about which record the root arrived in, so two
/// records a minter used one root for answer the same tag — and an engine holding both then picks a key
/// schedule by whichever it happened to look at first. A message cannot be selected by a value that
/// does not distinguish the thing being selected.
///
/// ⓘ It does not replace the channel tag, because an epoch record cannot be filed under a pseudonym
/// containing its own address. ⇒ two selectors, each used where the address it needs exists.
pub fn derive_branch_tag(epoch_key: &[u8], channel: &ChannelIdentity, branch_cid: &str) -> String {
    let bits = hkdf_sha256(
        epoch_key,
        &[],
        &branch_tag_info(channel, branch_cid),
        REF_LEN,
    );
    b64url(&bits)
}

/// Per-channel opaque reference, derived from the channel alone (participant-derivable).
pub fn derive_channel_ref(channel: &ChannelIdentity) -> String {
    let bits = hkdf_sha256(
        channel.channel_id.as_bytes(),
        &[],
        &channel_ref_info(channel),
        REF_LEN,
    );
    b64url(&bits)
}

/// Opaque per-(channel, invitee) reference: `ikm = inviteeDid`, `salt = channelId`.
pub fn derive_invitee_ref(channel: &ChannelIdentity, invitee_did: &str) -> String {
    let bits = hkdf_sha256(
        invitee_did.as_bytes(),
        channel.channel_id.as_bytes(),
        &invitee_ref_info(channel),
        REF_LEN,
    );
    b64url(&bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_urlsafe_unpadded(s: &str) -> bool {
        // 16 bytes -> 22 Base64URL chars, no padding, URL-safe alphabet only.
        s.len() == 22
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }

    fn chan<'a>(founder: &'a str, id: &'a str) -> ChannelIdentity<'a> {
        ChannelIdentity::new(founder, id)
    }

    #[test]
    fn channel_ref_is_deterministic_and_urlsafe() {
        let a = derive_channel_ref(&chan("did:plc:x", "chan"));
        let b = derive_channel_ref(&chan("did:plc:x", "chan"));
        assert_eq!(a, b);
        assert!(is_urlsafe_unpadded(&a));
        assert_ne!(derive_channel_ref(&chan("did:plc:x", "other")), a);
    }

    #[test]
    fn the_founder_is_half_of_every_reference() {
        // ⚡⚡ D10, at the layer that names things. Mallory choosing your rkey in her own repository
        // used to produce your membership address and your archive prefix; now it produces hers.
        let key = [1u8; 32];
        let mine = chan("did:plc:alice", "chan");
        let hers = chan("did:plc:mallory", "chan");
        assert_ne!(derive_channel_ref(&hers), derive_channel_ref(&mine));
        assert_ne!(
            derive_channel_tag(&key, &hers),
            derive_channel_tag(&key, &mine)
        );
        assert_ne!(
            derive_invitee_ref(&hers, "did:plc:bob"),
            derive_invitee_ref(&mine, "did:plc:bob")
        );
    }

    #[test]
    fn channel_tag_depends_on_epoch_key_and_channel() {
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];
        let one = chan("did:plc:alice", "chan");
        let tag = derive_channel_tag(&key1, &one);
        assert!(is_urlsafe_unpadded(&tag));
        assert_eq!(tag, derive_channel_tag(&key1, &one));
        assert_ne!(derive_channel_tag(&key2, &one), tag); // different epoch key
        assert_ne!(
            derive_channel_tag(&key1, &chan("did:plc:alice", "other")),
            tag
        ); // different channel
    }

    #[test]
    fn one_root_at_two_addresses_is_two_branch_tags() {
        // ⚡⚡ The property the channel tag does not have, stated on its own: the same root and the
        // same channel at two records give two selectors, because the record is in the derivation.
        let key = [1u8; 32];
        let one = chan("did:plc:alice", "chan");
        let left = derive_branch_tag(&key, &one, "bafy-left");
        assert!(is_urlsafe_unpadded(&left));
        assert_eq!(left, derive_branch_tag(&key, &one, "bafy-left"));
        assert_ne!(derive_branch_tag(&key, &one, "bafy-right"), left);
        // ⓘ And it is a distinct derivation, never the channel tag by another name — so a record filed
        // under one is not findable under the other.
        assert_ne!(derive_channel_tag(&key, &one), left);
    }

    #[test]
    fn a_channel_id_carrying_the_label_separator_is_just_a_channel_id() {
        // ⓘ This was a refusal until the labels became length-prefixed, and the refusal was right for
        // as long as the label was `head|seg`. What replaced it is not a laxer check but a shape with
        // nothing to check: a `|` in a channel id cannot move a field boundary, so `"a|b"` and `"a"`
        // are two channels the way any other two ids are.
        let key = [1u8; 32];
        assert_ne!(
            derive_channel_tag(&key, &chan("did:plc:alice", "chan|other")),
            derive_channel_tag(&key, &chan("did:plc:alice", "chan"))
        );
        // ⚡ And the same holds across the pair's own boundary: a founder ending where an id begins
        // is two fields, not one string.
        assert_ne!(
            derive_channel_tag(&key, &chan("did:plc:a", "bchan")),
            derive_channel_tag(&key, &chan("did:plc:ab", "chan"))
        );
    }

    #[test]
    fn invitee_ref_binds_channel_and_invitee() {
        let one = chan("did:plc:alice", "chan");
        let base = derive_invitee_ref(&one, "did:plc:bob");
        assert!(is_urlsafe_unpadded(&base));
        assert_eq!(base, derive_invitee_ref(&one, "did:plc:bob"));
        assert_ne!(
            derive_invitee_ref(&chan("did:plc:alice", "other"), "did:plc:bob"),
            base
        );
        assert_ne!(derive_invitee_ref(&one, "did:plc:carol"), base);
    }
}
