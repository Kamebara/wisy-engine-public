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

use crate::info::{channel_ref_info, channel_tag_info, invitee_ref_info};
use wisy_crypto::encoding::b64url;
use wisy_crypto::kdf::hkdf_sha256;

/// Bytes of the derived reference (128 bits).
const REF_LEN: usize = 16;

/// Per-epoch opaque channel pseudonym, derived from the raw epoch key.
///
/// ⓘ Infallible again since the labels became length-prefixed: a channel id carrying the label
/// separator no longer has anything to be ambiguous with, so there is nothing left to refuse.
pub fn derive_channel_tag(epoch_key: &[u8], channel_id: &str) -> String {
    let bits = hkdf_sha256(epoch_key, &[], &channel_tag_info(channel_id), REF_LEN);
    b64url(&bits)
}

/// Per-channel opaque reference, derived from the channelId alone (participant-derivable).
pub fn derive_channel_ref(channel_id: &str) -> String {
    let bits = hkdf_sha256(channel_id.as_bytes(), &[], &channel_ref_info(), REF_LEN);
    b64url(&bits)
}

/// Opaque per-(channel, invitee) reference: `ikm = inviteeDid`, `salt = channelId`.
pub fn derive_invitee_ref(channel_id: &str, invitee_did: &str) -> String {
    let bits = hkdf_sha256(
        invitee_did.as_bytes(),
        channel_id.as_bytes(),
        &invitee_ref_info(),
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

    #[test]
    fn channel_ref_is_deterministic_and_urlsafe() {
        let a = derive_channel_ref("at://did:plc:x/app/chan");
        let b = derive_channel_ref("at://did:plc:x/app/chan");
        assert_eq!(a, b);
        assert!(is_urlsafe_unpadded(&a));
        assert_ne!(derive_channel_ref("other"), a);
    }

    #[test]
    fn channel_tag_depends_on_epoch_key_and_channel() {
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];
        let tag = derive_channel_tag(&key1, "chan");
        assert!(is_urlsafe_unpadded(&tag));
        assert_eq!(tag, derive_channel_tag(&key1, "chan"));
        assert_ne!(derive_channel_tag(&key2, "chan"), tag); // different epoch key
        assert_ne!(derive_channel_tag(&key1, "other"), tag); // different channel
    }

    #[test]
    fn a_channel_id_carrying_the_label_separator_is_just_a_channel_id() {
        // ⓘ This was a refusal until the labels became length-prefixed, and the refusal was right for
        // as long as the label was `head|seg`. What replaced it is not a laxer check but a shape with
        // nothing to check: a `|` in a channel id cannot move a field boundary, so `"a|b"` and `"a"`
        // are two channels the way any other two ids are.
        let key = [1u8; 32];
        assert_ne!(
            derive_channel_tag(&key, "chan|other"),
            derive_channel_tag(&key, "chan")
        );
    }

    #[test]
    fn invitee_ref_binds_channel_and_invitee() {
        let base = derive_invitee_ref("chan", "did:plc:bob");
        assert!(is_urlsafe_unpadded(&base));
        assert_eq!(base, derive_invitee_ref("chan", "did:plc:bob"));
        assert_ne!(derive_invitee_ref("other", "did:plc:bob"), base);
        assert_ne!(derive_invitee_ref("chan", "did:plc:carol"), base);
    }
}
