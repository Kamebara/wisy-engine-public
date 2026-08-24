//! ⛔⛔ **A `ContentKey` is an opener's capability and can never become a sealer's.**
//!
//! `unwrap_content_key` hands a reader the key of an object it was admitted to. If that same type
//! could seal, every member of an audience could publish a *new* object under a key the rest of the
//! audience already holds — the object would open for everybody, the sealer's own private header
//! would name whatever coordinates they liked, and no authority would have been consulted.
//!
//! ⇒ the four doors that used to exist are all shut:
//!
//! | | |
//! |---|---|
//! | `ContentKey::draw()` | crate-private — the only public way to a drawn key is `EnvelopeDraft::begin` |
//! | `seal_envelope(&key, …)` | gone; its replacement takes an already-drawn locator and is private |
//! | `ContentKey::lend()` | gone — it made *derive an attachment key under this* a capability of anybody holding a key |
//! | `attachment::seal_attachment` / `AttachmentSealer::begin` | crate-private, reachable only from a draft |
//!
//! ⓘ What a `ContentKey` *can* still do is everything a reader needs: open the private header, open
//! the body, and open every manifest that body carried.

use wisy_protocol::attachment::{AttachmentDescriptor, AttachmentSealer};
use wisy_protocol::envelope::{ContentKey, EnvelopeBinding};

fn main() {
    let _ = ContentKey::draw();

    fn seal_again(key: &ContentKey, binding: &EnvelopeBinding) {
        let _ = seal_envelope(key, binding, b"a second object under a key I was given");
    }

    fn lend_it(key: &ContentKey) {
        let _ = key.lend();
    }

    fn attach_without_a_draft(key: &ContentKey, d: &AttachmentDescriptor) {
        let _ = wisy_protocol::attachment::seal_attachment(key, "envelope-1", 4096, d, b"file");
        let _ = AttachmentSealer::begin("envelope-1", 4096, 4, d);
    }

    let _ = (seal_again, lend_it, attach_without_a_draft);
}
