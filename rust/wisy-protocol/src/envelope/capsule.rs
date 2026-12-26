//! A single file carried by a channel message. This is a transport adapter for
//! attachment v2. Its private part belongs ONLY in the authenticated message
//! plaintext, never beside the blob. No channel or device key is exported.
//!
//! Each call creates and consumes a fresh, single-purpose draft. No existing
//! social object, content key or locator can be supplied to the writer.
//! The blob is a concatenation of the existing nonce + sealed chunk records.
//! No second ratchet position is spent and no file has to be read on receipt.

use super::{ContentKey, EnvelopeDraft, Zeroizing, KEY_LEN, NONCE_LEN};
use crate::attachment::{
    open_chunk, open_manifest, AttachmentDescriptor, AttachmentRefusal as Error, EncryptedChunk,
};

/// Device memory bound for the one-blob adapter.
pub const LIMIT: usize = 8 * 1024 * 1024;
const CHUNK: u64 = 256 * 1024;
const MAGIC: &[u8] = b"WISY-CAPSULE\x01";
const TAG: usize = 16;

/// Intentionally no Debug or Serialize. The two buffers have different audiences.
pub struct Capsule {
    private: Zeroizing<Vec<u8>>,
    blob: Vec<u8>,
}

impl Capsule {
    /// For the message sealer in the trusted worker only. Treat as a secret.
    pub fn private_body(&self) -> &[u8] {
        &self.private
    }

    /// The only part for the blob store.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
}

/// Build a new capsule for exactly one message.
pub fn seal(filename: &str, media_type: &str, bytes: &[u8]) -> Result<Capsule, Error> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(Error::Malformed("capsule length"));
    }
    let draft = EnvelopeDraft::begin().map_err(|_| Error::RandomnessUnavailable)?;
    let file = draft.seal_attachment(
        CHUNK,
        &AttachmentDescriptor {
            filename,
            media_type,
        },
        bytes,
    )?;
    let id = draft.envelope_id().as_bytes();
    let manifest = file.private_manifest().private_bytes();
    let mut private = Zeroizing::new(Vec::with_capacity(
        MAGIC.len() + KEY_LEN + 1 + id.len() + manifest.len(),
    ));
    private.extend_from_slice(MAGIC);
    private.extend_from_slice(draft.key.bytes());
    private.push(u8::try_from(id.len()).map_err(|_| Error::Malformed("capsule locator"))?);
    private.extend_from_slice(id);
    private.extend_from_slice(manifest);
    let mut blob = Vec::with_capacity(bytes.len() + file.chunks().len() * (NONCE_LEN + TAG));
    for part in file.chunks() {
        blob.extend_from_slice(part.nonce());
        blob.extend_from_slice(part.ciphertext());
    }
    Ok(Capsule { private, blob })
}

/// Call only after ordinary channel message authentication. Reject mismatched
/// presentation metadata and check the full file before releasing any bytes.
pub fn open(
    private: &[u8],
    blob: &[u8],
    filename: &str,
    media_type: &str,
) -> Result<Vec<u8>, Error> {
    let bad = Error::NotOpenable;
    if private.len() > 4096 || blob.len() > LIMIT + 4096 {
        return Err(bad);
    }
    let rest = private.strip_prefix(MAGIC).ok_or(Error::NotOpenable)?;
    let (secret, tail) = rest.split_at_checked(KEY_LEN).ok_or(Error::NotOpenable)?;
    let (&len, tail) = tail.split_first().ok_or(Error::NotOpenable)?;
    let (id, manifest) = tail
        .split_at_checked(len as usize)
        .ok_or(Error::NotOpenable)?;
    let id = core::str::from_utf8(id).map_err(|_| Error::NotOpenable)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(secret);
    let info = open_manifest(&ContentKey(key), id, manifest)?;
    if info.byte_size() == 0
        || info.byte_size() > LIMIT as u64
        || info.chunk_size() != CHUNK
        || info.filename() != filename
        || info.media_type() != media_type
        || info.byte_size() + info.chunk_count() * (NONCE_LEN + TAG) as u64 != blob.len() as u64
    {
        return Err(bad);
    }
    let mut rest = blob;
    let mut output = Zeroizing::new(Vec::with_capacity(info.byte_size() as usize));
    for i in 0..info.chunk_count() {
        let len = info.chunk_len(i).ok_or(Error::NotOpenable)? as usize + NONCE_LEN + TAG;
        let (part, next) = rest.split_at_checked(len).ok_or(Error::NotOpenable)?;
        let chunk = EncryptedChunk::from_bytes(part)?;
        output.extend_from_slice(&Zeroizing::new(open_chunk(&info, i, &chunk)?));
        rest = next;
    }
    if !rest.is_empty() || output.len() != info.byte_size() as usize {
        return Err(bad);
    }
    Ok(core::mem::take(&mut output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsules_round_trip_and_require_every_part_in_order() {
        for n in [1, CHUNK as usize, 2 * CHUNK as usize + 1] {
            let input = vec![81; n];
            let a = seal("note.ogg", "audio/ogg", &input).unwrap();
            let read = |blob: &[u8]| open(a.private_body(), blob, "note.ogg", "audio/ogg");
            assert_eq!(read(a.blob()).unwrap(), input);
            assert!(read(&a.blob()[1..]).is_err());
            let mut extra = a.blob().to_vec();
            extra.push(0);
            assert!(read(&extra).is_err());
            let b = seal("note.ogg", "audio/ogg", &input).unwrap();
            assert!(read(b.blob()).is_err());
            assert!(open(a.private_body(), a.blob(), "other", "audio/ogg").is_err());
            if n > 2 * CHUNK as usize {
                let mut wrong = a.blob().to_vec();
                let width = CHUNK as usize + NONCE_LEN + TAG;
                wrong[..2 * width].rotate_left(width);
                assert!(read(&wrong).is_err());
                let mut changed = a.blob().to_vec();
                *changed.last_mut().unwrap() ^= 1;
                assert!(read(&changed).is_err());
            }
        }
    }

    #[test]
    fn capsule_limits() {
        assert!(seal("x", "audio/webm", &[]).is_err());
        assert!(seal("x", "audio/webm", &vec![0; LIMIT + 1]).is_err());
        assert!(open(&[], &[], "x", "audio/webm").is_err());
    }
}
