//! A file sealed beside an object — **the same envelope's key hierarchy, continued, and not a second
//! one.**
//!
//! ## ⚡⚡ What this is, and the one sentence that decides its whole shape
//!
//! An object's body is small enough to seal in one piece. A file is not: it is read in ranges,
//! resumed, and stored by something that has never held a key. ⇒ a file is **chunks**, each sealed on
//! its own, and a **manifest** that says what the chunks are.
//!
//! ⛔⛔ **And the manifest travels inside the object's own sealed payload.** That is the whole of how a
//! file key reaches a reader: whoever can open the object can read the manifest, and the manifest
//! carries the file key wrapped under a key derived from the object's content key. There is no second
//! wrap to devices, no second recipient set, no second re-keying rule — which means an attachment
//! cannot get any of them *wrong*, because it does not have any of them.
//!
//! ⓘ [`crate::envelope::PayloadRepresentation::Detached`] is the marker the object already had for
//! exactly this: *the plaintext is a reference or manifest for content stored elsewhere*.
//!
//! ## ⛔⛔ Four things a chunk is authenticated against, and what each one closes
//!
//! | | |
//! |---|---|
//! | the attachment's drawn locator and the envelope's | a chunk of one file cannot be served as a chunk of another, or of the same file under a different object |
//! | the manifest's derived name | which commits to the suite, the chunk size, the total and the plaintext length — so none of them can be restated |
//! | its own index, and the total | reorder, omission and duplication all fail to open; **the index is not read off the chunk, it is asserted by the caller and checked by the cipher** |
//! | the plaintext length | a truncated final chunk is a different length, and a re-chunked file is a different plan |
//!
//! ⚡⚡ **A nonce is derived and never drawn**, from the file key and the chunk index. A drawn nonce is
//! unique with high probability; a derived one cannot repeat within a file key at all, and the file
//! key is drawn per file. ⇒ one draw for a whole attachment, and *nonce reuse* stops being a thing
//! that can happen rather than a thing that is unlikely. ⓘ It is also what makes a range open cheap:
//! chunk *k* needs the manifest and nothing else.
//!
//! ## ⚠⚠ What a relay sees, stated rather than implied
//!
//! | it sees | it does not |
//! |---|---|
//! | that some ciphertexts exist, how many, and how long each is | the filename, the media type, the parent object, the parent audience, or any coordinate of either |
//! | ⇒ the plaintext length, **exactly**, because the final chunk is short | — |
//!
//! ⛔⛔ **The exact length is visible and this layer does not hide it.** Padding the final chunk out to
//! the chunk size would round it off, and padding is an **open owner decision** ([[ask 27]]) — inventing
//! a policy here would be this module answering a question that was asked of the product. ⓘ What the
//! manifest does carry is the true length, so a short final chunk is a refusal rather than a silent
//! truncation.
//!
//! ⛔⛔ **And none of the above is a statement about the network.** These are this layer's own bytes.
//! Where the chunks are filed, under what repository, collection and key, is [[Q34]]'s and does not
//! exist yet — **end-to-end traffic privacy is unproved**, exactly as it is for
//! [`crate::envelope::published_bytes`].
//!
//! ## ⓘ The bounds here are a decoder's, never a product's
//!
//! [`MAX_CHUNKS`] and [`MAX_CHUNK_SIZE`] exist because a total and a size arrive off a wire and drive
//! a loop and an allocation. ⛔ They are **not** a file-size quota: what a person may upload is a
//! label, an entitlement or a configuration, and writing a number here would put a product decision
//! inside a cryptographic invariant where no entitlement can ever reach it.

use crate::framing::{transcript, Reader};
use crate::info::{
    social_attachment_chunk_domain, social_attachment_domain, social_attachment_nonce_info,
    social_attachment_plan_domain, social_attachment_wrap_info,
};
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::encoding::b64;
use wisy_crypto::hash::sha256;
use wisy_crypto::kdf;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// The only attachment format this build reads.
///
/// ⚡ Its own number, for [`crate::envelope::ENVELOPE_VERSION`]'s reason: folding two version axes
/// together means every change to either moves the other.
pub const ATTACHMENT_VERSION: u16 = 1;

/// Every attachment format this build can open.
pub const SUPPORTED_ATTACHMENT_VERSIONS: &[u16] = &[ATTACHMENT_VERSION];

/// The shortest chunk this build will seal or open.
///
/// ⓘ A floor because a one-byte chunking of a large file is an allocation and a loop an attacker
/// chose, not because a small file is wrong — a file **shorter** than this is one short chunk.
pub const MIN_CHUNK_SIZE: u64 = 4 * 1024;

/// The longest chunk this build will seal or open.
pub const MAX_CHUNK_SIZE: u64 = 4 * 1024 * 1024;

/// How many chunks one attachment may be made of — **a decoder bound, not a quota.** See the module
/// header.
pub const MAX_CHUNKS: u64 = 262_144;

/// How many bytes are drawn for an attachment's locator.
///
/// ⓘ Full width, and drawn, for [`crate::envelope::ENVELOPE_ID_LEN`]'s reason: it is a label a store
/// will see, so it must be derived from nothing.
pub const ATTACHMENT_ID_LEN: usize = 32;

/// The longest filename or media type this build will seal.
pub const MAX_TEXT_LEN: usize = 512;

/// Which cipher composition sealed an attachment.
///
/// ⚡ A closed enum in the transcript rather than a free integer, exactly as
/// [`crate::envelope::EnvelopeSuite`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttachmentSuite {
    /// AES-256-GCM per chunk, HKDF-SHA256 for the file-key wrap and for every chunk nonce.
    AesGcmChunkedV1,
}

impl AttachmentSuite {
    /// The tag this suite is written as.
    pub fn tag(self) -> u64 {
        match self {
            AttachmentSuite::AesGcmChunkedV1 => 1,
        }
    }
    /// Read a suite back off the wire.
    pub fn from_tag(tag: u64) -> Result<Self, AttachmentRefusal> {
        match tag {
            1 => Ok(AttachmentSuite::AesGcmChunkedV1),
            other => Err(AttachmentRefusal::UnsupportedSuite(other)),
        }
    }
}

/// Why an attachment cannot be sealed or opened — **and each variant is a different sentence.**
///
/// ⚡ The same separation [`crate::envelope::EnvelopeRefusal`] keeps, and for the same reason: *I do
/// not implement this rule*, *this is not a shape I read*, *the platform gave me no randomness* and
/// *this did not open* are four different facts.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttachmentRefusal {
    /// Declared as `0`, which is the rule that absence already spells.
    RedundantVersion,
    /// A format version this build does not implement.
    UnsupportedVersion(u16),
    /// A suite tag this build does not implement.
    UnsupportedSuite(u64),
    /// A field is absent, empty, over a bound, or otherwise not a document this build reads.
    Malformed(&'static str),
    /// The platform could not supply randomness.
    ///
    /// ⛔⛔ **A refusal and never a fallback.** A file key is drawn, so a failed draw has exactly one
    /// honest outcome — the same sentence [`crate::envelope::EnvelopeRefusal::RandomnessUnavailable`]
    /// carries.
    RandomnessUnavailable,
    /// The chunk index asked for is not one this manifest has.
    NoSuchChunk,
    /// The ciphertext did not authenticate under the key, the manifest and the index given.
    ///
    /// ⛔⛔ **One sentence for tampered, truncated, reordered, replayed and wrong-key**, because a
    /// reader holding no key cannot tell them apart and a reader holding one does not need to. ⓘ And
    /// no plaintext comes back with it: a failed open returns this and nothing else.
    NotOpenable,
}

impl AttachmentRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    pub fn reason(&self) -> &'static str {
        match self {
            AttachmentRefusal::RedundantVersion => "an attachment declared version zero",
            AttachmentRefusal::UnsupportedVersion(_) => {
                "this attachment is written to a format this build does not implement"
            }
            AttachmentRefusal::UnsupportedSuite(_) => {
                "this attachment uses a cipher suite this build does not implement"
            }
            AttachmentRefusal::Malformed(_) => "this is not an attachment shape this build reads",
            AttachmentRefusal::RandomnessUnavailable => {
                "this platform could not supply the randomness a file key is drawn from"
            }
            AttachmentRefusal::NoSuchChunk => "this manifest has no chunk at that index",
            AttachmentRefusal::NotOpenable => {
                "this chunk did not open under the key, the manifest and the index it was given"
            }
        }
    }
}

impl core::fmt::Display for AttachmentRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

fn check_text(field: &'static str, s: &str) -> Result<(), AttachmentRefusal> {
    if s.is_empty() || s.len() > MAX_TEXT_LEN {
        return Err(AttachmentRefusal::Malformed(field));
    }
    Ok(())
}

fn check_format(v: u16, suite: AttachmentSuite) -> Result<(), AttachmentRefusal> {
    if v == 0 {
        return Err(AttachmentRefusal::RedundantVersion);
    }
    if !SUPPORTED_ATTACHMENT_VERSIONS.contains(&v) {
        return Err(AttachmentRefusal::UnsupportedVersion(v));
    }
    // ⓘ Read back through the closed enum so an unsupported suite is the suite's own sentence.
    AttachmentSuite::from_tag(suite.tag())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// the file key
// ---------------------------------------------------------------------------

/// One attachment's own key.
///
/// ⛔⛔ **Drawn, never derived from the content key, and there is no way to read its bytes.** Derived
/// would mean every attachment of one object shares a secret with every other; and a key a caller
/// could take out is a key a caller could put into another attachment. ⇒ two producers,
/// [`FileKey::draw`] and [`open_manifest`], and no accessor at all — the same rule
/// [`crate::envelope::ContentKey`] keeps.
pub struct FileKey(Zeroizing<[u8; KEY_LEN]>);

impl FileKey {
    /// Draw a fresh file key from the platform's randomness.
    ///
    /// ⛔ [`AttachmentRefusal::RandomnessUnavailable`] on failure, and there is no second path.
    pub fn draw() -> Result<Self, AttachmentRefusal> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        random::fill(key.as_mut_slice()).map_err(|_| AttachmentRefusal::RandomnessUnavailable)?;
        Ok(FileKey(key))
    }

    fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for FileKey {
    /// ⚠⚠ Hand-written, because `derive(Debug)` on a key is one `dbg!` away from a key in a log.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FileKey(<redacted>)")
    }
}

/// Draw an attachment's locator.
///
/// ⛔ Drawn and derived from nothing, so two attachments of one object — or one attachment across two
/// revisions — share no value a store can correlate on.
pub fn draw_attachment_id() -> Result<String, AttachmentRefusal> {
    let mut id = [0u8; ATTACHMENT_ID_LEN];
    random::fill(&mut id).map_err(|_| AttachmentRefusal::RandomnessUnavailable)?;
    Ok(b64(&id))
}

// ---------------------------------------------------------------------------
// the plan, and the name it commits to
// ---------------------------------------------------------------------------

/// The **shape** of one attachment: everything a chunk is authenticated against.
///
/// ⛔⛔ Deliberately holds nothing descriptive. A filename and a media type are things a reader may
/// see and a store may not, and a plan is the half that has to be reconstructible by the cipher on
/// both sides — so keeping them apart is what lets [`manifest_id`] be public knowledge to an opener
/// and still name nothing about the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentPlan<'a> {
    /// Format version.
    pub v: u16,
    /// Cipher composition.
    pub suite: AttachmentSuite,
    /// The parent envelope's drawn locator.
    pub envelope_id: &'a str,
    /// This attachment's own drawn locator.
    pub attachment_id: &'a str,
    /// How many plaintext bytes each chunk but the last holds.
    pub chunk_size: u64,
    /// How many chunks there are.
    pub total_chunks: u64,
    /// The exact plaintext length.
    pub plaintext_len: u64,
}

fn check_plan(p: &AttachmentPlan) -> Result<(), AttachmentRefusal> {
    check_format(p.v, p.suite)?;
    check_text("envelopeId", p.envelope_id)?;
    check_text("attachmentId", p.attachment_id)?;
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&p.chunk_size) {
        return Err(AttachmentRefusal::Malformed("chunkSize"));
    }
    if p.total_chunks == 0 || p.total_chunks > MAX_CHUNKS {
        return Err(AttachmentRefusal::Malformed("totalChunks"));
    }
    // ⛔⛔ **The total and the length have to be the same statement.** Without this a manifest could
    // claim four chunks of a file that is one chunk long, and a reader assembling it would be told to
    // fetch three chunks nobody sealed — or, worse, accept three it was handed.
    let expected = p.plaintext_len.div_ceil(p.chunk_size).max(1);
    if expected != p.total_chunks {
        return Err(AttachmentRefusal::Malformed("totalChunks"));
    }
    Ok(())
}

/// The derived name of one attachment's shape — a commitment over the whole plan.
///
/// ⚡ Every chunk is authenticated against this, so **restating any part of the plan renames it** and
/// every chunk of the attachment stops opening. That is the property that makes re-chunking, a
/// changed total and a changed declared length all one refusal instead of three checks somebody has
/// to remember.
pub fn manifest_id(plan: &AttachmentPlan) -> Result<String, AttachmentRefusal> {
    check_plan(plan)?;
    let w = transcript(social_attachment_plan_domain())
        .u64(plan.v as u64)
        .u64(plan.suite.tag())
        .text(plan.envelope_id)
        .text(plan.attachment_id)
        .u64(plan.chunk_size)
        .u64(plan.total_chunks)
        .u64(plan.plaintext_len);
    Ok(b64(&sha256(&w.into_bytes())))
}

// ---------------------------------------------------------------------------
// chunks
// ---------------------------------------------------------------------------

fn chunk_aad(plan: &AttachmentPlan, manifest_id: &str, index: u64) -> Vec<u8> {
    transcript(social_attachment_chunk_domain())
        .u64(plan.v as u64)
        .u64(plan.suite.tag())
        .text(plan.envelope_id)
        .text(plan.attachment_id)
        .text(manifest_id)
        .u64(index)
        .u64(plan.total_chunks)
        .u64(plan.plaintext_len)
        .u64(plan.chunk_size)
        .into_bytes()
}

/// The nonce for one chunk — derived from the file key and the index, never drawn.
fn chunk_nonce(key: &FileKey, manifest_id: &str, index: u64) -> [u8; NONCE_LEN] {
    let bytes = kdf::hkdf_sha256(
        key.bytes(),
        social_attachment_chunk_domain().as_bytes(),
        &social_attachment_nonce_info(manifest_id, index),
        NONCE_LEN,
    );
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[..NONCE_LEN]);
    nonce
}

/// Seal one chunk of an attachment.
///
/// ⛔ The index is an argument rather than a field of the ciphertext, on both sides: a chunk that
/// carried its own index would be a chunk that could rename itself, and the whole of *reorder is
/// refused* is that the index the caller asserts must be the index the sealer used.
pub fn seal_chunk(
    key: &FileKey,
    plan: &AttachmentPlan,
    manifest_id: &str,
    index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, AttachmentRefusal> {
    check_plan(plan)?;
    if index >= plan.total_chunks {
        return Err(AttachmentRefusal::NoSuchChunk);
    }
    Ok(aead::seal(
        key.bytes(),
        &chunk_nonce(key, manifest_id, index),
        plaintext,
        &chunk_aad(plan, manifest_id, index),
    ))
}

// ---------------------------------------------------------------------------
// the manifest
// ---------------------------------------------------------------------------

/// What only somebody who can open the object may see about a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentDescriptor<'a> {
    /// The filename as its author wrote it.
    pub filename: &'a str,
    /// Its media type.
    pub media_type: &'a str,
}

/// The bytes a caller puts inside the **object's own sealed payload**, and nowhere else.
///
/// ⛔⛔ **These are not published.** They carry the file key, the filename, the media type and the
/// exact length; handing them to a store is handing over everything this layer hides. ⓘ The wrap
/// inside is a second lock on the same door and is deliberately not the only one: the key is sealed
/// under a key derived from the **content key** and bound to this envelope and this attachment, so
/// even a manifest that escaped its body yields nothing, and an object's content key cannot be
/// replayed against another attachment.
pub fn manifest_bytes(
    content_key_material: &ContentKeyRef<'_>,
    plan: &AttachmentPlan,
    descriptor: &AttachmentDescriptor,
    file_key: &FileKey,
) -> Result<Vec<u8>, AttachmentRefusal> {
    check_plan(plan)?;
    check_text("filename", descriptor.filename)?;
    check_text("mediaType", descriptor.media_type)?;
    let id = manifest_id(plan)?;
    let wrapped = wrap_file_key(content_key_material, plan, &id, file_key);
    let w = transcript(social_attachment_domain())
        .u64(plan.v as u64)
        .u64(plan.suite.tag())
        .text(plan.envelope_id)
        .text(plan.attachment_id)
        .u64(plan.chunk_size)
        .u64(plan.total_chunks)
        .u64(plan.plaintext_len)
        .text(descriptor.filename)
        .text(descriptor.media_type)
        .field(&wrapped);
    Ok(w.into_bytes())
}

/// One attachment's manifest, **as somebody holding the object's content key holds it**.
///
/// ⛔⛔ No public constructor and no way to assemble one from parts: its only producer is
/// [`open_manifest`], which needs the content key to unwrap the file key. ⇒ holding one of these is
/// proof of having been able to open the object.
pub struct OpenedManifest {
    v: u16,
    suite: AttachmentSuite,
    envelope_id: String,
    attachment_id: String,
    chunk_size: u64,
    total_chunks: u64,
    plaintext_len: u64,
    filename: String,
    media_type: String,
    manifest_id: String,
    key: FileKey,
}

impl OpenedManifest {
    /// Format version.
    pub fn v(&self) -> u16 {
        self.v
    }
    /// Cipher composition.
    pub fn suite(&self) -> AttachmentSuite {
        self.suite
    }
    /// The parent envelope's locator.
    pub fn envelope_id(&self) -> &str {
        &self.envelope_id
    }
    /// This attachment's locator.
    pub fn attachment_id(&self) -> &str {
        &self.attachment_id
    }
    /// The derived name of its shape.
    pub fn manifest_id(&self) -> &str {
        &self.manifest_id
    }
    /// How many plaintext bytes each chunk but the last holds.
    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }
    /// How many chunks there are.
    pub fn chunk_count(&self) -> u64 {
        self.total_chunks
    }
    /// The exact plaintext length.
    pub fn byte_size(&self) -> u64 {
        self.plaintext_len
    }
    /// The filename as its author wrote it.
    pub fn filename(&self) -> &str {
        &self.filename
    }
    /// Its media type.
    pub fn media_type(&self) -> &str {
        &self.media_type
    }
    /// How long chunk `index`'s plaintext is.
    pub fn chunk_len(&self, index: u64) -> Option<u64> {
        if index >= self.total_chunks {
            return None;
        }
        Some(if index + 1 == self.total_chunks {
            let rest = self.plaintext_len % self.chunk_size;
            if rest == 0 && self.plaintext_len > 0 {
                self.chunk_size
            } else {
                rest
            }
        } else {
            self.chunk_size
        })
    }

    #[allow(clippy::wrong_self_convention)]
    fn plan(&self) -> AttachmentPlan<'_> {
        AttachmentPlan {
            v: self.v,
            suite: self.suite,
            envelope_id: &self.envelope_id,
            attachment_id: &self.attachment_id,
            chunk_size: self.chunk_size,
            total_chunks: self.total_chunks,
            plaintext_len: self.plaintext_len,
        }
    }
}

impl core::fmt::Debug for OpenedManifest {
    /// ⚠⚠ Hand-written, and it names the **shape** and nothing else. A derived one would print the
    /// filename and the media type — the two values this whole layer exists to keep off a store —
    /// and a `dbg!` in a host is exactly how they would reach a log.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedManifest")
            .field("attachmentId", &self.attachment_id)
            .field("manifestId", &self.manifest_id)
            .field("chunks", &self.total_chunks)
            .finish_non_exhaustive()
    }
}

/// Borrowed content-key material, so this module can derive under it without holding the type.
///
/// ⛔⛔ **Not a way to read a content key.** [`crate::envelope::ContentKey`] hands one of these out and
/// there is no route from it back to bytes: the lifetime is the borrow's, the field is private, and
/// the only things that read it are the two derivations below.
pub struct ContentKeyRef<'a>(&'a [u8; KEY_LEN]);

impl<'a> ContentKeyRef<'a> {
    pub(crate) fn new(bytes: &'a [u8; KEY_LEN]) -> Self {
        ContentKeyRef(bytes)
    }
}

/// The key one attachment's file key is sealed under — derived from the **content key**, and named by
/// this envelope and this attachment.
fn attachment_wrapping_key(
    content_key: &ContentKeyRef<'_>,
    plan: &AttachmentPlan,
    manifest_id: &str,
) -> Zeroizing<Vec<u8>> {
    kdf::hkdf_sha256(
        content_key.0,
        social_attachment_domain().as_bytes(),
        &social_attachment_wrap_info(plan.envelope_id, plan.attachment_id, manifest_id),
        KEY_LEN,
    )
}

fn wrap_file_key(
    content_key: &ContentKeyRef<'_>,
    plan: &AttachmentPlan,
    manifest_id: &str,
    file_key: &FileKey,
) -> Vec<u8> {
    let wrapping = attachment_wrapping_key(content_key, plan, manifest_id);
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&wrapping);
    // ⓘ A fixed nonce, and it is sound for exactly one reason: the wrapping key is derived from a
    //   transcript that names this attachment, so it seals **one** message in its whole life. A drawn
    //   nonce here would be a field to publish and a draw to fail.
    aead::seal(
        &key,
        &[0u8; NONCE_LEN],
        file_key.bytes(),
        manifest_id.as_bytes(),
    )
}

/// Read a manifest back and take the file key out of it — the **only** producer of
/// [`OpenedManifest`].
///
/// ⛔⛔ **Decoded and then re-encoded and compared, byte for byte**, exactly as
/// [`crate::envelope::decode_private_header`] is: a length-prefixed transcript can be written more
/// than one way, and a decoder that merely *parsed* would accept a manifest whose bytes nobody else
/// reproduces.
pub fn open_manifest(
    content_key: &ContentKeyRef<'_>,
    envelope_id: &str,
    bytes: &[u8],
) -> Result<OpenedManifest, AttachmentRefusal> {
    let malformed = |_| AttachmentRefusal::Malformed("manifest");
    let mut r = Reader::new(bytes);
    if r.text().map_err(malformed)? != social_attachment_domain() {
        return Err(AttachmentRefusal::Malformed("manifest"));
    }
    let v = u16::try_from(r.u64().map_err(malformed)?)
        .map_err(|_| AttachmentRefusal::Malformed("manifest"))?;
    let suite = AttachmentSuite::from_tag(r.u64().map_err(malformed)?)?;
    // ⛔ The format check before anything else is read, so *I do not implement this* is sayable
    //   without touching the cipher.
    check_format(v, suite)?;
    let manifest_envelope = r.text().map_err(malformed)?;
    let attachment_id = r.text().map_err(malformed)?;
    let chunk_size = r.u64().map_err(malformed)?;
    let total_chunks = r.u64().map_err(malformed)?;
    let plaintext_len = r.u64().map_err(malformed)?;
    let filename = r.text().map_err(malformed)?;
    let media_type = r.text().map_err(malformed)?;
    let wrapped = r.field().map_err(malformed)?;
    r.end().map_err(malformed)?;

    // ⛔⛔ **The manifest has to be this envelope's.** A manifest lifted out of one object's body and
    // dropped into another's names the first envelope, and without this the second object's readers
    // would be handed a file they were never given.
    if manifest_envelope != envelope_id {
        return Err(AttachmentRefusal::Malformed("manifest.envelopeId"));
    }

    let plan = AttachmentPlan {
        v,
        suite,
        envelope_id: &manifest_envelope,
        attachment_id: &attachment_id,
        chunk_size,
        total_chunks,
        plaintext_len,
    };
    check_plan(&plan)?;
    check_text("filename", &filename)?;
    check_text("mediaType", &media_type)?;
    let id = manifest_id(&plan)?;

    let wrapping = attachment_wrapping_key(content_key, &plan, &id);
    let mut wrapping_key = [0u8; KEY_LEN];
    wrapping_key.copy_from_slice(&wrapping);
    let opened = aead::open(&wrapping_key, &[0u8; NONCE_LEN], wrapped, id.as_bytes())
        .map_err(|_| AttachmentRefusal::NotOpenable)?;
    if opened.len() != KEY_LEN {
        return Err(AttachmentRefusal::Malformed("manifest.fileKey"));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&opened);

    let manifest = OpenedManifest {
        v,
        suite,
        envelope_id: manifest_envelope,
        attachment_id,
        chunk_size,
        total_chunks,
        plaintext_len,
        filename,
        media_type,
        manifest_id: id,
        key: FileKey(key),
    };
    if manifest_bytes(
        content_key,
        &manifest.plan(),
        &AttachmentDescriptor {
            filename: &manifest.filename,
            media_type: &manifest.media_type,
        },
        &manifest.key,
    )? != bytes
    {
        return Err(AttachmentRefusal::Malformed("manifest"));
    }
    Ok(manifest)
}

// ---------------------------------------------------------------------------
// sealing and opening a whole file
// ---------------------------------------------------------------------------

/// One attachment, as its author holds it after sealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedAttachment {
    /// The bytes to carry **inside the object's sealed payload** — never published.
    pub manifest: Vec<u8>,
    /// The ciphertexts to publish, in index order. Nothing else about them is published.
    pub chunks: Vec<Vec<u8>>,
}

/// Seal a whole file for one object.
///
/// ⚡ One draw for the file key and one for the locator, and **no other randomness in the whole
/// attachment**: every chunk nonce is derived. See the module header.
///
/// ⓘ Streaming is the same functions in a different order — [`manifest_id`] and [`seal_chunk`] take a
/// plan and an index, so an author that knows the length up front can seal chunk by chunk without
/// holding the file. This is the convenience path over them.
pub fn seal_attachment(
    content_key: &ContentKeyRef<'_>,
    envelope_id: &str,
    attachment_id: &str,
    chunk_size: u64,
    descriptor: &AttachmentDescriptor,
    plaintext: &[u8],
) -> Result<SealedAttachment, AttachmentRefusal> {
    let plaintext_len = plaintext.len() as u64;
    let plan = AttachmentPlan {
        v: ATTACHMENT_VERSION,
        suite: AttachmentSuite::AesGcmChunkedV1,
        envelope_id,
        attachment_id,
        chunk_size,
        total_chunks: plaintext_len.div_ceil(chunk_size).max(1),
        plaintext_len,
    };
    check_plan(&plan)?;
    let id = manifest_id(&plan)?;
    let key = FileKey::draw()?;

    let mut chunks = Vec::with_capacity(plan.total_chunks as usize);
    for index in 0..plan.total_chunks {
        let from = (index * chunk_size) as usize;
        let to = ((index + 1) * chunk_size).min(plaintext_len) as usize;
        chunks.push(seal_chunk(&key, &plan, &id, index, &plaintext[from..to])?);
    }
    Ok(SealedAttachment {
        manifest: manifest_bytes(content_key, &plan, descriptor, &key)?,
        chunks,
    })
}

/// Open one chunk, and nothing else — **the range-friendly half.**
///
/// ⚡⚡ Needs the manifest and this one ciphertext. It does not read, fetch or hold any other chunk,
/// so a reader showing the first page of a large file pays for the first page.
///
/// ⛔ A failed authentication returns [`AttachmentRefusal::NotOpenable`] and **no bytes**. There is no
/// variant of this function that hands a caller unverified plaintext.
pub fn open_chunk(
    manifest: &OpenedManifest,
    index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, AttachmentRefusal> {
    let expected = manifest
        .chunk_len(index)
        .ok_or(AttachmentRefusal::NoSuchChunk)?;
    let plan = manifest.plan();
    let plain = aead::open(
        manifest.key.bytes(),
        &chunk_nonce(&manifest.key, &manifest.manifest_id, index),
        ciphertext,
        &chunk_aad(&plan, &manifest.manifest_id, index),
    )
    .map_err(|_| AttachmentRefusal::NotOpenable)?;
    // ⛔⛔ **The length the manifest implies, not merely a length that authenticated.** GCM proves the
    // bytes are the sealer's; it does not prove they are the bytes of *this* position of *this* file,
    // and a sealer that chunked one way and declared another would otherwise assemble short.
    if plain.len() as u64 != expected {
        return Err(AttachmentRefusal::NotOpenable);
    }
    Ok(plain)
}

/// Open every chunk and hand back the file.
///
/// ⛔ Refuses unless `chunks` is exactly the manifest's total, in index order. ⓘ Which is the whole of
/// omission and truncation: a short list is a refusal before a byte is decrypted, and a long one is a
/// refusal too — a duplicate appended to the end is still the wrong number of chunks.
pub fn open_attachment(
    manifest: &OpenedManifest,
    chunks: &[Vec<u8>],
) -> Result<Vec<u8>, AttachmentRefusal> {
    if chunks.len() as u64 != manifest.total_chunks {
        return Err(AttachmentRefusal::NoSuchChunk);
    }
    let mut out = Vec::with_capacity(manifest.plaintext_len as usize);
    for (index, ciphertext) in chunks.iter().enumerate() {
        out.extend_from_slice(&open_chunk(manifest, index as u64, ciphertext)?);
    }
    // ⓘ Implied by the per-chunk length check above, and asserted anyway: it is the one number the
    //   product actually shows a person, and a cheap restatement of it is worth the line.
    if out.len() as u64 != manifest.plaintext_len {
        return Err(AttachmentRefusal::NotOpenable);
    }
    Ok(out)
}

/// The bytes a store may hold for one attachment — **rendered from the very values that are
/// published**, so this is the set rather than a second description of it.
///
/// ⚠⚠ And it is this layer's own bytes, never the network's: where the chunks are filed, under what
/// repository and collection, is [[Q34]]'s and does not exist yet.
pub fn published_chunk_bytes(chunks: &[Vec<u8>]) -> Vec<u8> {
    chunks.concat()
}

#[cfg(test)]
mod tests;
