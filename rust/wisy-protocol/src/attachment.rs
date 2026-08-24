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
//! ⛔⛔ **That sentence was a description of an arrangement no caller could actually reach, and it
//! stood written for one commit.** A manifest needs the object's content key and its locator; the only
//! producer of either returned them *after* the body was already sealed. ⇒ a caller could build a
//! manifest and had nowhere to put it, and sealing the object again drew a new key and a new locator
//! that the manifest no longer named. **The composition the paragraph above describes is now reachable
//! and only reachable through [`crate::envelope::EnvelopeDraft`]** — which draws the key and the
//! locator first, seals attachments under them, and takes the finished body last.
//!
//! ⓘ [`crate::envelope::PayloadRepresentation::Detached`] is the marker the object already had for
//! exactly this: *the plaintext is a reference or manifest for content stored elsewhere*.
//!
//! ⚠ **And *inside the sealed payload* is a statement about this engine's producer, not a guarantee
//! about a host.** [`PrivateManifest`] is what the sealer is handed, and a trusted client assembling
//! the body can read its own plaintext by definition. What is true, and is what the type is for, is
//! that the normal producer makes the manifest **before** the body is sealed and that nothing
//! transport-facing ever carries it: [`SealedAttachment`] hands out ciphertext chunks and a manifest
//! that has to be asked for by a name saying *private*.
//!
//! ## ⛔⛔ Every value that has to be unique is drawn **inside** this module
//!
//! The first cut of this module took the attachment's locator from its caller and derived every nonce
//! from values a caller could restate. Both were sound *for a caller that never repeated itself* —
//! and that is a promise, not a property. Two ways it broke:
//!
//! | | |
//! |---|---|
//! | the same locator and plan used twice | the file-key wrap derived the same wrapping key and used a fixed nonce ⇒ **two file keys sealed under one key and one nonce** |
//! | the same file key, manifest and index sealed twice | a derived chunk nonce repeated ⇒ **two plaintexts under one key and one nonce** |
//!
//! ⚡⚡ **Both are the same fault, and the fix is the same fix: a uniqueness argument may not have a
//! caller in it.** ⇒ [`AttachmentSealer`] draws the locator and the file key itself, every chunk nonce
//! is drawn per seal, and the file-key wrap nonce is drawn too. There is no public way to name an
//! attachment locator, a file key, a nonce or a plan — so there is no public way to repeat one.
//!
//! ⓘ The honest ceiling is unchanged and is stated in [`wisy_crypto::random`]: a repeated nonce now
//! means **the platform repeated a draw**, which is the same ceiling every other seal in this
//! workspace stands on.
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
//! ⓘ The nonce is **not** in that list and cannot be: it is the nonce the associated data is for. It
//! travels beside its own ciphertext in [`EncryptedChunk`], because a drawn nonce has to be published
//! to be usable — and it names nothing, so publishing it costs nothing.
//!
//! ## ⚠⚠ What a relay sees, stated rather than implied
//!
//! | it sees | it does not |
//! |---|---|
//! | that some ciphertexts exist, how many, and how long each is | the filename, the media type, the parent object, the parent audience, or any coordinate of either |
//! | ⇒ the plaintext length, **exactly**, because the final chunk is short | — |
//! | a 12-byte drawn nonce on the front of each chunk | anything at all from it: it is drawn, so it is a statement about the platform's randomness and about nothing else |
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

use crate::envelope::ContentKey;
use crate::framing::{transcript, Reader};
use crate::info::{
    social_attachment_chunk_domain, social_attachment_domain, social_attachment_key_domain,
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
///
/// ⛔⛔ **2, and 1 is not read.** Version 1 drew no nonces: it derived every chunk nonce and fixed the
/// file-key wrap nonce at zero. Nothing was ever published in it, so it is dropped rather than
/// carried — but it is *dropped by number*, which is the difference between a format that changed
/// and a format that was quietly redefined underneath a name.
pub const ATTACHMENT_VERSION: u16 = 2;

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

/// AES-GCM's tag width — the only part of a chunk's length that is not its plaintext's.
const TAG_LEN: usize = 16;

/// Which cipher composition sealed an attachment.
///
/// ⚡ A closed enum in the transcript rather than a free integer, exactly as
/// [`crate::envelope::EnvelopeSuite`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttachmentSuite {
    /// AES-256-GCM per chunk under a drawn nonce, HKDF-SHA256 for the file-key wrapping key.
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
    /// ⛔⛔ **A refusal and never a fallback.** A locator, a file key, a wrap nonce and every chunk
    /// nonce are drawn, so a failed draw has exactly one honest outcome — the same sentence
    /// [`crate::envelope::EnvelopeRefusal::RandomnessUnavailable`] carries. ⓘ And nothing partial
    /// comes back with it: a failed draw anywhere returns this instead of an attachment.
    RandomnessUnavailable,
    /// The chunk index asked for is not one this manifest has.
    NoSuchChunk,
    /// The plaintext offered for a chunk is not the length that position holds.
    ///
    /// ⛔⛔ **Refused at sealing time, so no producer here can make a ciphertext its own
    /// [`open_chunk`] would then reject.** A short non-final chunk and an over-long final one are the
    /// two ways a caller re-chunks a file without saying so, and both are caught before the cipher.
    WrongChunkLength {
        /// The index offered.
        index: u64,
        /// What the plan says that position holds.
        expected: u64,
        /// What was offered.
        given: u64,
    },
    /// This attachment belongs to a different envelope than the one asked to speak for it.
    ///
    /// ⛔⛔ **Refused before the cipher, so a draft cannot write a manifest for another draft's
    /// attachment.** The binding would catch it afterwards — a manifest names its envelope's locator
    /// and [`open_manifest`] compares it — but a producer that only finds out at opening time is a
    /// producer that publishes something unopenable, which is the shape [[Q41.1]] closed for lengths.
    NotThisEnvelope,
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
                "this platform could not supply the randomness an attachment is drawn from"
            }
            AttachmentRefusal::NoSuchChunk => "this manifest has no chunk at that index",
            AttachmentRefusal::WrongChunkLength { .. } => {
                "this is not the number of bytes that position of the file holds"
            }
            AttachmentRefusal::NotThisEnvelope => {
                "this attachment was sealed for a different object than the one asked to carry it"
            }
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

fn draw_nonce() -> Result<[u8; NONCE_LEN], AttachmentRefusal> {
    let mut nonce = [0u8; NONCE_LEN];
    random::fill(&mut nonce).map_err(|_| AttachmentRefusal::RandomnessUnavailable)?;
    Ok(nonce)
}

// ---------------------------------------------------------------------------
// the file key
// ---------------------------------------------------------------------------

/// One attachment's own key.
///
/// ⛔⛔ **Drawn, never derived from the content key, never cloned, and there is no way to read its
/// bytes.** Derived would mean every attachment of one object shares a secret with every other; a key
/// a caller could take out is a key a caller could put into another attachment; and a key a caller
/// could clone is a key that can be handed to two producers that then draw independently under it.
/// ⇒ two producers, [`AttachmentSealer::begin`] and [`open_manifest`], no accessor and no `Clone` —
/// the same rule [`crate::envelope::ContentKey`] keeps.
///
/// ⓘ Not `pub`, either. It appears in no public signature, so nothing outside this module can even
/// name the type.
struct FileKey(Zeroizing<[u8; KEY_LEN]>);

impl FileKey {
    /// Draw a fresh file key from the platform's randomness.
    ///
    /// ⛔ [`AttachmentRefusal::RandomnessUnavailable`] on failure, and there is no second path.
    fn draw() -> Result<Self, AttachmentRefusal> {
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
/// ⛔⛔ **Private, and that is the whole of the first fix.** While a caller supplied this, two seals
/// could share an attachment's coordinates — and the file-key wrap derived its key from exactly those
/// coordinates and used a fixed nonce. ⇒ the only producer of a locator is [`AttachmentSealer::begin`],
/// which draws it and hands back a value rather than taking one.
fn draw_attachment_id() -> Result<String, AttachmentRefusal> {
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
///
/// ⓘ Private, like everything else here that carries an attachment's coordinates: a caller that could
/// state a plan could state one twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AttachmentPlan<'a> {
    /// Format version.
    v: u16,
    /// Cipher composition.
    suite: AttachmentSuite,
    /// The parent envelope's drawn locator.
    envelope_id: &'a str,
    /// This attachment's own drawn locator.
    attachment_id: &'a str,
    /// How many plaintext bytes each chunk but the last holds.
    chunk_size: u64,
    /// How many chunks there are.
    total_chunks: u64,
    /// The exact plaintext length.
    plaintext_len: u64,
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

/// How many plaintext bytes position `index` of this plan holds, or `None` if there is no such
/// position.
///
/// ⛔ **One function, read by the sealer and by the opener.** A sealer with its own idea of a chunk
/// length is how a producer makes a ciphertext its own reader refuses. ⓘ An empty file is one chunk
/// of zero bytes — the canonical case rather than a special one, and it is what `.max(1)` in
/// [`check_plan`] is for.
fn chunk_len_of(plan: &AttachmentPlan, index: u64) -> Option<u64> {
    if index >= plan.total_chunks {
        return None;
    }
    Some(if index + 1 == plan.total_chunks {
        let rest = plan.plaintext_len % plan.chunk_size;
        if rest == 0 && plan.plaintext_len > 0 {
            plan.chunk_size
        } else {
            rest
        }
    } else {
        plan.chunk_size
    })
}

/// The derived name of one attachment's shape — a commitment over the whole plan.
///
/// ⚡ Every chunk is authenticated against this, so **restating any part of the plan renames it** and
/// every chunk of the attachment stops opening. That is the property that makes re-chunking, a
/// changed total and a changed declared length all one refusal instead of three checks somebody has
/// to remember.
fn manifest_id(plan: &AttachmentPlan) -> Result<String, AttachmentRefusal> {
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

/// One sealed chunk: **its drawn nonce and its ciphertext, and nothing else.**
///
/// ⚡ The nonce is published because a drawn nonce has to be to be usable, and it costs nothing: it is
/// drawn, so it is a statement about the platform's randomness and about no part of the file. ⓘ Which
/// is why it can sit outside the associated data — it *is* the nonce that associated data is for, and
/// AES-GCM binds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedChunk {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl EncryptedChunk {
    /// The drawn nonce this chunk was sealed under.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }
    /// The ciphertext, tag included.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
    /// The bytes a store holds for this chunk: the nonce, then the ciphertext.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }
    /// Read a chunk back off whatever held it.
    ///
    /// ⓘ This is the one public constructor, and it is deliberately not a validating one: a chunk
    /// assembled from arbitrary bytes is exactly what [`open_chunk`] refuses, and the refusal belongs
    /// there — where a key is held — rather than here, where none is.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AttachmentRefusal> {
        if bytes.len() < NONCE_LEN + TAG_LEN {
            return Err(AttachmentRefusal::Malformed("chunk"));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[..NONCE_LEN]);
        Ok(EncryptedChunk {
            nonce,
            ciphertext: bytes[NONCE_LEN..].to_vec(),
        })
    }
}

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

/// Seal one chunk under a freshly drawn nonce.
///
/// ⛔ The index is an argument rather than a field of the ciphertext, on both sides: a chunk that
/// carried its own index would be a chunk that could rename itself, and the whole of *reorder is
/// refused* is that the index the caller asserts must be the index the sealer used.
///
/// ⛔⛔ **And the length is checked here rather than trusted.** See
/// [`AttachmentRefusal::WrongChunkLength`].
fn seal_chunk(
    key: &FileKey,
    plan: &AttachmentPlan,
    manifest_id: &str,
    index: u64,
    plaintext: &[u8],
) -> Result<EncryptedChunk, AttachmentRefusal> {
    check_plan(plan)?;
    let expected = chunk_len_of(plan, index).ok_or(AttachmentRefusal::NoSuchChunk)?;
    let given = plaintext.len() as u64;
    if given != expected {
        return Err(AttachmentRefusal::WrongChunkLength {
            index,
            expected,
            given,
        });
    }
    let nonce = draw_nonce()?;
    Ok(EncryptedChunk {
        ciphertext: aead::seal(
            key.bytes(),
            &nonce,
            plaintext,
            &chunk_aad(plan, manifest_id, index),
        ),
        nonce,
    })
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

/// The canonical bytes of a manifest, from parts that are already decided.
///
/// ⚡ Separate from [`manifest_bytes`] because the wrap nonce is **drawn**: a re-encoder that drew
/// again would produce different bytes every time, and [`open_manifest`]'s canonicality check needs
/// to reproduce exactly what it just read.
fn encode_manifest(
    plan: &AttachmentPlan,
    descriptor: &AttachmentDescriptor,
    wrap_nonce: &[u8; NONCE_LEN],
    wrapped: &[u8],
) -> Result<Vec<u8>, AttachmentRefusal> {
    check_plan(plan)?;
    check_text("filename", descriptor.filename)?;
    check_text("mediaType", descriptor.media_type)?;
    Ok(transcript(social_attachment_domain())
        .u64(plan.v as u64)
        .u64(plan.suite.tag())
        .text(plan.envelope_id)
        .text(plan.attachment_id)
        .u64(plan.chunk_size)
        .u64(plan.total_chunks)
        .u64(plan.plaintext_len)
        .text(descriptor.filename)
        .text(descriptor.media_type)
        .field(wrap_nonce)
        .field(wrapped)
        .into_bytes())
}

/// The bytes a caller puts inside the **object's own sealed payload**, and nowhere else.
///
/// ⛔⛔ **These are not published.** They carry the file key, the filename, the media type and the
/// exact length; handing them to a store is handing over everything this layer hides. ⓘ The wrap
/// inside is a second lock on the same door and is deliberately not the only one: the key is sealed
/// under a key derived from the **content key** and bound to this envelope and this attachment, so
/// even a manifest that escaped its body yields nothing, and an object's content key cannot be
/// replayed against another attachment.
fn manifest_bytes(
    content_key_material: &ContentKey,
    plan: &AttachmentPlan,
    descriptor: &AttachmentDescriptor,
    file_key: &FileKey,
) -> Result<PrivateManifest, AttachmentRefusal> {
    check_plan(plan)?;
    let id = manifest_id(plan)?;
    let (nonce, wrapped) = wrap_file_key(content_key_material, plan, &id, file_key)?;
    Ok(PrivateManifest {
        attachment_id: plan.attachment_id.to_owned(),
        bytes: encode_manifest(plan, descriptor, &nonce, &wrapped)?,
    })
}

/// One attachment's manifest, **as the sealer holds it before the object's body exists.**
///
/// ## ⛔⛔ The name is the whole type
///
/// These bytes are what a caller assembles into the object's plaintext body, and they carry the file
/// key, the filename, the media type and the exact length. There is no `Deref`, no `AsRef<[u8]>`, no
/// `Display` and no `Into<Vec<u8>>` — the only way out is [`private_bytes`](Self::private_bytes),
/// which cannot be reached by accident and cannot be read in a call site without saying *private*.
///
/// ⚠ **What that buys is honesty, not enforcement**, and the difference is worth stating. A trusted
/// client building the body holds the plaintext by definition, so no type here can stop it publishing
/// one. What is true is the arrangement: the manifest exists **before** the body is sealed, and every
/// transport-facing value this module produces — [`SealedAttachment::chunks`],
/// [`published_chunk_bytes`] — is ciphertext that does not contain it.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateManifest {
    attachment_id: String,
    bytes: Vec<u8>,
}

impl PrivateManifest {
    /// Which attachment this manifest is for.
    pub fn attachment_id(&self) -> &str {
        &self.attachment_id
    }
    /// The bytes to place inside the object's plaintext body — **and nowhere else.**
    pub fn private_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for PrivateManifest {
    /// ⚠⚠ Hand-written, for [`OpenedManifest`]'s reason: a derived one prints a wrapped file key.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateManifest")
            .field("attachmentId", &self.attachment_id)
            .finish_non_exhaustive()
    }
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
        chunk_len_of(&self.plan(), index)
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

/// The key one attachment's file key is sealed under — derived from the **content key**, and named by
/// this envelope and this attachment.
///
/// ⛔⛔ **It takes the key type itself, and the borrowed `ContentKeyRef` it replaces is gone.** That
/// wrapper existed so a content key could be *lent* out of [`crate::envelope`] — and a public lend is
/// a public capability: any holder of a content key, including one that came back out of
/// [`crate::envelope::unwrap_content_key`], could reach every producer here. ⇒ the bytes are read
/// through a crate-private accessor, and which capability may seal is decided by
/// [`crate::envelope::EnvelopeDraft`] instead of by who can name a type.
fn attachment_wrapping_key(
    content_key: &ContentKey,
    plan: &AttachmentPlan,
    manifest_id: &str,
) -> Zeroizing<Vec<u8>> {
    kdf::hkdf_sha256(
        content_key.bytes(),
        social_attachment_domain().as_bytes(),
        &social_attachment_wrap_info(plan.envelope_id, plan.attachment_id, manifest_id),
        KEY_LEN,
    )
}

/// The associated data of the file-key wrap — **and it names the drawn nonce.**
fn wrap_aad(plan: &AttachmentPlan, manifest_id: &str, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    transcript(social_attachment_key_domain())
        .u64(plan.v as u64)
        .u64(plan.suite.tag())
        .text(plan.envelope_id)
        .text(plan.attachment_id)
        .text(manifest_id)
        .field(nonce)
        .into_bytes()
}

/// Seal a file key under the object's content key, with a **drawn** nonce.
///
/// ⛔⛔ **The fixed nonce this replaces was sound for one reason that turned out to be a caller's
/// promise.** The wrapping key is derived from the envelope's locator, the attachment's locator and
/// the manifest's name — so it sealed one message in its whole life *only while nobody restated those
/// coordinates*, and the low-level producer took every one of them as an argument. ⇒ two file keys
/// under one key and one nonce, which is the AES-GCM failure that leaks the XOR of both keys and
/// forges tags. A drawn nonce removes the premise instead of asking a caller to honour it.
fn wrap_file_key(
    content_key: &ContentKey,
    plan: &AttachmentPlan,
    manifest_id: &str,
    file_key: &FileKey,
) -> Result<([u8; NONCE_LEN], Vec<u8>), AttachmentRefusal> {
    let wrapping = attachment_wrapping_key(content_key, plan, manifest_id);
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&wrapping);
    let nonce = draw_nonce()?;
    let sealed = aead::seal(
        &key,
        &nonce,
        file_key.bytes(),
        &wrap_aad(plan, manifest_id, &nonce),
    );
    Ok((nonce, sealed))
}

/// Read a manifest back and take the file key out of it — the **only** producer of
/// [`OpenedManifest`].
///
/// ⛔⛔ **Decoded and then re-encoded and compared, byte for byte**, exactly as
/// [`crate::envelope::decode_private_header`] is: a length-prefixed transcript can be written more
/// than one way, and a decoder that merely *parsed* would accept a manifest whose bytes nobody else
/// reproduces. ⓘ The re-encode uses the nonce and the wrap it just read, not a fresh draw — see
/// [`encode_manifest`].
/// ⚡⚡ **This is the opener-side half of the whole boundary, and it takes the key a reader actually
/// has.** [`crate::envelope::unwrap_content_key`] hands back a [`ContentKey`]; that key opens the
/// private header, the body and — here — every manifest the body carried. What it cannot do is seal a
/// new object, because [`crate::envelope::EnvelopeDraft`] is the only thing that seals and it draws
/// its own key rather than taking one.
pub fn open_manifest(
    content_key: &ContentKey,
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
    let wrap_nonce_bytes = r.field().map_err(malformed)?;
    let wrapped = r.field().map_err(malformed)?;
    r.end().map_err(malformed)?;

    if wrap_nonce_bytes.len() != NONCE_LEN {
        return Err(AttachmentRefusal::Malformed("manifest.wrapNonce"));
    }
    let mut wrap_nonce = [0u8; NONCE_LEN];
    wrap_nonce.copy_from_slice(wrap_nonce_bytes);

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
    let opened = aead::open(
        &wrapping_key,
        &wrap_nonce,
        wrapped,
        &wrap_aad(&plan, &id, &wrap_nonce),
    )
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
    if encode_manifest(
        &manifest.plan(),
        &AttachmentDescriptor {
            filename: &manifest.filename,
            media_type: &manifest.media_type,
        },
        &wrap_nonce,
        wrapped,
    )? != bytes
    {
        return Err(AttachmentRefusal::Malformed("manifest"));
    }
    Ok(manifest)
}

// ---------------------------------------------------------------------------
// sealing a whole file
// ---------------------------------------------------------------------------

/// One attachment, as its author holds it after sealing.
///
/// ⛔ No public constructor and no public fields: its only producer is
/// [`crate::envelope::EnvelopeDraft::seal_attachment`], so holding one of these means a locator and a
/// file key were drawn **under an object that has not been sealed yet**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedAttachment {
    attachment_id: String,
    manifest: PrivateManifest,
    chunks: Vec<EncryptedChunk>,
}

impl SealedAttachment {
    /// The locator this attachment was **given by the sealer**, for a transport adapter to file its
    /// chunks under.
    ///
    /// ⛔⛔ Drawn from the platform's randomness and computed from nothing — not from the plaintext,
    /// not from the filename, not from the object. ⇒ two attachments of one object with identical
    /// bytes and an identical descriptor carry different locators, and a store can correlate neither
    /// with the other nor with anything about the file.
    pub fn attachment_id(&self) -> &str {
        &self.attachment_id
    }
    /// The manifest to carry **inside the object's sealed payload** — never published.
    ///
    /// ⓘ Returns [`PrivateManifest`] rather than bytes, so a call site that publishes it has had to
    /// write the word `private_bytes` to get there.
    pub fn private_manifest(&self) -> &PrivateManifest {
        &self.manifest
    }
    /// The chunks to publish, in index order. Nothing else about them is published.
    pub fn chunks(&self) -> &[EncryptedChunk] {
        &self.chunks
    }
}

/// A file being sealed chunk by chunk — **the streaming and resumable form.**
///
/// ⚡⚡ It draws its own locator and its own file key at [`begin`](Self::begin), and a nonce at every
/// [`seal_chunk`](Self::seal_chunk). ⇒ a caller can seal position 7 twice, in either order, with
/// different bytes, and get two independent ciphertexts under two different nonces — **there is no
/// call sequence that produces a repeated key-and-nonce pair.** That is what makes this safe to leave
/// public where the raw producers underneath it are not.
///
/// ⛔⛔ **Resume is within one sealer's life, and that is a consequence of a rule rather than a gap
/// somebody forgot.** Resuming across a process restart would need the file key persisted, and there
/// is no way to take a file key out of this type — deliberately, since a file key a caller can hold
/// is a file key a caller can put into a second attachment. ⓘ A paused or retried upload keeps its
/// sealer and re-seals only what it must; a restart re-seals the file. Whether that trade should be
/// bought back with a sealed, key-wrapped resume token is an **owner decision**, not this module's.
pub struct AttachmentSealer {
    envelope_id: String,
    attachment_id: String,
    manifest_id: String,
    chunk_size: u64,
    total_chunks: u64,
    plaintext_len: u64,
    filename: String,
    media_type: String,
    key: FileKey,
}

impl core::fmt::Debug for AttachmentSealer {
    /// ⚠⚠ Hand-written, for [`OpenedManifest`]'s reason: it holds a key, a filename and a media type.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttachmentSealer")
            .field("attachmentId", &self.attachment_id)
            .field("manifestId", &self.manifest_id)
            .field("chunks", &self.total_chunks)
            .finish_non_exhaustive()
    }
}

impl AttachmentSealer {
    /// Start sealing a file of a known length, **drawing this attachment's locator and its key**.
    ///
    /// ⛔⛔ **Crate-private, and that is the second half of [[Q41.1]].** An attachment only means
    /// anything under an object whose content key and locator already exist, and the only thing that
    /// has both before a body is sealed is [`crate::envelope::EnvelopeDraft`]. ⇒ the public route in
    /// is [`crate::envelope::EnvelopeDraft::attachment_sealer`], which passes its own locator.
    pub(crate) fn begin(
        envelope_id: &str,
        chunk_size: u64,
        plaintext_len: u64,
        descriptor: &AttachmentDescriptor,
    ) -> Result<Self, AttachmentRefusal> {
        let attachment_id = draw_attachment_id()?;
        let plan = AttachmentPlan {
            v: ATTACHMENT_VERSION,
            suite: AttachmentSuite::AesGcmChunkedV1,
            envelope_id,
            attachment_id: &attachment_id,
            chunk_size,
            total_chunks: plaintext_len.div_ceil(chunk_size).max(1),
            plaintext_len,
        };
        check_plan(&plan)?;
        check_text("filename", descriptor.filename)?;
        check_text("mediaType", descriptor.media_type)?;
        let manifest_id = manifest_id(&plan)?;
        let total_chunks = plan.total_chunks;
        Ok(AttachmentSealer {
            envelope_id: envelope_id.to_owned(),
            attachment_id,
            manifest_id,
            chunk_size,
            total_chunks,
            plaintext_len,
            filename: descriptor.filename.to_owned(),
            media_type: descriptor.media_type.to_owned(),
            key: FileKey::draw()?,
        })
    }

    fn plan(&self) -> AttachmentPlan<'_> {
        AttachmentPlan {
            v: ATTACHMENT_VERSION,
            suite: AttachmentSuite::AesGcmChunkedV1,
            envelope_id: &self.envelope_id,
            attachment_id: &self.attachment_id,
            chunk_size: self.chunk_size,
            total_chunks: self.total_chunks,
            plaintext_len: self.plaintext_len,
        }
    }

    /// The locator this attachment was given.
    pub fn attachment_id(&self) -> &str {
        &self.attachment_id
    }
    /// Which envelope this sealer belongs to — what a draft checks before writing its manifest.
    pub(crate) fn envelope_id(&self) -> &str {
        &self.envelope_id
    }
    /// How many chunks there will be.
    pub fn chunk_count(&self) -> u64 {
        self.total_chunks
    }
    /// How many plaintext bytes position `index` holds, or `None` if there is no such position.
    ///
    /// ⓘ Read this before slicing: it is the same function [`seal_chunk`](Self::seal_chunk) checks
    /// against, so a caller that follows it cannot be refused for a length.
    pub fn chunk_len(&self, index: u64) -> Option<u64> {
        chunk_len_of(&self.plan(), index)
    }

    /// Seal one position of the file under a **freshly drawn nonce**.
    pub fn seal_chunk(
        &self,
        index: u64,
        plaintext: &[u8],
    ) -> Result<EncryptedChunk, AttachmentRefusal> {
        seal_chunk(&self.key, &self.plan(), &self.manifest_id, index, plaintext)
    }

    /// The manifest, to carry **inside the object's sealed payload**.
    ///
    /// ⓘ Callable at any point and as often as a caller likes: each call draws its own wrap nonce, so
    /// two manifests of one attachment are different bytes that open to the same file key.
    pub(crate) fn manifest(
        &self,
        content_key: &ContentKey,
    ) -> Result<PrivateManifest, AttachmentRefusal> {
        manifest_bytes(
            content_key,
            &self.plan(),
            &AttachmentDescriptor {
                filename: &self.filename,
                media_type: &self.media_type,
            },
            &self.key,
        )
    }
}

/// Seal a whole file for one object — **the one-shot form over [`AttachmentSealer`]**.
///
/// ⛔⛔ **There is no way to hand this an attachment locator**, and that is the point: the locator is
/// drawn here and handed back on [`SealedAttachment::attachment_id`]. A caller that supplied one could
/// supply the same one twice, and the file-key wrap derives its key from exactly those coordinates.
///
/// ⛔⛔ **Crate-private, for [`AttachmentSealer::begin`]'s reason**: the envelope's locator and its
/// content key have to be one object's, and the only thing holding both before that object is sealed
/// is [`crate::envelope::EnvelopeDraft`]. Reached from
/// [`crate::envelope::EnvelopeDraft::seal_attachment`].
///
/// ⚡ Randomness, exactly: one draw for the locator, one for the file key, one per chunk and one for
/// the file-key wrap — `chunks + 3`. A failure at any of them is
/// [`AttachmentRefusal::RandomnessUnavailable`] and **no attachment at all**, partial or weakened.
pub(crate) fn seal_attachment(
    content_key: &ContentKey,
    envelope_id: &str,
    chunk_size: u64,
    descriptor: &AttachmentDescriptor,
    plaintext: &[u8],
) -> Result<SealedAttachment, AttachmentRefusal> {
    let sealer =
        AttachmentSealer::begin(envelope_id, chunk_size, plaintext.len() as u64, descriptor)?;
    let mut chunks = Vec::with_capacity(sealer.total_chunks as usize);
    for index in 0..sealer.total_chunks {
        let from = (index * chunk_size) as usize;
        let to = ((index + 1) * chunk_size).min(plaintext.len() as u64) as usize;
        chunks.push(sealer.seal_chunk(index, &plaintext[from..to])?);
    }
    Ok(SealedAttachment {
        manifest: sealer.manifest(content_key)?,
        attachment_id: sealer.attachment_id,
        chunks,
    })
}

// ---------------------------------------------------------------------------
// opening
// ---------------------------------------------------------------------------

/// Open one chunk, and nothing else — **the range-friendly half.**
///
/// ⚡⚡ Needs the manifest and this one chunk. It does not read, fetch or hold any other chunk, so a
/// reader showing the first page of a large file pays for the first page.
///
/// ⛔ A failed authentication returns [`AttachmentRefusal::NotOpenable`] and **no bytes**. There is no
/// variant of this function that hands a caller unverified plaintext.
pub fn open_chunk(
    manifest: &OpenedManifest,
    index: u64,
    chunk: &EncryptedChunk,
) -> Result<Vec<u8>, AttachmentRefusal> {
    let plan = manifest.plan();
    let expected = chunk_len_of(&plan, index).ok_or(AttachmentRefusal::NoSuchChunk)?;
    let plain = aead::open(
        manifest.key.bytes(),
        &chunk.nonce,
        &chunk.ciphertext,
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
    chunks: &[EncryptedChunk],
) -> Result<Vec<u8>, AttachmentRefusal> {
    if chunks.len() as u64 != manifest.total_chunks {
        return Err(AttachmentRefusal::NoSuchChunk);
    }
    let mut out = Vec::with_capacity(manifest.plaintext_len as usize);
    for (index, chunk) in chunks.iter().enumerate() {
        out.extend_from_slice(&open_chunk(manifest, index as u64, chunk)?);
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
pub fn published_chunk_bytes(chunks: &[EncryptedChunk]) -> Vec<u8> {
    chunks.iter().flat_map(|c| c.bytes()).collect()
}

#[cfg(test)]
mod tests;
