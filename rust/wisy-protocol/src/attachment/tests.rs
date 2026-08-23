//! Attacks on a sealed attachment, written as attacks.
//!
//! ⚡⚡ **The old answer to every one of them is the same word, and it is not a verdict this code once
//! gave — it is the verdict the *absence* of this code gives.** A product that chunked a file under
//! one key with no binding would reorder, drop, duplicate, truncate and cross-file a chunk without
//! noticing, because nothing anywhere said which position of which file a ciphertext was.
//!
//! ⚠⚠ **A suite made only of refusals proves nothing**, so the first test here is the honest path and
//! every attack below has its own positive control.

use super::*;
use crate::envelope::ContentKey;

const ENVELOPE: &str = "envelope-locator-1";
const OTHER_ENVELOPE: &str = "envelope-locator-2";
const NAME: &str = "quarterly-report.pdf";
const MIME: &str = "application/pdf";

fn descriptor() -> AttachmentDescriptor<'static> {
    AttachmentDescriptor {
        filename: NAME,
        media_type: MIME,
    }
}

/// A body long enough to be four chunks with a short last one.
fn body() -> Vec<u8> {
    (0..(MIN_CHUNK_SIZE as usize * 3 + 17))
        .map(|n| (n % 251) as u8)
        .collect()
}

fn seal(key: &ContentKey, id: &str, plaintext: &[u8]) -> SealedAttachment {
    seal_attachment(
        &key.lend(),
        ENVELOPE,
        id,
        MIN_CHUNK_SIZE,
        &descriptor(),
        plaintext,
    )
    .expect("a file this build can chunk")
}

/// ⓘ **The honest path**, end to end: draw a locator, seal, carry the manifest inside the object,
/// open it with the object's content key, and get the file back byte for byte.
#[test]
fn a_file_is_sealed_carried_and_opened_back() {
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &id, &plaintext);

    assert_eq!(sealed.chunks.len(), 4);
    let manifest =
        open_manifest(&key.lend(), ENVELOPE, &sealed.manifest).expect("this object's own");
    assert_eq!(manifest.filename(), NAME);
    assert_eq!(manifest.media_type(), MIME);
    assert_eq!(manifest.byte_size(), plaintext.len() as u64);
    assert_eq!(manifest.chunk_count(), 4);
    assert_eq!(manifest.attachment_id(), id);
    assert_eq!(
        open_attachment(&manifest, &sealed.chunks).unwrap(),
        plaintext
    );

    // ⓘ And a one-chunk file is the same path, not a special case.
    let small = vec![7u8; 40];
    let short_id = draw_attachment_id().unwrap();
    let one = seal(&key, &short_id, &small);
    assert_eq!(one.chunks.len(), 1);
    let m = open_manifest(&key.lend(), ENVELOPE, &one.manifest).unwrap();
    assert_eq!(open_attachment(&m, &one.chunks).unwrap(), small);
}

/// ⛔⛔ **Reorder, omission, duplication and truncation — all four, and all one refusal.**
#[test]
fn chunks_cannot_be_reordered_dropped_duplicated_or_truncated() {
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &id, &plaintext);
    let manifest = open_manifest(&key.lend(), ENVELOPE, &sealed.manifest).unwrap();

    // ⓘ The control, first: the set as it was sealed opens.
    assert!(open_attachment(&manifest, &sealed.chunks).is_ok());

    // ⛔ Two chunks swapped. Each authenticated under the other's index, and neither opens.
    let mut swapped = sealed.chunks.clone();
    swapped.swap(0, 1);
    assert_eq!(
        open_attachment(&manifest, &swapped).expect_err("an index is not a hint"),
        AttachmentRefusal::NotOpenable
    );

    // ⛔ The middle chunk gone — refused on the count, before a byte is decrypted.
    let mut missing = sealed.chunks.clone();
    missing.remove(1);
    assert_eq!(
        open_attachment(&manifest, &missing).expect_err("three is not four"),
        AttachmentRefusal::NoSuchChunk
    );
    // ⛔ The final chunk gone, which is the one a lazy length check would miss.
    let mut short = sealed.chunks.clone();
    short.pop();
    assert_eq!(
        open_attachment(&manifest, &short).expect_err("a file is not its own prefix"),
        AttachmentRefusal::NoSuchChunk
    );

    // ⛔ A duplicate standing in for its neighbour.
    let mut duplicated = sealed.chunks.clone();
    duplicated[2] = duplicated[1].clone();
    assert_eq!(
        open_attachment(&manifest, &duplicated).expect_err("chunk 1 is not chunk 2"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And appended, which keeps the bytes and changes the count.
    let mut appended = sealed.chunks.clone();
    appended.push(sealed.chunks[0].clone());
    assert_eq!(
        open_attachment(&manifest, &appended).expect_err("five is not four"),
        AttachmentRefusal::NoSuchChunk
    );

    // ⛔ A ciphertext cut short — the cipher's own answer, and no plaintext with it.
    let mut cut = sealed.chunks.clone();
    let shorter = cut[0].len() - 1;
    cut[0].truncate(shorter);
    assert_eq!(
        open_attachment(&manifest, &cut).expect_err("a truncated chunk"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And a byte flipped anywhere in it.
    let mut flipped = sealed.chunks.clone();
    flipped[3][0] ^= 1;
    assert_eq!(
        open_attachment(&manifest, &flipped).expect_err("a tampered chunk"),
        AttachmentRefusal::NotOpenable
    );
}

/// ⛔⛔ **One attachment's key opens nothing else — not another file, not another object, not another
/// position.**
#[test]
fn a_file_key_reaches_exactly_one_attachment() {
    let key = ContentKey::draw().unwrap();
    let plaintext = body();
    let a_id = draw_attachment_id().unwrap();
    let b_id = draw_attachment_id().unwrap();
    let a = seal(&key, &a_id, &plaintext);
    let b = seal(&key, &b_id, &plaintext);
    let ma = open_manifest(&key.lend(), ENVELOPE, &a.manifest).unwrap();
    let mb = open_manifest(&key.lend(), ENVELOPE, &b.manifest).unwrap();

    // ⓘ Two files of one object, sealed under one content key, and their chunks are not
    //   interchangeable — the attachment locator is in every chunk's authenticated data.
    assert_eq!(
        open_attachment(&ma, &b.chunks).expect_err("B's chunks under A's manifest"),
        AttachmentRefusal::NotOpenable
    );
    assert_eq!(
        open_attachment(&mb, &a.chunks).expect_err("A's chunks under B's manifest"),
        AttachmentRefusal::NotOpenable
    );
    // ⓘ The control, both ways round.
    assert!(open_attachment(&ma, &a.chunks).is_ok());
    assert!(open_attachment(&mb, &b.chunks).is_ok());

    // ⛔⛔ **A manifest lifted into another object's body.** It names the first envelope, and the
    //     mismatch is caught before the wrap is even touched.
    assert_eq!(
        open_manifest(&key.lend(), OTHER_ENVELOPE, &a.manifest)
            .expect_err("this manifest belongs to another object"),
        AttachmentRefusal::Malformed("manifest.envelopeId")
    );

    // ⛔⛔ **Another object's content key**, which is the cross-protocol replay: the wrapping key is
    //     derived from the content key, so the file key never comes out.
    let stranger = ContentKey::draw().unwrap();
    assert_eq!(
        open_manifest(&stranger.lend(), ENVELOPE, &a.manifest)
            .expect_err("a different object's key"),
        AttachmentRefusal::NotOpenable
    );
}

/// ⛔⛔ **A restated plan renames the manifest, and every chunk of the attachment stops opening.**
///
/// ⚡ This is the check that makes *re-chunked*, *wrong total* and *wrong declared length* one
/// mechanism rather than three things a reader has to remember to compare.
#[test]
fn a_restated_plan_opens_nothing() {
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &id, &plaintext);
    let honest = AttachmentPlan {
        v: ATTACHMENT_VERSION,
        suite: AttachmentSuite::AesGcmChunkedV1,
        envelope_id: ENVELOPE,
        attachment_id: &id,
        chunk_size: MIN_CHUNK_SIZE,
        total_chunks: 4,
        plaintext_len: plaintext.len() as u64,
    };
    let name = manifest_id(&honest).unwrap();

    // ⓘ The control: the honest plan names the manifest the sealer used, and chunk 0 opens under it.
    let manifest = open_manifest(&key.lend(), ENVELOPE, &sealed.manifest).unwrap();
    assert_eq!(manifest.manifest_id(), name);
    assert_eq!(
        open_chunk(&manifest, 0, &sealed.chunks[0]).unwrap().len(),
        MIN_CHUNK_SIZE as usize
    );

    // ⛔ Every coordinate of the plan moves the name.
    let other_id = draw_attachment_id().unwrap();
    for moved in [
        AttachmentPlan {
            envelope_id: OTHER_ENVELOPE,
            ..honest
        },
        AttachmentPlan {
            attachment_id: &other_id,
            ..honest
        },
        AttachmentPlan {
            chunk_size: MIN_CHUNK_SIZE * 2,
            total_chunks: 2,
            ..honest
        },
    ] {
        assert_ne!(name, manifest_id(&moved).unwrap());
    }

    // ⛔⛔ **A total and a length that disagree are refused outright**, rather than producing a name a
    //     reader would then chase chunks for.
    assert_eq!(
        manifest_id(&AttachmentPlan {
            total_chunks: 9,
            ..honest
        })
        .expect_err("nine chunks of a four-chunk file"),
        AttachmentRefusal::Malformed("totalChunks")
    );
    assert_eq!(
        manifest_id(&AttachmentPlan {
            plaintext_len: honest.plaintext_len + MIN_CHUNK_SIZE,
            ..honest
        })
        .expect_err("a longer file in the same four chunks"),
        AttachmentRefusal::Malformed("totalChunks")
    );
    // ⛔ And a chunk size outside what this build reads.
    for bad in [MIN_CHUNK_SIZE - 1, MAX_CHUNK_SIZE + 1] {
        assert_eq!(
            manifest_id(&AttachmentPlan {
                chunk_size: bad,
                total_chunks: 1,
                plaintext_len: 1,
                ..honest
            })
            .expect_err("a chunk size this build does not read"),
            AttachmentRefusal::Malformed("chunkSize")
        );
    }
}

/// ⛔⛔ **An index is asserted by the caller and checked by the cipher, never read off the chunk.**
#[test]
fn a_chunk_opens_at_its_own_index_and_nowhere_else() {
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();
    let sealed = seal(&key, &id, &body());
    let manifest = open_manifest(&key.lend(), ENVELOPE, &sealed.manifest).unwrap();

    // ⚡⚡ **The range open**: chunk 2 on its own, with no other chunk fetched or held.
    let two = open_chunk(&manifest, 2, &sealed.chunks[2]).expect("one chunk, on its own");
    assert_eq!(two.len(), MIN_CHUNK_SIZE as usize);
    assert_eq!(
        two,
        body()[(MIN_CHUNK_SIZE as usize * 2)..(MIN_CHUNK_SIZE as usize * 3)]
    );

    // ⛔ The same ciphertext at any other index.
    for wrong in [0u64, 1, 3] {
        assert_eq!(
            open_chunk(&manifest, wrong, &sealed.chunks[2]).expect_err("chunk 2 is only chunk 2"),
            AttachmentRefusal::NotOpenable
        );
    }
    // ⛔ And an index this manifest does not have — named rather than opened and failed.
    assert_eq!(
        open_chunk(&manifest, 4, &sealed.chunks[0]).expect_err("there is no chunk 4"),
        AttachmentRefusal::NoSuchChunk
    );
}

/// ⛔⛔ **Nothing about the file is in the published bytes** — not the name, not the media type, not
/// the parent object, not a digest of any of them.
///
/// ⚠⚠ **And what *is* in them is stated rather than implied**: the count and the exact length. See
/// the module header — padding is an open owner decision and this layer does not invent one.
#[test]
fn the_published_chunks_name_nothing_about_the_file() {
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &id, &plaintext);
    let published = published_chunk_bytes(&sealed.chunks);

    let manifest = open_manifest(&key.lend(), ENVELOPE, &sealed.manifest).unwrap();
    let contains = |needle: &[u8]| published.windows(needle.len()).any(|w| w == needle);
    for secret in [
        NAME.as_bytes(),
        MIME.as_bytes(),
        ENVELOPE.as_bytes(),
        id.as_bytes(),
        manifest.manifest_id().as_bytes(),
        &plaintext[..64],
    ] {
        assert!(!contains(secret), "the published chunks named something");
    }
    // ⛔ Nor a digest of any of them, which is the shape ask 25 keeps catching: a hash of a private
    //   value is a verifier for guesses at it.
    for secret in [NAME, MIME, ENVELOPE, id.as_str()] {
        let digest = sha256(secret.as_bytes());
        assert!(
            !contains(&digest),
            "a digest of a private value was published"
        );
        assert!(!contains(b64(&digest).as_bytes()));
    }
    // ⚠⚠ The residual, measured rather than asserted: the length is exactly recoverable.
    let visible: usize = sealed.chunks.iter().map(|c| c.len() - 16).sum();
    assert_eq!(visible as u64, manifest.byte_size());
}

/// ⛔⛔ **A file key is drawn, and a platform that cannot draw stops the seal rather than weakening
/// it.**
///
/// ⚡⚡ And the count is the measurement: **one draw for a whole attachment**, because every chunk
/// nonce is derived. A drawn nonce would be one failure point per chunk and a uniqueness argument
/// made of probability.
#[test]
fn one_attachment_takes_exactly_one_draw_and_a_failure_has_no_fallback() {
    use wisy_crypto::random::fault;
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();

    fault::restore();
    let sealed = seal(&key, &id, &body());
    assert_eq!(
        fault::draws(),
        1,
        "a file key is one draw, and every chunk nonce is derived"
    );
    assert_eq!(sealed.chunks.len(), 4);

    // ⛔ And with no randomness at all there is no attachment — not a weaker one, and not one with a
    //   derived key standing in.
    fault::fail_after(0);
    assert_eq!(
        seal_attachment(
            &key.lend(),
            ENVELOPE,
            &id,
            MIN_CHUNK_SIZE,
            &descriptor(),
            b"anything at all",
        )
        .expect_err("no randomness, no file key"),
        AttachmentRefusal::RandomnessUnavailable
    );
    assert_eq!(
        draw_attachment_id().expect_err("no randomness, no locator"),
        AttachmentRefusal::RandomnessUnavailable
    );
    fault::restore();

    // ⚡ Every chunk's nonce differs, and it differs because the index is in the derivation rather
    //   than because a draw happened to.
    let manifest = open_manifest(&key.lend(), ENVELOPE, &sealed.manifest).unwrap();
    let nonces: Vec<[u8; NONCE_LEN]> = (0..4)
        .map(|i| chunk_nonce(&manifest.key, manifest.manifest_id(), i))
        .collect();
    for i in 0..4 {
        for j in (i + 1)..4 {
            assert_ne!(nonces[i], nonces[j]);
        }
    }
}

/// ⛔ **An unknown version or suite is named, from the manifest's own bytes, before the cipher is
/// touched** — the same placement [`crate::envelope::open_envelope`] keeps, and for the same reason:
/// *I do not implement this rule* must be sayable without a key.
#[test]
fn an_unknown_version_or_suite_is_named_and_not_reported_as_a_forgery() {
    let key = ContentKey::draw().unwrap();
    let id = draw_attachment_id().unwrap();
    let honest = AttachmentPlan {
        v: ATTACHMENT_VERSION,
        suite: AttachmentSuite::AesGcmChunkedV1,
        envelope_id: ENVELOPE,
        attachment_id: &id,
        chunk_size: MIN_CHUNK_SIZE,
        total_chunks: 1,
        plaintext_len: 10,
    };
    assert_eq!(
        manifest_id(&AttachmentPlan { v: 0, ..honest }).expect_err("zero is what absence spells"),
        AttachmentRefusal::RedundantVersion
    );
    assert_eq!(
        manifest_id(&AttachmentPlan { v: 9, ..honest }).expect_err("a rule written later"),
        AttachmentRefusal::UnsupportedVersion(9)
    );
    assert_eq!(
        AttachmentSuite::from_tag(77).expect_err("a suite this build has never heard of"),
        AttachmentRefusal::UnsupportedSuite(77)
    );

    // ⓘ The control: the honest plan is read, and a manifest built on it opens.
    let file_key = FileKey::draw().unwrap();
    let bytes = manifest_bytes(&key.lend(), &honest, &descriptor(), &file_key).unwrap();
    assert!(open_manifest(&key.lend(), ENVELOPE, &bytes).is_ok());

    // ⛔ A manifest whose bytes are not the canonical encoding of what they decode to.
    let mut bent = bytes.clone();
    let last = bent.len() - 1;
    bent[last] ^= 1;
    assert!(open_manifest(&key.lend(), ENVELOPE, &bent).is_err());
    // ⛔ And trailing bytes nobody wrote.
    let mut extended = bytes.clone();
    extended.push(0);
    assert_eq!(
        open_manifest(&key.lend(), ENVELOPE, &extended).expect_err("bytes after the document"),
        AttachmentRefusal::Malformed("manifest")
    );
}
