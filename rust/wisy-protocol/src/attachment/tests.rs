//! Attacks on a sealed attachment, written as attacks.
//!
//! ⚡⚡ **The old answer to every one of them is the same word, and it is not a verdict this code once
//! gave — it is the verdict the *absence* of this code gives.** A product that chunked a file under
//! one key with no binding would reorder, drop, duplicate, truncate and cross-file a chunk without
//! noticing, because nothing anywhere said which position of which file a ciphertext was.
//!
//! ⛔⛔ **And two of them are attacks on the first cut of this very module.** It took the attachment's
//! locator from its caller, fixed the file-key wrap nonce at zero and derived every chunk nonce — so
//! a caller that repeated itself repeated a key-and-nonce pair. Those two tests are the ones with
//! `misuse` in the name, and they run the abuse the old API permitted rather than describing it.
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

fn seal(key: &ContentKey, plaintext: &[u8]) -> SealedAttachment {
    seal_attachment(key, ENVELOPE, MIN_CHUNK_SIZE, &descriptor(), plaintext)
        .expect("a file this build can chunk")
}

/// ⓘ **The honest path**, end to end: seal (which draws the locator), carry the manifest inside the
/// object, open it with the object's content key, and get the file back byte for byte.
#[test]
fn a_file_is_sealed_carried_and_opened_back() {
    let key = ContentKey::draw().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &plaintext);

    assert_eq!(sealed.chunks().len(), 4);
    let manifest = open_manifest(&key, ENVELOPE, sealed.private_manifest().private_bytes())
        .expect("this object's own");
    assert_eq!(manifest.filename(), NAME);
    assert_eq!(manifest.media_type(), MIME);
    assert_eq!(manifest.byte_size(), plaintext.len() as u64);
    assert_eq!(manifest.chunk_count(), 4);
    assert_eq!(manifest.attachment_id(), sealed.attachment_id());
    assert_eq!(manifest.v(), ATTACHMENT_VERSION);
    assert_eq!(manifest.suite(), AttachmentSuite::AesGcmChunkedV1);
    assert_eq!(
        open_attachment(&manifest, sealed.chunks()).unwrap(),
        plaintext
    );

    // ⓘ And a one-chunk file is the same path, not a special case.
    let small = vec![7u8; 40];
    let one = seal(&key, &small);
    assert_eq!(one.chunks().len(), 1);
    let m = open_manifest(&key, ENVELOPE, one.private_manifest().private_bytes()).unwrap();
    assert_eq!(open_attachment(&m, one.chunks()).unwrap(), small);

    // ⛔⛔ **A zero-byte file is one chunk of no bytes** — canonical rather than special-cased, and it
    //     round-trips like anything else. ⓘ Its ciphertext is the tag alone, which is exactly the
    //     honest leak: a store can see the file is empty.
    let empty = seal(&key, b"");
    assert_eq!(empty.chunks().len(), 1);
    assert_eq!(empty.chunks()[0].ciphertext().len(), TAG_LEN);
    let me = open_manifest(&key, ENVELOPE, empty.private_manifest().private_bytes()).unwrap();
    assert_eq!(me.byte_size(), 0);
    assert_eq!(me.chunk_len(0), Some(0));
    assert_eq!(
        open_attachment(&me, empty.chunks()).unwrap(),
        Vec::<u8>::new()
    );

    // ⓘ A chunk survives the round trip through the bytes a store would actually hold.
    let carried: Vec<EncryptedChunk> = sealed
        .chunks()
        .iter()
        .map(|c| EncryptedChunk::from_bytes(&c.bytes()).unwrap())
        .collect();
    assert_eq!(open_attachment(&manifest, &carried).unwrap(), plaintext);
}

/// ⛔⛔ **Two seals of one object, one file, one descriptor and one byte string agree on nothing a
/// store can see.**
///
/// ⚡⚡ This is the whole of the first fix. While the locator was the caller's, "these are two
/// different attachments" was a caller's promise; now it is four independent draws.
#[test]
fn two_seals_of_one_file_share_no_locator_no_nonce_and_no_ciphertext() {
    let key = ContentKey::draw().unwrap();
    let plaintext = body();
    let a = seal(&key, &plaintext);
    let b = seal(&key, &plaintext);

    // ⛔ The locator, drawn per seal.
    assert_ne!(a.attachment_id(), b.attachment_id());
    // ⛔ Every chunk nonce, drawn per chunk per seal.
    for (x, y) in a.chunks().iter().zip(b.chunks()) {
        assert_ne!(x.nonce(), y.nonce());
        assert_ne!(x.ciphertext(), y.ciphertext());
    }
    // ⛔ And no nonce repeats *within* a seal either.
    let mut seen: Vec<&[u8; NONCE_LEN]> = a.chunks().iter().map(|c| c.nonce()).collect();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), a.chunks().len());

    // ⛔ The manifest's wrap nonce, drawn per manifest.
    let ma = open_manifest(&key, ENVELOPE, a.private_manifest().private_bytes()).unwrap();
    let mb = open_manifest(&key, ENVELOPE, b.private_manifest().private_bytes()).unwrap();
    assert_ne!(ma.manifest_id(), mb.manifest_id());
    assert_ne!(
        a.private_manifest().private_bytes(),
        b.private_manifest().private_bytes()
    );

    // ⓘ The controls: both open, and each to the same file.
    assert_eq!(open_attachment(&ma, a.chunks()).unwrap(), plaintext);
    assert_eq!(open_attachment(&mb, b.chunks()).unwrap(), plaintext);
}

/// ⛔⛔ **The misuse the old API permitted, run against the new one: the same attachment coordinates,
/// deliberately, twice.**
///
/// ⚡⚡ Version 1 derived the wrapping key from exactly these coordinates and sealed under a fixed
/// nonce, so this produced *two file keys under one key and one nonce* — the AES-GCM failure that
/// gives away the XOR of both plaintexts and the authentication key. ⓘ There is no public route to
/// this any more; the test reaches the private producers to prove the crypto holds even when the type
/// system is bypassed.
#[test]
fn a_restated_locator_is_a_misuse_the_wrap_no_longer_rewards() {
    let key = ContentKey::draw().unwrap();
    let fixed_id = draw_attachment_id().unwrap();
    let plan = AttachmentPlan {
        v: ATTACHMENT_VERSION,
        suite: AttachmentSuite::AesGcmChunkedV1,
        envelope_id: ENVELOPE,
        attachment_id: &fixed_id,
        chunk_size: MIN_CHUNK_SIZE,
        total_chunks: 1,
        plaintext_len: 40,
    };
    let id = manifest_id(&plan).unwrap();

    // ⛔ Two different file keys, the same plan, the same everything.
    let first = FileKey::draw().unwrap();
    let second = FileKey::draw().unwrap();
    let (nonce_a, wrap_a) = wrap_file_key(&key, &plan, &id, &first).unwrap();
    let (nonce_b, wrap_b) = wrap_file_key(&key, &plan, &id, &second).unwrap();

    // ⛔⛔ **The wrapping key is the same** — it is derived from the restated coordinates, and that has
    //     not changed. What changed is that the nonce is not.
    assert_eq!(
        attachment_wrapping_key(&key, &plan, &id).to_vec(),
        attachment_wrapping_key(&key, &plan, &id).to_vec(),
        "the derivation is a function of its inputs, as it always was"
    );
    assert_ne!(nonce_a, nonce_b, "a drawn nonce is drawn every time");
    assert_ne!(wrap_a, wrap_b);

    // ⛔ And the keystream is therefore not shared: with one nonce the two ciphertexts would XOR to
    //   the XOR of the two file keys. They do not.
    let xor: Vec<u8> = wrap_a
        .iter()
        .zip(&wrap_b)
        .map(|(x, y)| x ^ y)
        .take(KEY_LEN)
        .collect();
    let key_xor: Vec<u8> = first
        .bytes()
        .iter()
        .zip(second.bytes())
        .map(|(x, y)| x ^ y)
        .collect();
    assert_ne!(
        xor, key_xor,
        "a shared keystream would have made these equal"
    );

    // ⓘ The control: each wrap opens under its own nonce, and neither under the other's.
    let a_bytes = encode_manifest(&plan, &descriptor(), &nonce_a, &wrap_a).unwrap();
    assert!(open_manifest(&key, ENVELOPE, &a_bytes).is_ok());
    // ⛔ The other manifest's nonce moved onto this wrap — refused on the binding.
    let swapped = encode_manifest(&plan, &descriptor(), &nonce_b, &wrap_a).unwrap();
    assert_eq!(
        open_manifest(&key, ENVELOPE, &swapped).expect_err("another wrap's nonce"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And a nonce of the wrong width is a shape, not a forgery.
    let bent = encode_manifest(&plan, &descriptor(), &nonce_a, &wrap_a)
        .unwrap()
        .clone();
    let mut short = Vec::new();
    short.extend_from_slice(&bent[..bent.len() - wrap_a.len() - 4 - NONCE_LEN - 4]);
    short.extend_from_slice(&(1u32).to_le_bytes());
    short.push(0);
    short.extend_from_slice(&(wrap_a.len() as u32).to_le_bytes());
    short.extend_from_slice(&wrap_a);
    assert_eq!(
        open_manifest(&key, ENVELOPE, &short).expect_err("a nonce of the wrong width"),
        AttachmentRefusal::Malformed("manifest.wrapNonce")
    );
}

/// ⛔⛔ **The second misuse: one file key, one manifest, one index, sealed twice with different
/// bytes.**
///
/// ⚡⚡ Version 1 derived the chunk nonce from `(file key, manifest, index)`, so this was a two-time
/// pad. Now each seal draws, and the two ciphertexts are independent — each authenticating only under
/// its own nonce.
#[test]
fn a_resealed_index_is_a_misuse_a_drawn_nonce_no_longer_rewards() {
    let key = ContentKey::draw().unwrap();
    let sealer =
        AttachmentSealer::begin(ENVELOPE, MIN_CHUNK_SIZE, MIN_CHUNK_SIZE * 2, &descriptor())
            .unwrap();

    let left = vec![0xAAu8; MIN_CHUNK_SIZE as usize];
    let right = vec![0x55u8; MIN_CHUNK_SIZE as usize];
    let a = sealer.seal_chunk(0, &left).unwrap();
    let b = sealer.seal_chunk(0, &right).unwrap();

    assert_ne!(a.nonce(), b.nonce(), "one index, two seals, two nonces");
    // ⛔⛔ **The keystream is not shared.** Under one nonce, `ct_a ^ ct_b == left ^ right` exactly.
    let ct_xor: Vec<u8> = a
        .ciphertext()
        .iter()
        .zip(b.ciphertext())
        .map(|(x, y)| x ^ y)
        .take(MIN_CHUNK_SIZE as usize)
        .collect();
    let plain_xor: Vec<u8> = left.iter().zip(&right).map(|(x, y)| x ^ y).collect();
    assert_ne!(
        ct_xor, plain_xor,
        "a two-time pad would have made these equal"
    );

    // ⓘ The control: both are honest chunk 0s of this attachment, and each opens to its own bytes.
    let manifest = open_manifest(
        &key,
        ENVELOPE,
        sealer.manifest(&key).unwrap().private_bytes(),
    )
    .unwrap();
    assert_eq!(open_chunk(&manifest, 0, &a).unwrap(), left);
    assert_eq!(open_chunk(&manifest, 0, &b).unwrap(), right);

    // ⛔ And a nonce moved between them opens neither.
    let frankenstein = EncryptedChunk {
        nonce: *b.nonce(),
        ciphertext: a.ciphertext().to_vec(),
    };
    assert_eq!(
        open_chunk(&manifest, 0, &frankenstein).expect_err("another seal's nonce"),
        AttachmentRefusal::NotOpenable
    );
}

/// ⛔⛔ **Reorder, omission, duplication and truncation — all four, and all one refusal.**
#[test]
fn chunks_cannot_be_reordered_dropped_duplicated_or_truncated() {
    let key = ContentKey::draw().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &plaintext);
    let manifest =
        open_manifest(&key, ENVELOPE, sealed.private_manifest().private_bytes()).unwrap();
    let chunks = sealed.chunks().to_vec();

    // ⓘ The control, first: the set as it was sealed opens.
    assert!(open_attachment(&manifest, &chunks).is_ok());

    // ⛔ Two chunks swapped. Each authenticated under the other's index, and neither opens.
    let mut swapped = chunks.clone();
    swapped.swap(0, 1);
    assert_eq!(
        open_attachment(&manifest, &swapped).expect_err("an index is not a hint"),
        AttachmentRefusal::NotOpenable
    );

    // ⛔ The middle chunk gone — refused on the count, before a byte is decrypted.
    let mut missing = chunks.clone();
    missing.remove(1);
    assert_eq!(
        open_attachment(&manifest, &missing).expect_err("three is not four"),
        AttachmentRefusal::NoSuchChunk
    );
    // ⛔ The final chunk gone, which is the one a lazy length check would miss.
    let mut short = chunks.clone();
    short.pop();
    assert_eq!(
        open_attachment(&manifest, &short).expect_err("a file is not its own prefix"),
        AttachmentRefusal::NoSuchChunk
    );

    // ⛔ A duplicate standing in for its neighbour.
    let mut duplicated = chunks.clone();
    duplicated[2] = duplicated[1].clone();
    assert_eq!(
        open_attachment(&manifest, &duplicated).expect_err("chunk 1 is not chunk 2"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And appended, which keeps the bytes and changes the count.
    let mut appended = chunks.clone();
    appended.push(chunks[0].clone());
    assert_eq!(
        open_attachment(&manifest, &appended).expect_err("five is not four"),
        AttachmentRefusal::NoSuchChunk
    );

    // ⛔ A ciphertext cut short — the cipher's own answer, and no plaintext with it.
    let mut cut = chunks.clone();
    let shorter = cut[0].ciphertext.len() - 1;
    cut[0].ciphertext.truncate(shorter);
    assert_eq!(
        open_attachment(&manifest, &cut).expect_err("a truncated chunk"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And a byte flipped anywhere in it, or in its nonce.
    let mut flipped = chunks.clone();
    flipped[3].ciphertext[0] ^= 1;
    assert_eq!(
        open_attachment(&manifest, &flipped).expect_err("a tampered chunk"),
        AttachmentRefusal::NotOpenable
    );
    let mut renonced = chunks.clone();
    renonced[3].nonce[0] ^= 1;
    assert_eq!(
        open_attachment(&manifest, &renonced).expect_err("a rewritten nonce"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ A nonce taken from another position of the same file.
    let mut moved = chunks.clone();
    moved[2].nonce = chunks[1].nonce;
    assert_eq!(
        open_attachment(&manifest, &moved).expect_err("chunk 1's nonce on chunk 2"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And bytes too short to be a chunk at all, named rather than opened and failed.
    assert_eq!(
        EncryptedChunk::from_bytes(&[0u8; NONCE_LEN + TAG_LEN - 1])
            .expect_err("shorter than a nonce and a tag"),
        AttachmentRefusal::Malformed("chunk")
    );
}

/// ⛔⛔ **One attachment's key opens nothing else — not another file, not another object, not another
/// position.**
#[test]
fn a_file_key_reaches_exactly_one_attachment() {
    let key = ContentKey::draw().unwrap();
    let plaintext = body();
    let a = seal(&key, &plaintext);
    let b = seal(&key, &plaintext);
    let ma = open_manifest(&key, ENVELOPE, a.private_manifest().private_bytes()).unwrap();
    let mb = open_manifest(&key, ENVELOPE, b.private_manifest().private_bytes()).unwrap();

    // ⓘ Two files of one object, sealed under one content key, and their chunks are not
    //   interchangeable — the attachment locator is in every chunk's authenticated data.
    assert_eq!(
        open_attachment(&ma, b.chunks()).expect_err("B's chunks under A's manifest"),
        AttachmentRefusal::NotOpenable
    );
    assert_eq!(
        open_attachment(&mb, a.chunks()).expect_err("A's chunks under B's manifest"),
        AttachmentRefusal::NotOpenable
    );
    // ⓘ The control, both ways round.
    assert!(open_attachment(&ma, a.chunks()).is_ok());
    assert!(open_attachment(&mb, b.chunks()).is_ok());

    // ⛔⛔ **A manifest lifted into another object's body.** It names the first envelope, and the
    //     mismatch is caught before the wrap is even touched.
    assert_eq!(
        open_manifest(&key, OTHER_ENVELOPE, a.private_manifest().private_bytes())
            .expect_err("this manifest belongs to another object"),
        AttachmentRefusal::Malformed("manifest.envelopeId")
    );

    // ⛔⛔ **Another object's content key**, which is the cross-protocol replay: the wrapping key is
    //     derived from the content key, so the file key never comes out.
    let stranger = ContentKey::draw().unwrap();
    assert_eq!(
        open_manifest(&stranger, ENVELOPE, a.private_manifest().private_bytes())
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
    let plaintext = body();
    let sealed = seal(&key, &plaintext);
    let id = sealed.attachment_id().to_owned();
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
    let manifest =
        open_manifest(&key, ENVELOPE, sealed.private_manifest().private_bytes()).unwrap();
    assert_eq!(manifest.manifest_id(), name);
    assert_eq!(
        open_chunk(&manifest, 0, &sealed.chunks()[0]).unwrap().len(),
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
    // ⛔ And a chunk size outside what this build reads, refused at the public door too.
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
        assert_eq!(
            seal_attachment(&key, ENVELOPE, bad, &descriptor(), b"x")
                .expect_err("and the one-shot producer says the same"),
            AttachmentRefusal::Malformed("chunkSize")
        );
    }
}

/// ⛔⛔ **A producer here cannot make a ciphertext its own reader would refuse.**
///
/// ⚡ Sealing-time validation, tested as the four ways a caller re-chunks a file without saying so.
#[test]
fn a_chunk_of_the_wrong_length_is_refused_at_sealing_time() {
    let key = ContentKey::draw().unwrap();
    let len = MIN_CHUNK_SIZE * 2 + 9;
    let sealer = AttachmentSealer::begin(ENVELOPE, MIN_CHUNK_SIZE, len, &descriptor()).unwrap();
    assert_eq!(sealer.chunk_count(), 3);
    assert_eq!(sealer.chunk_len(0), Some(MIN_CHUNK_SIZE));
    assert_eq!(sealer.chunk_len(2), Some(9));
    assert_eq!(sealer.chunk_len(3), None);

    let full = vec![1u8; MIN_CHUNK_SIZE as usize];

    // ⛔ A short non-final chunk — the shape that would assemble a file with a hole in it.
    assert_eq!(
        sealer
            .seal_chunk(0, &full[..MIN_CHUNK_SIZE as usize - 1])
            .expect_err("a non-final chunk is exactly the chunk size"),
        AttachmentRefusal::WrongChunkLength {
            index: 0,
            expected: MIN_CHUNK_SIZE,
            given: MIN_CHUNK_SIZE - 1,
        }
    );
    // ⛔ An over-long final chunk — the shape that would assemble longer than the declared length.
    assert_eq!(
        sealer
            .seal_chunk(2, &full[..10])
            .expect_err("the final chunk is exactly what is left"),
        AttachmentRefusal::WrongChunkLength {
            index: 2,
            expected: 9,
            given: 10,
        }
    );
    // ⛔ And a short final chunk, which is the truncation a length check alone would miss.
    assert_eq!(
        sealer
            .seal_chunk(2, &full[..8])
            .expect_err("nor is it less than what is left"),
        AttachmentRefusal::WrongChunkLength {
            index: 2,
            expected: 9,
            given: 8,
        }
    );
    // ⛔ An index this attachment does not have — named rather than length-checked.
    assert_eq!(
        sealer
            .seal_chunk(3, &full)
            .expect_err("there is no chunk 3"),
        AttachmentRefusal::NoSuchChunk
    );

    // ⓘ The control: the lengths the sealer itself states all seal, and the file opens.
    let mut chunks = Vec::new();
    for index in 0..sealer.chunk_count() {
        let n = sealer.chunk_len(index).unwrap() as usize;
        chunks.push(sealer.seal_chunk(index, &full[..n]).unwrap());
    }
    let manifest = open_manifest(
        &key,
        ENVELOPE,
        sealer.manifest(&key).unwrap().private_bytes(),
    )
    .unwrap();
    assert_eq!(
        open_attachment(&manifest, &chunks).unwrap().len(),
        len as usize
    );
}

/// ⛔⛔ **An index is asserted by the caller and checked by the cipher, never read off the chunk.**
#[test]
fn a_chunk_opens_at_its_own_index_and_nowhere_else() {
    let key = ContentKey::draw().unwrap();
    let sealed = seal(&key, &body());
    let manifest =
        open_manifest(&key, ENVELOPE, sealed.private_manifest().private_bytes()).unwrap();

    // ⚡⚡ **The range open**: chunk 2 on its own, with no other chunk fetched or held.
    let two = open_chunk(&manifest, 2, &sealed.chunks()[2]).expect("one chunk, on its own");
    assert_eq!(two.len(), MIN_CHUNK_SIZE as usize);
    assert_eq!(
        two,
        body()[(MIN_CHUNK_SIZE as usize * 2)..(MIN_CHUNK_SIZE as usize * 3)]
    );

    // ⛔ The same chunk at any other index.
    for wrong in [0u64, 1, 3] {
        assert_eq!(
            open_chunk(&manifest, wrong, &sealed.chunks()[2]).expect_err("chunk 2 is only chunk 2"),
            AttachmentRefusal::NotOpenable
        );
    }
    // ⛔ And an index this manifest does not have — named rather than opened and failed.
    assert_eq!(
        open_chunk(&manifest, 4, &sealed.chunks()[0]).expect_err("there is no chunk 4"),
        AttachmentRefusal::NoSuchChunk
    );
}

/// ⛔⛔ **Nothing about the file is in the published bytes** — not the name, not the media type, not
/// the parent object, not a digest of any of them.
///
/// ⚠⚠ **And what *is* in them is stated rather than implied**: the count, the drawn nonces and the
/// exact length. See the module header — padding is an open owner decision and this layer does not
/// invent one.
#[test]
fn the_published_chunks_name_nothing_about_the_file() {
    let key = ContentKey::draw().unwrap();
    let plaintext = body();
    let sealed = seal(&key, &plaintext);
    let published = published_chunk_bytes(sealed.chunks());

    let manifest =
        open_manifest(&key, ENVELOPE, sealed.private_manifest().private_bytes()).unwrap();
    let contains = |needle: &[u8]| published.windows(needle.len()).any(|w| w == needle);
    for secret in [
        NAME.as_bytes(),
        MIME.as_bytes(),
        ENVELOPE.as_bytes(),
        sealed.attachment_id().as_bytes(),
        manifest.manifest_id().as_bytes(),
        &plaintext[..64],
    ] {
        assert!(!contains(secret), "the published chunks named something");
    }
    // ⛔ Nor a digest of any of them, which is the shape ask 25 keeps catching: a hash of a private
    //   value is a verifier for guesses at it.
    for secret in [NAME, MIME, ENVELOPE, sealed.attachment_id()] {
        let digest = sha256(secret.as_bytes());
        assert!(
            !contains(&digest),
            "a digest of a private value was published"
        );
        assert!(!contains(b64(&digest).as_bytes()));
    }
    // ⛔⛔ **And the manifest is not in them either** — it is the half that carries the file key, so a
    //     store holding any part of it would hold the file.
    assert!(!contains(sealed.private_manifest().private_bytes()));

    // ⚠⚠ The residual, measured rather than asserted: the length is exactly recoverable, and the
    //    nonces add a fixed 12 bytes per chunk that say nothing.
    let visible: usize = sealed
        .chunks()
        .iter()
        .map(|c| c.ciphertext().len() - TAG_LEN)
        .sum();
    assert_eq!(visible as u64, manifest.byte_size());
    assert_eq!(
        published.len(),
        visible + sealed.chunks().len() * (NONCE_LEN + TAG_LEN)
    );
}

/// ⛔⛔ **Every value that must be unique is drawn, and a platform that cannot draw stops the seal
/// rather than weakening it.**
///
/// ⚡⚡ The count is the measurement: **chunks + 3** — the locator, the file key, one nonce per chunk
/// and the wrap nonce. ⓘ Version 1's count was 1, and that number *was* the flaw: a uniqueness
/// argument with no draw in it is a uniqueness argument with a caller in it.
#[test]
fn every_drawn_value_is_drawn_and_a_failure_at_any_of_them_has_no_fallback() {
    use wisy_crypto::random::fault;
    let key = ContentKey::draw().unwrap();

    fault::restore();
    let sealed = seal(&key, &body());
    assert_eq!(sealed.chunks().len(), 4);
    assert_eq!(
        fault::draws(),
        4 + 3,
        "a locator, a file key, one nonce per chunk and the wrap nonce"
    );

    // ⛔⛔ **A failure at each of the seven, one at a time**, and every one of them is the same
    //     refusal with no attachment behind it — not a partial one, and not one with a derived value
    //     standing in for a drawn one.
    for stop in 0..7u64 {
        fault::restore();
        fault::fail_after(stop);
        assert_eq!(
            seal_attachment(&key, ENVELOPE, MIN_CHUNK_SIZE, &descriptor(), &body())
                .expect_err("a draw failed and there is no second path"),
            AttachmentRefusal::RandomnessUnavailable,
            "the draw at position {stop} had a fallback"
        );
    }
    // ⓘ And the control at the other end of the same loop: let all seven through and it seals.
    fault::restore();
    fault::fail_after(7);
    assert!(seal_attachment(&key, ENVELOPE, MIN_CHUNK_SIZE, &descriptor(), &body()).is_ok());

    // ⛔ The streaming producer refuses at its own two draws for the same reason.
    fault::restore();
    fault::fail_after(0);
    assert_eq!(
        AttachmentSealer::begin(ENVELOPE, MIN_CHUNK_SIZE, 10, &descriptor())
            .expect_err("no randomness, no locator"),
        AttachmentRefusal::RandomnessUnavailable
    );
    fault::restore();
    fault::fail_after(1);
    assert_eq!(
        AttachmentSealer::begin(ENVELOPE, MIN_CHUNK_SIZE, 10, &descriptor())
            .expect_err("no randomness, no file key"),
        AttachmentRefusal::RandomnessUnavailable
    );
    // ⛔ And a sealer that exists still refuses to seal a chunk without a nonce.
    fault::restore();
    let sealer = AttachmentSealer::begin(ENVELOPE, MIN_CHUNK_SIZE, 10, &descriptor()).unwrap();
    fault::fail_after(0);
    assert_eq!(
        sealer
            .seal_chunk(0, &[0u8; 10])
            .expect_err("no randomness, no chunk nonce"),
        AttachmentRefusal::RandomnessUnavailable
    );
    assert_eq!(
        sealer
            .manifest(&key)
            .expect_err("no randomness, no wrap nonce"),
        AttachmentRefusal::RandomnessUnavailable
    );
    fault::restore();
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
    // ⛔⛔ **Version 1 is not read**, and it is refused by number rather than by silently meaning
    //     something else. Nothing was published in it; the format changed and said so.
    assert_eq!(
        manifest_id(&AttachmentPlan { v: 1, ..honest }).expect_err("the first cut, dropped"),
        AttachmentRefusal::UnsupportedVersion(1)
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
    let bytes = manifest_bytes(&key, &honest, &descriptor(), &file_key)
        .unwrap()
        .private_bytes()
        .to_vec();
    assert!(open_manifest(&key, ENVELOPE, &bytes).is_ok());

    // ⛔ A manifest whose bytes are not the canonical encoding of what they decode to.
    let mut bent = bytes.clone();
    let last = bent.len() - 1;
    bent[last] ^= 1;
    assert!(open_manifest(&key, ENVELOPE, &bent).is_err());
    // ⛔ And trailing bytes nobody wrote.
    let mut extended = bytes.clone();
    extended.push(0);
    assert_eq!(
        open_manifest(&key, ENVELOPE, &extended).expect_err("bytes after the document"),
        AttachmentRefusal::Malformed("manifest")
    );
}
