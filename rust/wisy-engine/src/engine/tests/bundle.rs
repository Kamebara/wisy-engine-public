use super::*;

// --- verify_epoch_bundle ------------------------------------------------
//
// The signature covers two hashes rather than the two lists, so every test here that tampers
// with a list leaves the signature itself perfectly valid. That is the whole point: without the
// recomputation, each of these bundles verifies.

fn signed_bundle() -> EngineBundle {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
    provision(&mut alice, members)
}

#[test]
fn a_bundle_straight_from_provision_verifies() {
    verify_epoch_bundle(&signed_bundle()).unwrap();
}

#[test]
fn a_swapped_member_set_is_refused() {
    // Mallory writes herself into the set an accepted epoch names, which would let her mint the
    // next one. The signature still checks out; the hash does not.
    let mut bundle = signed_bundle();
    bundle.member_set[1].did = "did:plc:mallory".into();

    assert_eq!(
        verify_epoch_bundle(&bundle).err(),
        Some(EngineError::Invalid(
            "member set does not hash to the signed memberSetHash"
        ))
    );
}

#[test]
fn a_member_set_out_of_canonical_order_is_refused() {
    // ⚡⚡ Resealed, which is the whole test. A reversed list under the *sorted* hash is caught by
    // the recomputation and proves nothing — the minter this rule is about never sorted, so it
    // signs the hash of what it published and every hash in the bundle agrees with itself.
    let mut bundle = signed_bundle();
    bundle.member_set.reverse();

    assert_eq!(
        verify_epoch_bundle(&reseal(bundle)).err(),
        Some(EngineError::Invalid(
            "member set is not in canonical order, or names somebody twice"
        ))
    );
}

#[test]
fn a_member_set_naming_one_did_twice_is_refused() {
    // ⚠ Sorted, and still not canonical: two roles for one person is two answers to a question
    // every admission rule asks once.
    let mut bundle = signed_bundle();
    bundle.member_set.push(EngineMemberSetEntry {
        did: "did:plc:bob".into(),
        is_operator: true,
    });
    bundle.member_set.sort_by(|a, b| a.did.cmp(&b.did));

    assert_eq!(
        verify_epoch_bundle(&reseal(bundle)).err(),
        Some(EngineError::Invalid(
            "member set is not in canonical order, or names somebody twice"
        ))
    );
}

#[test]
fn a_tampered_wrap_is_refused() {
    let mut bundle = signed_bundle();
    bundle.device_wraps[0].encrypted_key[0] ^= 0xff;

    assert_eq!(
        verify_epoch_bundle(&bundle).err(),
        Some(EngineError::Invalid(
            "device wraps do not hash to the signed deviceWrapsDigest"
        ))
    );
}

#[test]
fn an_epoch_above_genesis_that_names_no_predecessor_is_refused() {
    // ⚠ Both fields are `Option` because genesis has no predecessor — never because a writer may
    // decline to state one. Verified by breaking each half separately, so a future change that
    // drops one check is caught by the test that names it.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let alone = vec![member_of(&mut alice, true)];
    let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
    let first = provision_at(&mut alice, 1, None, alone);
    let second = provision_at(&mut alice, 2, Some(&first), both);
    verify_epoch_bundle(&second).unwrap();

    for stripped in [
        EngineBundle {
            previous_member_set_hash: None,
            ..second.clone()
        },
        EngineBundle {
            previous_branch_id: None,
            ..second.clone()
        },
    ] {
        assert_eq!(
            verify_epoch_bundle(&stripped).err(),
            Some(EngineError::Invalid(
                "an epoch above genesis must name the epoch it was built on"
            ))
        );
    }

    // And the converse: genesis has nothing to name, so naming something is a different lie.
    assert_eq!(
        verify_epoch_bundle(&EngineBundle {
            previous_branch_id: Some("bafy-out-of-nowhere".into()),
            ..first
        })
        .err(),
        Some(EngineError::Invalid(
            "the genesis epoch names a predecessor"
        ))
    );
}

#[test]
fn an_edited_device_claim_is_refused() {
    // ⚡⚡ Why the claims are under the signature at all: without this digest the two lists ride
    // beside it, and a minter could deny ever having claimed anything — an absence speaking for
    // itself, one level up from the one `notWrapped` exists to stop.
    let mut bundle = signed_bundle();
    bundle.device_snapshot[0].identity_seq = 99;

    assert_eq!(
        verify_epoch_bundle(&bundle).err(),
        Some(EngineError::Invalid(
            "device claims do not hash to the signed deviceClaimsDigest"
        ))
    );
}

#[test]
fn a_header_field_moved_after_signing_is_refused() {
    let mut bundle = signed_bundle();
    bundle.created_by = "did:plc:mallory".into();

    assert_eq!(
        verify_epoch_bundle(&bundle).err(),
        Some(EngineError::Crypto("bad signature"))
    );
}

#[test]
fn another_identitys_key_does_not_verify_the_signature() {
    let mut bundle = signed_bundle();
    bundle.signing_public_key = engine("did:plc:mallory", 9).signing_public();

    assert_eq!(
        verify_epoch_bundle(&bundle).err(),
        Some(EngineError::Crypto("bad signature"))
    );
}

#[test]
fn a_protocol_this_build_cannot_reproduce_is_refused_rather_than_guessed_at() {
    // Version 3 signs `JSON.stringify` of the header. Verifying it with the v4 transcript would
    // be a check that always fails; claiming it passed would be worse.
    let mut bundle = signed_bundle();
    bundle.protocol_version = 3;

    assert_eq!(
        verify_epoch_bundle(&bundle).err(),
        Some(EngineError::UnsupportedVersion(3))
    );
}

/// Re-sign a bundle after a test has edited it, so the only thing left to catch it is the rule.
///
/// ⚡ Every hash the bundle carries is recomputed too — the digests and the member-set hash. A test
/// that only re-signed would be caught by the first recomputation and would prove nothing about the
/// rule it names; the failure has to arrive at the last gate, not the first. ⚠ This is also what a
/// minter who never sorted actually produces, which is why the order rule needs it to be tested.
pub(super) fn reseal(mut bundle: EngineBundle) -> EngineBundle {
    let signer = Ed25519KeyPair::from_seed(&[42u8; 32]);
    let (wraps_digest, claims_digest) = digests(
        &bundle.device_wraps,
        &bundle.device_snapshot,
        &bundle.not_wrapped,
    )
    .unwrap();
    bundle.device_wraps_digest = wraps_digest;
    bundle.device_claims_digest = claims_digest;
    bundle.member_set_hash = member_set_hash(&entries_of(&bundle));
    // ⓘ Recomputed, so a test that alters the exhibits is testing the **rule** rather than the digest
    // check that already refuses a mismatch. The digest's own coverage is asserted separately.
    bundle.admissions_digest = wire::admissions_digest(&to_admissions(&bundle.admissions).unwrap());

    let policy = to_policy(&bundle.policy).unwrap();
    let header = DeviceBundleHeader {
        protocol_version: bundle.protocol_version,
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        previous_branch_id: bundle.previous_branch_id.as_deref(),
        epoch_key_commitment: &bundle.epoch_key_commitment,
        policy: &policy,
        device_wraps_digest: &bundle.device_wraps_digest,
        device_claims_digest: &bundle.device_claims_digest,
        admissions_digest: &bundle.admissions_digest,
        authority_version: bundle.authority_version,
    };
    let signature = wire::sign_device_bundle(&signer, &header).to_vec();
    EngineBundle {
        signature,
        signing_public_key: signer.public_bytes().to_vec(),
        ..bundle
    }
}

#[test]
fn a_key_wrapped_for_a_device_the_epoch_does_not_list_is_refused() {
    // The case `provision_epoch` cannot produce, because it builds every list from one argument. A
    // minter who wants a passenger has to sign a header whose member set covers two people and
    // whose wrap digest covers three — so it is built by hand, and every earlier check passes.
    let mut base = signed_bundle();
    base.device_wraps.push(EngineWrappedKey {
        member_did: "did:plc:mallory".into(),
        key_id: "mallory-phone".into(),
        ephemeral_public: vec![7u8; 65],
        iv: vec![7u8; NONCE_LEN],
        encrypted_key: vec![7u8; 48],
        kem_ciphertext: Some(vec![7u8; 1088]),
    });

    assert_eq!(
        verify_epoch_bundle(&reseal(base)).err(),
        Some(EngineError::Invalid(
            "a key is wrapped for a device this epoch does not list"
        ))
    );
}

#[test]
fn a_device_the_epoch_calls_live_and_never_wraps_for_is_refused() {
    // ⚡⚡ D43's coverage obligation, from the other side: the minter says Bob's laptop was live and
    // then addresses nothing to it. Per key id, never a per-member boolean — a person whose phone
    // was covered and whose laptop was not is exactly the case a boolean cannot express.
    let mut base = signed_bundle();
    base.device_snapshot[1].key_ids.push("bob-laptop".into());

    assert_eq!(
        verify_epoch_bundle(&reseal(base)).err(),
        Some(EngineError::Invalid(
            "a device this epoch lists as live has no wrapped key"
        ))
    );
}

#[test]
fn an_epoch_claiming_something_about_a_stranger_is_refused() {
    // ⚡ The passenger attack in its other clothes: name a stranger in the snapshot list and their
    // key ids become "listed", which is precisely what the recipient check reads.
    let mut base = signed_bundle();
    base.device_snapshot.push(EngineDeviceSnapshot {
        did: "did:plc:mallory".into(),
        identity_record_id: "bafy-mallory".into(),
        identity_seq: 1,
        key_ids: vec!["mallory-phone".into()],
    });

    assert_eq!(
        verify_epoch_bundle(&reseal(base)).err(),
        Some(EngineError::Invalid(
            "the epoch claims something about a non-member"
        ))
    );
}

#[test]
fn a_member_the_epoch_says_nothing_about_is_refused() {
    let mut base = signed_bundle();
    base.device_snapshot.retain(|s| s.did != "did:plc:bob");
    base.device_wraps.retain(|w| w.member_did != "did:plc:bob");

    assert_eq!(
        verify_epoch_bundle(&reseal(base)).err(),
        Some(EngineError::Invalid(
            "a member of the epoch is claimed about in neither list"
        ))
    );
}

#[test]
fn a_member_claimed_about_in_both_lists_is_refused() {
    let mut base = signed_bundle();
    base.not_wrapped.push(EngineNotWrapped {
        did: "did:plc:bob".into(),
        identity_record_id: "bafy-did:plc:bob".into(),
        identity_seq: 1,
    });

    assert_eq!(
        verify_epoch_bundle(&reseal(base)).err(),
        Some(EngineError::Invalid("a member is claimed about twice"))
    );
}
