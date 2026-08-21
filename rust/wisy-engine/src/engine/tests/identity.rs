use super::*;

// --- identity records ---------------------------------------------------

#[test]
fn identity_record_sign_and_verify() {
    let alice = engine("did:plc:alice", 1);
    let record = alice.sign_identity_record(
        "2026-07-25T00:00:00.000Z",
        Some("alice.wisy.network"),
        devices(1, vec![]),
    );
    assert_eq!(
        verify_identity_record(&record).unwrap(),
        alice.fingerprints()
    );
}

#[test]
fn a_minted_device_key_travels_in_the_identity_record_and_verifies_with_it() {
    let mut alice = engine("did:plc:alice", 1);
    let mint = alice.mint_device_key("phone", 1_721_800_000_000).unwrap();
    assert!(!mint.seed.is_empty());
    assert_eq!(mint.key.did, "did:plc:alice");

    let record = alice.sign_identity_record(
        "2026-07-25T00:00:00.000Z",
        None,
        devices(3, vec![mint.key.clone()]),
    );
    assert_eq!(record.identity_seq, 3);
    assert!(verify_identity_record(&record).is_ok());
}

#[test]
fn a_device_key_from_another_account_is_refused_by_the_record() {
    // ⚡ The record signature alone would pass this: Alice really did sign a list saying so. What
    // refuses it is that the package inside carries Bob's identity signature and Bob's DID.
    let alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let borrowed = bob
        .mint_device_key("phone", 1_721_800_000_000)
        .unwrap()
        .key
        .clone();

    let record =
        alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![borrowed]));
    assert_eq!(
        verify_identity_record(&record).err(),
        Some(EngineError::Invalid(
            "a device key belongs to a different account"
        ))
    );
}

#[test]
fn quietly_dropping_a_device_from_the_list_breaks_the_record_signature() {
    // Revocation is a positive statement, so the record signs the list itself. Removing a line
    // from a published record leaves every package's own signature intact and the record's broken.
    let mut alice = engine("did:plc:alice", 1);
    let phone = alice
        .mint_device_key("phone", 1_721_800_000_000)
        .unwrap()
        .key
        .clone();
    let laptop = alice
        .mint_device_key("laptop", 1_721_800_000_000)
        .unwrap()
        .key
        .clone();
    let mut record = alice.sign_identity_record(
        "2026-07-25T00:00:00.000Z",
        None,
        devices(1, vec![phone.clone(), laptop]),
    );
    assert!(verify_identity_record(&record).is_ok());

    record.device_keys.retain(|d| d.key_id == phone.key_id);
    assert_eq!(
        verify_identity_record(&record).err(),
        Some(EngineError::Crypto("bad signature"))
    );
}

#[test]
fn identity_record_lying_about_a_fingerprint_is_rejected() {
    let alice = engine("did:plc:alice", 1);
    let mut record =
        alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    // Claim a signing fingerprint the keys don't produce (as a key-swap attacker would).
    record.fingerprints.signing = "forged-fingerprint".into();
    assert_eq!(
        verify_identity_record(&record).err(),
        Some(EngineError::Invalid(
            "identity fingerprints do not match keys"
        ))
    );
}

#[test]
fn identity_record_tampered_key_breaks_the_signature() {
    let alice = engine("did:plc:alice", 1);
    let mut record =
        alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    // Flip a signing-public byte AND update its fingerprint so the consistency check passes but the
    // signature (over the original key) no longer verifies.
    record.signing_public[0] ^= 0xff;
    record.fingerprints = to_engine_fp(fingerprints_from_public(
        &record.did,
        &record.ecdh_public,
        &to_array::<32>(&record.signing_public, "32").unwrap(),
    ));
    assert!(verify_identity_record(&record).is_err());
}

#[test]
fn rotation_continuity_chain_verifies() {
    // Same DID, re-keyed (a new scalar). The old identity attests to the new one.
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let new_fp = new.fingerprints().identity;
    let rotated_at = "2026-07-25T01:00:00.000Z";

    let proof = old.attest_successor(&new_fp, rotated_at);
    assert_eq!(proof.prev_identity_fp, old.fingerprints().identity);

    let record = new.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        Some("alice.wisy.network"),
        rotated_at,
        proof,
        devices(2, vec![]),
    );
    assert_eq!(verify_identity_record(&record).unwrap(), new.fingerprints());
}

#[test]
fn rotation_proof_from_the_wrong_previous_key_fails() {
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let rotated_at = "2026-07-25T01:00:00.000Z";
    let mut proof = old.attest_successor(&new.fingerprints().identity, rotated_at);

    // Substitute a different previous key: the proof no longer verifies under it.
    let impostor = engine("did:plc:eve", 9);
    proof.prev_signing_public_key = b64(&impostor.signing_public());

    let record = new.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        None,
        rotated_at,
        proof,
        devices(2, vec![]),
    );
    assert_eq!(
        verify_identity_record(&record).err(),
        Some(EngineError::Crypto("bad signature"))
    );
}

/// Re-sign a mutated record with `e`'s own key, and refresh the fingerprints to match its keys.
///
/// ⚡ Without this a tampered field is answered by the signature check, which proves nothing about
/// the field. Every attack below is a record its owner really signed.
fn resign(e: &Engine, record: &mut EngineIdentityRecord) {
    let ecdh = to_array::<65>(&record.ecdh_public, "65").unwrap_or([4u8; 65]);
    let signing = to_array::<32>(&record.signing_public, "32").unwrap();
    record.fingerprints = to_engine_fp(fingerprints_from_public(&record.did, &ecdh, &signing));
    let fp = from_engine_fp(&record.fingerprints);
    let listed: Vec<DeviceListEntry> = record
        .device_keys
        .iter()
        .map(|d| DeviceListEntry {
            key_id: &d.key_id,
            revoked_at: d.revoked_at,
        })
        .collect();
    let header = IdentityHeader {
        did: &record.did,
        handle: record.handle.as_deref(),
        version: record.version,
        suite: &record.suite,
        ecdh_public: &ecdh,
        signing_public: &signing,
        fingerprints: &fp,
        created_at: &record.created_at,
        rotated_at: record.rotated_at.as_deref(),
        rotation: record.rotation.as_ref().map(|r| RotationHeader {
            prev_identity_fp: &r.prev_identity_fp,
            prev_signing_public_key: &r.prev_signing_public_key,
            proof: &r.proof,
        }),
        identity_seq: record.identity_seq,
        device_keys: &listed,
        key_version: record.key_version,
        authority_version: record.authority_version,
    };
    record.signature = wire::sign_identity(e.identity_signing_key(), &header).to_vec();
}

#[test]
fn a_signed_claim_about_the_version_or_the_suite_is_still_checked() {
    // ⚠⚠ The fingerprint is computed with *this build's* constants, so a record naming another
    // version still has fingerprints matching its keys and a signature over its own bytes. Two
    // contradictory statements, both signed — and without an explicit check the one nobody reads
    // is the one a future reader would have believed.
    let alice = engine("did:plc:alice", 1);
    let signed = alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));

    let mut wrong_version = signed.clone();
    wrong_version.version = 999;
    resign(&alice, &mut wrong_version);
    assert_eq!(
        verify_identity_record(&wrong_version).err(),
        Some(EngineError::Invalid(
            "identity record is not this protocol's version"
        ))
    );

    let mut wrong_suite = signed.clone();
    wrong_suite.suite = "anything".into();
    resign(&alice, &mut wrong_suite);
    assert_eq!(
        verify_identity_record(&wrong_suite).err(),
        Some(EngineError::Invalid(
            "identity record names a different crypto suite"
        ))
    );

    // ⓘ The positive control: the same re-signing path over an untouched record still verifies, so
    // the two refusals above are about the fields and not about `resign`.
    let mut untouched = signed;
    resign(&alice, &mut untouched);
    assert!(verify_identity_record(&untouched).is_ok());
}

#[test]
fn a_signed_ecdh_public_that_is_not_on_the_curve_is_refused() {
    // ⚠⚠ 65 bytes beginning `0x04` is a shape, not a point. Published, such a key is one nobody can
    // agree with — and the cost lands on whoever is *obliged* to use it rather than on its owner.
    let alice = engine("did:plc:alice", 1);
    let mut record =
        alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    // Keep the length and the SEC1 tag; move the point off the curve.
    record.ecdh_public = [vec![0x04u8], vec![0xabu8; 64]].concat();
    resign(&alice, &mut record);
    assert_eq!(
        verify_identity_record(&record).err(),
        Some(EngineError::Invalid(
            "identity ecdh public is not a P-256 point"
        ))
    );
}

#[test]
fn a_successor_cannot_move_the_predecessor_a_genuine_proof_named() {
    // ⚠⚠ The attack the proof used to permit. The old key signed `{did, newFp, rotatedAt}` and
    // said nothing about *which* identity it was succeeding — so the successor, who holds a real
    // proof and can re-sign its own record freely, could publish that same proof under any
    // `prevIdentityFp` it liked. A reader who trusts the predecessor by fingerprint would then
    // accept a chain the predecessor never attested to. The proof binds all four values now.
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let rotated_at = "2026-07-25T01:00:00.000Z";
    let mut proof = old.attest_successor(&new.fingerprints().identity, rotated_at);

    // Everything about the proof stays genuine except the predecessor it claims.
    proof.prev_identity_fp = "some-other-identity-fingerprint".into();
    let record = new.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        None,
        rotated_at,
        proof,
        devices(2, vec![]),
    );
    assert_eq!(
        verify_identity_record(&record).err(),
        Some(EngineError::Crypto("bad signature"))
    );
}

#[test]
fn one_record_cannot_prove_a_succession_and_two_can() {
    // ⚠⚠ The residual, and it is not closable inside one record. Mallory holds her own key, signs
    // a perfectly valid proof with it, and publishes `prevIdentityFp = Alice's`. Every signature
    // checks out: the proof really was made by the key it names. What no single record carries is
    // Alice's *other* public key, so `verify_identity_record` cannot recompute her fingerprint and
    // cannot see that the attesting key is not hers.
    // ⇒ succession is a question about two records, and it gets a function that takes two.
    // ⓘ Mallory's engine carries Alice's DID and her own key — the DID is bound into the proof, so
    // the attack is *a keypair claiming to have been this account's previous identity*, which is
    // exactly the claim nothing yet checks.
    let alice = engine("did:plc:alice", 1);
    let mallory = engine("did:plc:alice", 9);
    let rotated_at = "2026-07-25T01:00:00.000Z";
    let successor = engine("did:plc:alice", 5);

    let alice_record =
        alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));

    // Mallory signs a proof naming *Alice's* fingerprint as the identity being succeeded. Nothing
    // stops her: the payload is public and the key signing it is her own.
    let alice_fp = alice.fingerprints().identity;
    let proof = EngineRotationProof {
        prev_identity_fp: alice_fp.clone(),
        prev_signing_public_key: b64(&mallory.signing_public()),
        proof: b64(&mallory
            .identity_signing_key()
            .sign(&wire::rotation_proof_payload(
                "did:plc:alice",
                &alice_fp,
                &successor.fingerprints().identity,
                rotated_at,
            ))),
    };
    let forged = successor.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        None,
        rotated_at,
        proof,
        devices(2, vec![]),
    );

    // The record verifies on its own — which is the finding, stated rather than hidden.
    assert!(verify_identity_record(&forged).is_ok());
    assert_eq!(
        verify_identity_successor(&alice_record, &forged).err(),
        Some(EngineError::Invalid(
            "the rotation proof was not made by the previous identity's key"
        ))
    );
}

#[test]
fn a_real_succession_passes_the_two_record_check() {
    // ⓘ The positive control. Without it the test above passes just as well against a verifier
    // that refuses every succession there is.
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let rotated_at = "2026-07-25T01:00:00.000Z";

    let previous = old.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    let next = new.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        None,
        rotated_at,
        old.attest_successor(&new.fingerprints().identity, rotated_at),
        devices(2, vec![]),
    );
    assert_eq!(
        verify_identity_successor(&previous, &next).unwrap(),
        new.fingerprints()
    );
}

#[test]
fn a_succession_is_refused_across_two_dids_and_across_no_rotation_at_all() {
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let rotated_at = "2026-07-25T01:00:00.000Z";
    let previous = old.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    let next = new.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        None,
        rotated_at,
        old.attest_successor(&new.fingerprints().identity, rotated_at),
        devices(2, vec![]),
    );

    // ⓘ A rotation is one account re-keying. Two DIDs is two people, whoever signed what.
    let bob = engine("did:plc:bob", 3);
    let bobs = bob.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    assert_eq!(
        verify_identity_successor(&bobs, &next).err(),
        Some(EngineError::Invalid(
            "a continuing identity record must carry the same DID"
        ))
    );

    // ⚠ A record with no rotation block claims no predecessor, and *claims nothing* must not read
    // as *continues whatever you pass beside it*.
    let unrotated = new.sign_identity_record("2026-07-25T01:00:00.000Z", None, devices(2, vec![]));
    assert_eq!(
        verify_identity_successor(&previous, &unrotated).err(),
        Some(EngineError::Invalid(
            "this record is a different identity, and claims no handover from the one it continues"
        ))
    );

    // ⓘ And a record is not its own successor. The continuity rule accepts an identity restating
    // itself — asked *did a handover happen*, the same identity is an answer of no.
    assert_eq!(
        verify_identity_successor(&previous, &previous).err(),
        Some(EngineError::Invalid(
            "a successor identity must not be the identity it continues"
        ))
    );
}

#[test]
fn a_successor_naming_the_wrong_predecessor_key_is_refused() {
    // ⓘ The fourth check, on its own: `prevSigningPublicKey` must be the key the previous record
    // actually published. Without it a chain could name Alice's fingerprint and carry a proof made
    // by a key that is not in her record at all.
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let other = engine("did:plc:alice", 7);
    let rotated_at = "2026-07-25T01:00:00.000Z";

    let previous = other.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
    let next = new.sign_rotated_identity_record(
        "2026-07-25T01:00:00.000Z",
        None,
        rotated_at,
        old.attest_successor(&new.fingerprints().identity, rotated_at),
        devices(2, vec![]),
    );
    assert_eq!(
        verify_identity_successor(&previous, &next).err(),
        Some(EngineError::Invalid(
            "the successor names a previous identity fingerprint that is not the one it continues"
        ))
    );
}

#[test]
fn a_succession_must_be_a_step_and_not_a_standstill() {
    // ⚠⚠ A handover that does not move `identitySeq` leaves the retired key and its successor at
    // one number, and D43's ratchet — which is a rule about numbers — can then never tell which of
    // the two a later snapshot is citing. ⓘ Both directions are the same rule: a successor below
    // its predecessor is the same claim with the sign flipped.
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let rotated_at = "2026-07-25T01:00:00.000Z";
    let previous = old.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(4, vec![]));
    let at = |seq: u64| {
        new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            old.attest_successor(&new.fingerprints().identity, rotated_at),
            devices(seq, vec![]),
        )
    };
    assert_eq!(
        verify_identity_successor(&previous, &at(4)).err(),
        Some(EngineError::Invalid(
            "a successor identity must carry a higher identitySeq than the identity it continues"
        ))
    );
    assert_eq!(
        verify_identity_successor(&previous, &at(3)).err(),
        Some(EngineError::Invalid(
            "a successor identity must carry a higher identitySeq than the identity it continues"
        ))
    );
    // ⓘ The positive control: one higher is a step, and the same records pass.
    verify_identity_successor(&previous, &at(5)).unwrap();
}
