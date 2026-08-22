use super::*;

// --- evidence: verified records, not claims ----------------------------

#[test]
fn a_resolved_record_that_does_not_verify_refuses_the_acceptance() {
    // ⚠ A corrupt exhibit is a fault, not an absence. An honest reader that could not resolve
    // somebody omits them; a reader handing over a record that fails its own signature is handing
    // over evidence it never checked, and nothing derived from it can be believed.
    let (_alice, mut bob, bundle, mut readings) = genesis();
    readings[0].record.signature[0] ^= 0xff;

    assert_eq!(
        accept(&mut bob, &bundle, readings).err(),
        Some(EngineError::Crypto("bad signature"))
    );
    assert!(!bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
}

#[test]
fn one_member_answered_for_by_two_records_is_refused() {
    // ⚠⚠ The split this closes: with duplicates allowed, one lookup took the first exhibit and
    // another kept the last, so the minter rule and the coverage rule could be answered by two
    // different "resolutions" of one member.
    let (_alice, mut bob, bundle, mut readings) = genesis();
    readings.push(readings[0].clone());

    assert_eq!(
        accept(&mut bob, &bundle, readings).err(),
        Some(EngineError::Invalid(
            "one member is answered for by two resolved identity records"
        ))
    );
}

#[test]
fn liveness_is_read_off_the_record_and_not_claimed() {
    // ⚡⚡ `liveKeyIds` used to be an argument, so a caller could call anything live. Now the engine
    // computes liveness from the verified record at the epoch's signed instant: Bob's record shows
    // the key revoked, and a wrap addressed to it is refused however the caller feels about it.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mut revoked = bm.clone();
    revoked.device_keys[0].revoked_at = Some(NOW);
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &revoked)];
    // ⓘ The minter cites the record the reader will fetch — the one showing the key revoked — and
    // wraps for the key anyway. Citing anything else would be a *different* fault: coverage would
    // answer `unverified`, because the reader resolved a record this epoch does not name.
    let claimed = EngineMember {
        identity_record_id: record_id_of(&bob, &revoked),
        ..bm
    };
    let bundle = provision(&mut alice, vec![am, claimed]);

    let mut carol = engine("did:plc:carol", 4);
    assert_eq!(
        accept(&mut carol, &bundle, readings).err(),
        Some(EngineError::Invalid(
            "a key is wrapped for a device that was not live"
        ))
    );
}

#[test]
fn the_one_oath_left_to_the_caller_is_where_a_record_came_from() {
    // ⚠⚠ The boundary's honest residual, pinned so that closing it some day is a conscious flip.
    // An identity record is signed by the key it itself publishes, so an impostor with Alice's DID
    // in their mouth produces a record every check here passes — what makes a record *Alice's* is
    // that it sits in Alice's repository, and where a thing was fetched from is a fact about the
    // fetch. An engine with no network can carry that fact, and only the caller can swear to it.
    let mut impostor = engine("did:plc:alice", 7);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut impostor, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&impostor, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut impostor, vec![am, bm]);

    // Every in-engine rule passes: the chain, the coverage, and the minter join — against the
    // impostor's own self-consistent record. *This came from that DID's repository* is the caller's
    // oath — the one thing an engine with no network cannot check — and here the caller has sworn
    // falsely.
    assert!(accept(&mut bob, &bundle, readings).unwrap().held);
}

#[test]
fn a_second_identity_under_a_did_the_chain_already_anchored_is_refused() {
    // ⚡⚡ The other half of the oath above, and the half a compromised PDS attacks. First contact
    // has nothing behind it and is anchored rather than verified; **every contact after it does**.
    // A server that can write into Alice's repository publishes a whole new identity under her
    // DID — new signing key, new device set, no rotation claim at all — and mints the next epoch
    // with it. Each record verifies alone (D56), so nothing but the anchor can tell the two apart.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    let mut forger = engine("did:plc:alice", 9);
    let mut forged = EngineMember {
        identity_record_id: String::new(),
        identity_seq: 2,
        ..member_of(&mut forger, true)
    };
    forged.identity_record_id = record_id_of(&forger, &forged);
    let forged_reading = reading_of(&forger, &forged);
    // ⓘ It is a faultless record on its own, and the test says so out loud: the one-record
    // verifier is not what is being fixed, and a reader holding only this cannot see anything.
    verify_identity_record(&forged_reading.record).unwrap();
    assert_ne!(forged_reading.record.signing_public, alice.signing_public());

    let second = provision_at(&mut forger, 2, Some(&first), vec![forged, bm]);
    assert_eq!(
        accept(&mut bob, &second, vec![forged_reading, bobs]).err(),
        Some(EngineError::Invalid(
            "this record is a different identity, and claims no handover from the one it continues"
        ))
    );
    // ⚠ And the refusal leaves the chain where it was rather than half-moved.
    assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 1);
}

/// A re-keyed identity's record: the new identity's own device list, carrying the previous
/// identity's attestation to exactly this handover.
pub(super) fn rotate(
    previous: &Account,
    next: &mut Account,
    seq: u64,
    at: &str,
) -> (EngineMember, EngineResolvedIdentity) {
    let mut member = EngineMember {
        identity_record_id: String::new(),
        identity_seq: seq,
        ..member_of(next, true)
    };
    let record = next.sign_rotated_identity_record(
        "2026-07-26T00:00:00.000Z",
        None,
        at,
        previous.attest_successor(&next.fingerprints().identity, at),
        devices(seq, member.device_keys.clone()),
    );
    // ⓘ Derived from the record just signed — a rotated record is not one `reading_of` can rebuild,
    // so this is the one place a test asks the verifier directly.
    member.identity_record_id = verified_record_id(&record).unwrap();
    (
        member,
        EngineResolvedIdentity {
            record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
    )
}

/// The fingerprint of an engine's own identity signing key — what an invite it issued would name.
fn signing_fp_of(e: &Engine) -> String {
    signing_fingerprint(&to_array::<32>(&e.signing_public(), "32 bytes").unwrap())
}

/// The issuer keys `accept_epoch` would derive from this epoch and these resolved records.
///
/// ⚠ It walks the same two steps the acceptance does — verify the records, then ask coverage whether
/// each is the one this epoch cites — because the function under test **is** the join of them, and
/// asserting it against anything shorter would be asserting it against a different question.
fn issuer_keys_for(
    bundle: &EngineBundle,
    resolved: &[EngineResolvedIdentity],
) -> Vec<(String, Vec<String>)> {
    let evidence = verify_readings(resolved, bundle.created_at, &BTreeMap::new()).unwrap();
    let live: Vec<Vec<&str>> = evidence
        .readings
        .values()
        .map(|r| r.live.iter().map(String::as_str).collect())
        .collect();
    let view: BTreeMap<&str, ResolvedIdentity> = evidence
        .readings
        .values()
        .zip(&live)
        .map(|(r, keys)| {
            (
                r.did.as_str(),
                ResolvedIdentity::Seen {
                    identity_record_id: &r.record_id,
                    identity_seq: r.seq,
                    live_key_ids: keys,
                    signing_public: &r.signing,
                },
            )
        })
        .collect();
    let verified = check_coverage(bundle, &entries_of(bundle), &view, &BTreeMap::new()).unwrap();
    issuer_signing_fps(&confirmed_signing_keys(&evidence.readings, &verified))
}

#[test]
fn an_issuer_key_is_the_engines_own_finding_and_survives_a_device_change() {
    // ⚡⚡ **The value an invite is checked against, and where it comes from.** A capability names the
    // signing key that issued it; what that is compared against is derived here from a record the
    // engine verified and coverage confirmed. ⛔ A host able to state it is a host able to state the
    // fingerprint of a key it holds, with every other check still passing.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bundle = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];

    // ⓘ Each member's own keys, and nothing anybody handed in. ⚡ The identity fingerprint is first
    // and the member's live device keys follow — see `wisy_protocol::delegation::acting_keys`, which
    // keeps the identity outside the ordering because it is not a device and never expires.
    let found = issuer_keys_for(&bundle, &readings);
    assert_eq!(
        found.iter().map(|(did, _)| did.clone()).collect::<Vec<_>>(),
        vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
    );
    assert_eq!(found[0].1[0], signing_fp_of(&alice));
    assert_eq!(found[1].1[0], signing_fp_of(&bob));
    // ⚡⚡ **And Bob's own device is in his set**, which is the whole of delegated admission: an
    // invitation his second browser signed is checked against this list and stands.
    assert_eq!(
        found[1].1.len(),
        2,
        "the identity key and one live device key"
    );

    // ⚡ **Bob adds a device.** A different identity record — different id, different `identitySeq` —
    // and the *same* key, so an invitation he wrote before the phone existed is still his. That is the
    // whole of why the capability names a fingerprint rather than a record id.
    let bob_phone = bob.mint_device_key("phone", NOW).unwrap();
    let grown = cited(
        &bob,
        EngineMember {
            identity_seq: 2,
            device_keys: vec![bm.device_keys[0].clone(), bob_phone.key.clone()],
            ..bm.clone()
        },
    );
    assert_ne!(grown.identity_record_id, bm.identity_record_id);
    let after = provision_at(
        &mut alice,
        2,
        Some(&bundle),
        vec![am.clone(), grown.clone()],
    );
    let with_phone = vec![reading_of(&alice, &am), reading_of(&bob, &grown)];
    let grown_keys = issuer_keys_for(&after, &with_phone);
    assert_eq!(
        grown_keys[1].1[0],
        signing_fp_of(&bob),
        "a device change is not a rotation"
    );
    // ⓘ And the phone joined the set rather than replacing anything in it.
    assert_eq!(grown_keys[1].1.len(), 3);
}

#[test]
fn an_unconfirmed_record_contributes_no_issuer_key_at_all() {
    // ⚠⚠ **Refused rather than skipped, and this is the input that makes it so.** A member whose
    // resolved record is not the one this epoch cites comes back from coverage as `unverified` — an
    // exhibit answering a different question — so they contribute nothing here, and an invite naming
    // them is `AdmissionIssuerIdentityUnresolved` rather than an invite checked against a key nobody
    // confirmed.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    // ⓘ Bob is cited at a record id that is not the one the reader resolves — same sequence, so this
    // is *a different record*, not a stale one.
    let miscited = EngineMember {
        identity_record_id: record_id_of(&alice, &am),
        ..bm.clone()
    };
    let bundle = provision(&mut alice, vec![am.clone(), miscited]);
    let keys = issuer_keys_for(&bundle, &[reading_of(&alice, &am), reading_of(&bob, &bm)]);

    assert_eq!(
        keys.iter().map(|(did, _)| did.clone()).collect::<Vec<_>>(),
        vec!["did:plc:alice".to_string()],
        "an unverified member is absent, not present with an unconfirmed key"
    );
    assert_eq!(keys[0].1[0], signing_fp_of(&alice));
}

#[test]
fn a_rotation_moves_the_issuer_key_and_a_retired_one_is_never_offered() {
    // ⛔ **The other half of the device case, and it must move.** A fingerprint that survived a real
    // re-keying would be the *any key ever held* reading — a stolen retired key issuing fresh
    // invitations for as long as a window stays open.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let bobs = reading_of(&bob, &bm);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    let mut alice2 = engine("did:plc:alice", 5);
    let (am2, alices) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
    let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm.clone()]);
    let keys = issuer_keys_for(&second, &[alices, bobs]);

    assert_eq!(keys[0].1[0], signing_fp_of(&alice2));
    assert!(
        !keys[0].1.contains(&signing_fp_of(&alice)),
        "the key she replaced authorises no new admission, and is in no part of the set"
    );
}

#[test]
fn a_rotation_the_reader_can_see_carries_the_member_across() {
    // ⚡ The positive control the refusal above needs. *Refuse a key that changed* is easy and
    // wrong — an identity that re-keys is the case the whole rotation proof exists for, and a fix
    // that broke it would be indistinguishable from this one on the attack test alone.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let genesis = accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();
    assert_eq!(
        genesis.first_contact,
        vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
    );

    let mut alice2 = engine("did:plc:alice", 5);
    let (am2, alices) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
    let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm]);
    let accepted = accept(&mut bob, &second, vec![alices, bobs]).unwrap();
    // ⚠ And nobody is first contact twice. A member the chain has established is established.
    assert!(accepted.first_contact.is_empty());
    assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 2);
}

#[test]
fn a_rotation_the_reader_was_away_for_needs_the_records_in_between() {
    // ⚡⚡ Two re-keyings while this reader was not looking. The newest record attests to the one
    // before it and knows nothing of the anchor, so *the handover happened* is a claim about a
    // sequence of records — and the caller hands over the sequence rather than being believed.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    let mut alice2 = engine("did:plc:alice", 5);
    let mut alice3 = engine("did:plc:alice", 6);
    let (_, second_identity) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
    let (am3, third_identity) = rotate(&alice2, &mut alice3, 3, "2026-07-27T00:00:00.000Z");
    let second = provision_at(&mut alice3, 2, Some(&first), vec![am3, bm]);

    // Handed only the newest record, the engine sees a stranger — and says so rather than
    // assuming the gap was innocent.
    assert_eq!(
        accept(
            &mut bob,
            &second,
            vec![third_identity.clone(), bobs.clone()]
        )
        .err(),
        Some(EngineError::Invalid(
            "the successor names a previous identity fingerprint that is not the one it continues"
        ))
    );

    // With the record in between, every link is checked and the walk arrives.
    let with_chain = EngineResolvedIdentity {
        chain: vec![second_identity.record],
        ..third_identity
    };
    let accepted = accept(&mut bob, &second, vec![with_chain, bobs]).unwrap();
    assert!(accepted.first_contact.is_empty());
}

#[test]
fn an_identity_record_older_than_the_one_established_is_refused() {
    // ⚠ A rollback needs no forgery at all: Alice's own earlier record is genuine, signed by her,
    // and lists a device she has since replaced. What makes it inadmissible is only that this
    // chain has already moved past it.
    //
    // ⚡⚡ **And the rule that says so is the chain's floor, not the identity anchor.** The floor is
    // what *this chain* cited and every reader of it agrees on; the anchor is what *this reader*
    // fetched, in every channel at once. Reading the private one as a freshness bar would refuse
    // the next channel's genesis for citing an older record of the same person, which D43 permits
    // and an honest history is made of.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let at_four = EngineMember {
        identity_seq: 4,
        ..member_of(&mut alice, true)
    };
    let am = cited(&alice, at_four);
    let bm = member_of(&mut bob, false);
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    let older = cited(
        &alice,
        EngineMember {
            identity_seq: 2,
            ..am
        },
    );
    let second = provision_at(&mut alice, 2, Some(&first), vec![older.clone(), bm]);
    assert_eq!(
        accept(&mut bob, &second, vec![reading_of(&alice, &older), bobs]).err(),
        Some(EngineError::Invalid(
            "it cites an identity record older than one the chain already cited"
        ))
    );
}

#[test]
fn a_restart_does_not_reopen_the_identity_a_chain_established() {
    // ⚠⚠ Otherwise the answer to the anchor is *wait*: a checkpoint that carried the chain
    // position and forgot whose keys the chain had established would come back treating every
    // member as first contact, and a compromised repository would only have to outlast a restart.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

    let mut next_session = engine("did:plc:bob", 2);
    next_session.import_channel_checkpoint(&sealed).unwrap();

    let mut forger = engine("did:plc:alice", 9);
    let mut forged = EngineMember {
        identity_record_id: String::new(),
        identity_seq: 2,
        ..member_of(&mut forger, true)
    };
    forged.identity_record_id = record_id_of(&forger, &forged);
    let forged_reading = reading_of(&forger, &forged);
    let second = provision_at(&mut forger, 2, Some(&first), vec![forged, bm]);
    assert_eq!(
        accept(&mut next_session, &second, vec![forged_reading, bobs]).err(),
        Some(EngineError::Invalid(
            "this record is a different identity, and claims no handover from the one it continues"
        ))
    );
}

#[test]
fn an_identity_this_engine_anchored_holds_in_every_channel() {
    // ⚡⚡ **A person is not a person once per place.** Bob establishes Alice in Alice's channel.
    // Mallory — who can write into Alice's repository, which is the whole premise — founds a
    // channel of her own, names Alice a member with a forged identity, and adds Bob so he walks
    // it. With the anchor kept per channel, that second place is a **first contact**: the same
    // reader, the same DID, the same session, and the forgery is adopted anyway.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let bobs = reading_of(&bob, &bm);
    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(&mut bob, &real, vec![reading_of(&alice, &am), bobs.clone()]).unwrap();

    let mut forger = engine("did:plc:alice", 9);
    let mut forged = EngineMember {
        identity_record_id: String::new(),
        identity_seq: 2,
        ..member_of(&mut forger, true)
    };
    forged.identity_record_id = record_id_of(&forger, &forged);
    let forged_reading = reading_of(&forger, &forged);
    let hers = mallory
        .provision_epoch(EngineProvisionParams {
            channel: founded("did:plc:mallory", "hers"),
            epoch_id: "hers_epoch_1".into(),

            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_branch_id: None,
            created_at: NOW,
            policy: default_policy(),
            members: vec![mm.clone(), forged, bm],
            admissions: vec![],
            renewals: vec![],
        })
        .unwrap();
    assert_eq!(
        bob.accept_epoch(EngineAcceptParams {
            next: hers,
            founded_by: "did:plc:mallory".into(),
            resolved: vec![reading_of(&mallory, &mm), forged_reading, bobs],
            exclusion: EngineExclusion::nobody(),
        })
        .err(),
        Some(EngineError::Invalid(
            "this record is a different identity, and claims no handover from the one it continues"
        ))
    );
}

/// A genesis in a channel somebody else founded.
fn accept_elsewhere(
    reader: &mut Engine,
    founder: &str,
    bundle: &EngineBundle,
    resolved: Vec<EngineResolvedIdentity>,
) -> Result<EngineAcceptedEpoch> {
    reader.accept_epoch(EngineAcceptParams {
        next: bundle.clone(),
        founded_by: founder.into(),
        resolved,
        exclusion: EngineExclusion::nobody(),
    })
}

#[test]
fn an_identity_established_in_one_channel_is_not_met_again_in_the_next() {
    // ⚡ The positive control the refusal above needs. *Refuse a DID that turns up somewhere else*
    // is easy and wrong: the ordinary case is meeting the same people in the next channel, and it
    // must arrive as somebody already known rather than as a second first contact.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let (alices, bobs) = (reading_of(&alice, &am), reading_of(&bob, &bm));
    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(&mut bob, &real, vec![alices.clone(), bobs.clone()]).unwrap();

    let hers = provision_naming(
        &mut mallory,
        founded("did:plc:mallory", "hers"),
        1,
        None,
        None,
        vec![mm.clone(), am, bm],
    );
    let accepted = accept_elsewhere(
        &mut bob,
        "did:plc:mallory",
        &hers,
        vec![reading_of(&mallory, &mm), alices, bobs],
    )
    .unwrap();
    assert_eq!(accepted.first_contact, vec!["did:plc:mallory".to_string()]);
}

#[test]
fn a_record_of_an_identity_this_did_has_retired_is_still_recognised() {
    // ⚡⚡ **The other half of holding the identity globally, and the half that is liveness.** Bob
    // follows Alice through a re-keying in her channel; every chain older than that rotation cites
    // her *previous* record, and walking one from its genesis is the ordinary way to join. An
    // anchor that kept only the current link would call each of those records a stranger and make
    // every such channel unreachable for ever. ⇒ an identity this engine watched retire is one it
    // knows the owner of — and never the one a successor may be continued from.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    let mut alice2 = engine("did:plc:alice", 5);
    let (am2, alices2) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
    let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm.clone()]);
    accept(&mut bob, &second, vec![alices2, bobs.clone()]).unwrap();

    // An older channel, minted before the rotation, citing the record Alice has since replaced.
    let older = provision_naming(
        &mut mallory,
        founded("did:plc:mallory", "hers"),
        1,
        None,
        None,
        vec![mm.clone(), am.clone(), bm],
    );
    let accepted = accept_elsewhere(
        &mut bob,
        "did:plc:mallory",
        &older,
        vec![reading_of(&mallory, &mm), reading_of(&alice, &am), bobs],
    )
    .unwrap();
    assert_eq!(accepted.first_contact, vec!["did:plc:mallory".to_string()]);
}

#[test]
fn a_retired_signing_key_no_longer_advances_a_chain_the_rotation_never_reached() {
    // ⚡⚡ **[[Q21]], closed — and this test used to assert the fault it closes.** An identity this
    // engine watched retire is one whose *records* it must keep reading, because every chain older
    // than the rotation cites one; but nothing distinguished reading an old record from
    // **authorising a new transition with the key that signed it**, so the retired key minted the
    // next epoch of a channel whose D43 floor never reached the rotation and every check passed. A
    // rotation is very often *because* the old key leaked.
    //
    // ⚡⚡ **What was missing was a distinction, not a rule**, and the branch model supplies it: a
    // record built on the record this engine is currently working from is a **canonical advance**,
    // and an advance is by construction not history being walked. ⇒ refuse a replaced identity on
    // an advance; keep reading its records everywhere else, which is exactly what [[D56.2]] bought.
    // ⓘ No authority is involved, and no counterparty: the answer is a fact this engine already
    // held, which is what made the fault so sharp when it was one.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    // Alice re-keys, and Bob is there for it.
    let mut alice2 = engine("did:plc:alice", 5);
    let (am2, alices2) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
    let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm.clone()]);
    accept(&mut bob, &second, vec![alices2, bobs.clone()]).unwrap();

    // Another channel, whose chain has only ever cited Alice at sequence 1.
    let stale = provision_naming(
        &mut mallory,
        founded("did:plc:mallory", "hers"),
        1,
        None,
        None,
        vec![mm.clone(), am.clone(), bm.clone()],
    );
    accept_elsewhere(
        &mut bob,
        "did:plc:mallory",
        &stale,
        vec![
            reading_of(&mallory, &mm),
            reading_of(&alice, &am),
            bobs.clone(),
        ],
    )
    .unwrap();

    // ⚠ And the key Alice retired tries to mint that channel's next epoch, for a set it chooses.
    let stolen = provision_naming(
        &mut alice,
        founded("did:plc:mallory", "hers"),
        2,
        Some(&stale),
        Some(bid(&stale)),
        vec![mm.clone(), am.clone(), bm],
    );
    let refused = bob
        .accept_epoch(EngineAcceptParams {
            next: stolen,
            founded_by: "did:plc:mallory".into(),
            resolved: vec![reading_of(&mallory, &mm), reading_of(&alice, &am), bobs],
            exclusion: EngineExclusion::nobody(),
        })
        .err();
    assert_eq!(
        refused,
        Some(EngineError::Invalid(
            "this epoch is signed by an identity this engine has watched its owner replace, and it advances the chain"
        ))
    );

    // ⚡⚡ The fact that refused it, and the engine was already holding it: this DID's current
    // identity is the one that replaced the minter's, and the minter's is on the retired list.
    let anchor = &bob.identities["did:plc:alice"];
    assert_eq!(anchor.head.identity_seq, 2);
    assert_eq!(anchor.retired, vec![alice.fingerprints().identity]);

    // ⚠⚠ **And the channel is unharmed, which is the half that makes this liveness rather than a
    // ban.** Mallory's genesis was minted under the retired identity too, and it is still read: the
    // record already accepted is still there, still held, still the record the chain stands on.
    let head = bob
        .channel_head(&founded("did:plc:mallory", "hers"))
        .unwrap();
    assert_eq!(head.branch_id, bid(&stale));
    assert!(bob
        .holds_epoch(&founded("did:plc:mallory", "hers"), "chan_epoch_1")
        .unwrap());
}

#[test]
fn a_checkpoint_that_disagrees_about_who_a_member_is_refuses_the_import() {
    // ⚠⚠ Two states this identity sealed itself, and they cannot both be right. An identity chain
    // is append-only, so one history is a prefix of the other or somebody's first contact was a
    // forgery — and *arrived second* is not a reason to believe either.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let bobs = reading_of(&bob, &bm);
    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(&mut bob, &real, vec![reading_of(&alice, &am), bobs.clone()]).unwrap();
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

    // A second session of the same identity, which met Alice in Mallory's channel first — and was
    // served a forgery there, where nothing it held could yet contradict it.
    let mut other_session = engine("did:plc:bob", 2);
    let mut forger = engine("did:plc:alice", 7);
    let mut forged = EngineMember {
        identity_record_id: String::new(),
        ..member_of(&mut forger, false)
    };
    forged.identity_record_id = record_id_of(&forger, &forged);
    let hers = provision_naming(
        &mut mallory,
        founded("did:plc:mallory", "hers"),
        1,
        None,
        None,
        vec![mm.clone(), forged.clone(), bm],
    );
    accept_elsewhere(
        &mut other_session,
        "did:plc:mallory",
        &hers,
        vec![
            reading_of(&mallory, &mm),
            reading_of(&forger, &forged),
            bobs,
        ],
    )
    .unwrap();
    assert_eq!(
        other_session.import_channel_checkpoint(&sealed).err(),
        Some(EngineError::Invalid(
            "a checkpoint and this session disagree about which identities a member's DID has been"
        ))
    );
    // ⚠ And the refusal leaves the session as it was rather than half-loaded.
    assert!(other_session.channel_head(&chan()).is_none());
}

#[test]
fn a_second_identity_record_at_one_sequence_is_refused() {
    // ⚠⚠ **One sequence, one record.** The anchor asked only *is this the same identity*, so
    // Alice's own key could sign two different device lists and number them both `1`: the floor
    // bars a *lower* sequence and has nothing to say about a second record at the same one. The
    // second list adds a device — and every reader that saw the other one wraps to a different
    // set, which is a split the chain cannot see.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(
        &mut bob,
        &first,
        vec![reading_of(&alice, &am), bobs.clone()],
    )
    .unwrap();

    let extra = alice.mint_device_key("dev2", NOW).unwrap();
    let mut equivocal = EngineMember {
        identity_record_id: String::new(),
        device_keys: vec![am.device_keys[0].clone(), extra.key.clone()],
        ..am
    };
    equivocal.identity_record_id = record_id_of(&alice, &equivocal);
    let second = provision_at(&mut alice, 2, Some(&first), vec![equivocal.clone(), bm]);
    assert_eq!(
        accept(
            &mut bob,
            &second,
            vec![reading_of(&alice, &equivocal), bobs]
        )
        .err(),
        Some(EngineError::Invalid(
            "this is a second identity record at a sequence this identity already used"
        ))
    );
}

#[test]
fn a_record_the_epoch_does_not_cite_establishes_nothing() {
    // ⚡⚡ **Coverage's verdict and the anchor's were two different answers to one question.** The
    // epoch cites Alice's real record; the reader is served a forgery at another address.
    // Coverage says so honestly — a record at a different CID answered a different question, so
    // Alice comes back `unverified` — and the forgery was adopted as who Alice is anyway. ⇒ the
    // real Alice is then locked out of her own DID for as long as this engine lives, which is the
    // denial an unchecked exhibit buys without ever passing a check.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 3);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let cm = member_of(&mut carol, false);
    let (alices, bobs) = (reading_of(&alice, &am), reading_of(&bob, &bm));
    let first = provision(&mut alice, vec![am.clone(), bm.clone(), cm.clone()]);

    let mut forger = engine("did:plc:carol", 9);
    let mut forged = EngineMember {
        identity_record_id: String::new(),
        ..member_of(&mut forger, false)
    };
    forged.identity_record_id = record_id_of(&forger, &forged);
    let accepted = accept(
        &mut bob,
        &first,
        vec![alices.clone(), bobs.clone(), reading_of(&forger, &forged)],
    )
    .unwrap();
    assert_eq!(accepted.unverified, vec!["did:plc:carol".to_string()]);
    assert_eq!(
        accepted.first_contact,
        vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
    );

    // And Carol's real record, cited and resolved, is still the first thing established about her.
    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm, cm.clone()]);
    let accepted = accept(
        &mut bob,
        &second,
        vec![alices, bobs, reading_of(&carol, &cm)],
    )
    .unwrap();
    assert_eq!(accepted.first_contact, vec!["did:plc:carol".to_string()]);
}

#[test]
fn a_record_about_somebody_the_epoch_does_not_name_establishes_nothing() {
    // ⓘ The same rule from the cheapest direction: an exhibit for a question nobody asked. The
    // epoch says nothing about Mallory, so nothing about her was checked against anything — and
    // she was being anchored, and reported as somebody this acceptance met.
    let (_, mut bob, bundle, mut readings) = genesis();
    let mut mallory = engine("did:plc:mallory", 9);
    let mm = member_of(&mut mallory, true);
    readings.push(reading_of(&mallory, &mm));
    let accepted = accept(&mut bob, &bundle, readings).unwrap();
    assert_eq!(
        accepted.first_contact,
        vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
    );
}

#[test]
fn the_minters_key_is_read_off_the_record_this_epoch_cites() {
    // ⚡⚡ **The join is only worth the record it is made against.** The epoch names Alice as its
    // minter and cites her real record; it is signed with a forged key, and the reader is served
    // the forgery at an address of its own. Coverage answers *nobody checked the record this
    // epoch cites* — and the minter join was made against the record nobody checked, so the
    // epoch is accepted in Alice's name on the strength of an exhibit the same acceptance had
    // just declined to credit.
    let mut forger = engine("did:plc:alice", 9);
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let bobs = reading_of(&bob, &bm);
    let base = member_of(&mut forger, true);
    // ⓘ The epoch cites a record that is genuinely not the one handed over: a second revision of the
    // same identity, whose id is a different value because its contents are.
    let elsewhere = EngineMember {
        identity_seq: 9,
        ..base.clone()
    };
    let am = EngineMember {
        identity_record_id: record_id_of(&forger, &elsewhere),
        ..base
    };
    let forged_reading = reading_of(&forger, &am);
    let bundle = provision(&mut forger, vec![am, bm]);
    assert_eq!(
            accept(&mut bob, &bundle, vec![forged_reading, bobs]).err(),
            Some(EngineError::Invalid(
                "the record resolved for the minter is not the one this epoch cites, so who signed it is unestablished"
            ))
        );
}

#[test]
fn one_identity_record_resolved_twice_is_one_record() {
    // ⛔ **Attack test 5, and the mirror of what the same fault did to bundles.** The equal-sequence
    // rule compared the *address* a record was fetched at, so one signed identity record served twice
    // read as **an equivocation its author never committed** — an accusation manufactured by whoever
    // stored the bytes, against somebody who signed once.
    //
    // ⇒ where the bundle path over-accepted (one record became two), this path over-refused. One
    // cause: the value being compared was chosen by the party serving it. ⓘ And the address is now
    // off the boundary altogether, so the mirror below is byte-identical to the original — which is
    // the point: a second copy of one signed record has nothing left to differ in.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let bobs = reading_of(&bob, &bm);
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let alices = reading_of(&alice, &am);
    accept(&mut bob, &first, vec![alices.clone(), bobs.clone()]).unwrap();

    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
    let accepted = accept(&mut bob, &second, vec![alices, bobs]).unwrap();

    // ⇒ Nothing is refused, and — the half that matters — alice is still **confirmed**, so the
    // devices this epoch wrapped for her are credited rather than left unattributable.
    assert!(accepted.unverified.is_empty());
    assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 2);
}
