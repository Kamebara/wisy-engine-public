use super::*;

// --- acceptance state across a restart ----------------------------------

#[test]
fn acceptance_state_survives_a_restart_through_a_sealed_checkpoint() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let second = provision_at(&mut alice, 2, Some(&first), vec![am.clone(), bm.clone()]);
    accept(&mut bob, &first, readings.clone()).unwrap();
    accept(&mut bob, &second, readings.clone()).unwrap();
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

    // A fresh engine from the same DNA loads the checkpoint and continues from the head — no
    // re-walk, and the third epoch needs no account of the first two.
    let mut next_session = engine("did:plc:bob", 2);
    let head = next_session.import_channel_checkpoint(&sealed).unwrap();
    assert_eq!(head.epoch_number, 2);
    assert_eq!(head.branch_id, bid(&second));
    assert_eq!(head.channel, chan());

    let third = provision_at(&mut alice, 3, Some(&second), vec![am, bm]);
    let accepted = accept(&mut next_session, &third, readings).unwrap();
    assert_eq!(accepted.epoch_id, "chan_epoch_3");
    assert_eq!(next_session.channel_head(&chan()).unwrap().epoch_number, 3);

    // And an import cannot roll a live chain back: the engine that accepted past the checkpoint
    // refuses to forget that it did.
    assert_eq!(
        next_session.import_channel_checkpoint(&sealed).err(),
        Some(EngineError::Invalid(
            "acceptance state for this channel is already held"
        ))
    );
}

#[test]
fn a_checkpoint_is_the_identitys_own() {
    let (_alice, mut bob, bundle, readings) = genesis();
    accept(&mut bob, &bundle, readings).unwrap();
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

    // Another identity cannot load it, and an altered byte fails closed — the same refusal for
    // both, on purpose.
    let mut mallory = engine("did:plc:mallory", 9);
    assert_eq!(
        mallory.import_channel_checkpoint(&sealed).err(),
        Some(EngineError::Crypto("decryption failed"))
    );

    let mut torn = sealed.clone();
    let mut raw = b64_decode(&torn.ciphertext).unwrap();
    raw[0] ^= 0x01;
    torn.ciphertext = b64(&raw);
    let mut next_session = engine("did:plc:bob", 2);
    assert_eq!(
        next_session.import_channel_checkpoint(&torn).err(),
        Some(EngineError::Crypto("decryption failed"))
    );

    // And exporting a channel this engine never accepted is refused rather than invented.
    assert_eq!(
        bob.export_channel_checkpoint(&founded("did:plc:alice", "not-a-chan"))
            .err(),
        Some(EngineError::Invalid(
            "no acceptance state is held for this channel"
        ))
    );
}

#[test]
fn a_stranger_cannot_take_the_slot_of_an_epoch_in_somebody_elses_channel() {
    // ⚡⚡ The denial that keying on `epochId` alone invites. An epoch id is a string its minter
    // chooses and nothing makes it unique, so Mallory mints a channel of her own, names its
    // genesis with the id of an epoch in Bob's REAL channel, and adds Bob — she can, his device
    // key is published. Bob walks her chain and holds her root. Under a map keyed on the id alone
    // the one-key rule then refuses his real channel's root **for ever**, for the price of one
    // record. ⇒ the slot is the pair, and the two roots never meet.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];

    let hers = mallory
        .provision_epoch(EngineProvisionParams {
            channel: founded("did:plc:mallory", "hers"),
            epoch_id: "chan_epoch_1".into(), // ⚠ Bob's real channel's epoch id, chosen freely.

            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_branch_id: None,
            previous_protocol_version: None,
            created_at: NOW,
            policy: default_policy(),
            members: vec![mm.clone(), bm.clone()],
            admissions: vec![],
            renewals: vec![],
        })
        .unwrap();
    let her_readings = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
    assert!(
        bob.accept_epoch(EngineAcceptParams {
            next: hers,
            founded_by: "did:plc:mallory".into(),
            resolved: her_readings,
        })
        .unwrap()
        .held
    );

    // Bob's real channel is untouched, and both roots are held side by side.
    assert!(accept(&mut bob, &real, readings.clone()).unwrap().held);
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(bob
        .holds_epoch(&founded("did:plc:mallory", "hers"), "chan_epoch_1")
        .unwrap());
    sending(&mut alice, &real, &readings);
    let msg = alice
        .seal_message(
            &chan(),
            &device_of(&real, "did:plc:alice"),
            b"still reachable",
        )
        .unwrap();
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still reachable");
    // ⓘ And the key is found by the pair, not by the name: the other channel's root does not open
    // this message, and asking under the wrong channel is *not held* rather than a wrong answer.
    assert!(bob
        .open_message(&founded("did:plc:mallory", "hers"), &msg)
        .is_err());
}

#[test]
fn minting_a_second_channel_is_not_blocked_by_an_epoch_id_already_in_use() {
    // ⓘ The same collision from the minter's side: before the slot was a pair, an honest second
    // channel that happened to name its genesis the same way could not be minted at all.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    provision(&mut alice, vec![am.clone(), bm.clone()]);

    let elsewhere = alice
        .provision_epoch(EngineProvisionParams {
            channel: founded("did:plc:alice", "other"),
            epoch_id: "chan_epoch_1".into(),

            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_branch_id: None,
            previous_protocol_version: None,
            created_at: NOW,
            policy: default_policy(),
            members: vec![am, bm],
            admissions: vec![],
            renewals: vec![],
        })
        .unwrap();
    assert_eq!(elsewhere.channel_id, "other");
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(alice
        .holds_epoch(&founded("did:plc:alice", "other"), "chan_epoch_1")
        .unwrap());
}

#[test]
fn a_member_with_no_live_device_key_is_stated_rather_than_skipped() {
    // ⚡⚡ The difference D35 rests on. Bob published a key that expired before this epoch: he is
    // not wrapped for, and the epoch *says so* under its own signature. A minter that quietly
    // omitted him would be indistinguishable from one that never read his record.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let stale = bob
        .mint_device_key("old", NOW - 60 * 24 * 60 * 60 * 1000)
        .unwrap();

    let members = vec![
        member_of(&mut alice, true),
        cited(
            &bob,
            EngineMember {
                did: bob.did().to_string(),
                is_operator: false,
                identity_record_id: String::new(),
                identity_seq: 1,
                device_keys: vec![stale.key.clone()],
            },
        ),
    ];
    let bundle = provision(&mut alice, members);

    assert_eq!(bundle.device_wraps.len(), 1);
    assert_eq!(bundle.not_wrapped.len(), 1);
    assert_eq!(bundle.not_wrapped[0].did, "did:plc:bob");
    assert_eq!(bundle.member_set.len(), 2);
    verify_epoch_bundle(&bundle).unwrap();
    assert!(bob.open_epoch("did:plc:alice", &bundle).unwrap().is_none());
}

#[test]
fn an_epoch_its_minter_is_not_a_member_of_is_refused() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let members = vec![member_of(&mut bob, false)];
    assert_eq!(
        alice
            .provision_epoch(EngineProvisionParams {
                channel: chan(),
                epoch_id: "chan_epoch_1".into(),

                epoch_number: 1,
                previous_epoch_id: None,
                previous_member_set_hash: None,
                previous_branch_id: None,
                previous_protocol_version: None,
                created_at: NOW,
                policy: default_policy(),
                members,
                admissions: vec![],
                renewals: vec![],
            })
            .err(),
        Some(EngineError::Invalid(
            "an epoch's minter must be one of its members"
        ))
    );
}

#[test]
fn a_device_key_reloaded_from_its_stored_seed_opens_the_same_wrap() {
    // ⚡ The lifecycle D45 describes, end to end: the host keeps one value, hands it back next
    // session, and the same wraps open. Nothing else about the device is persisted.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mint = bob.mint_device_key("phone", NOW).unwrap();
    let members = vec![
        member_of(&mut alice, true),
        cited(
            &bob,
            EngineMember {
                did: bob.did().to_string(),
                is_operator: false,
                identity_record_id: String::new(),
                identity_seq: 1,
                device_keys: vec![mint.key.clone()],
            },
        ),
    ];
    let bundle = provision(&mut alice, members);

    let mut next_session = engine("did:plc:bob", 2);
    assert!(!next_session.holds_device_key(&mint.key.key_id));
    next_session
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    let key = next_session.open_epoch("did:plc:alice", &bundle).unwrap();
    assert!(key.is_some());

    // And forgetting the device key is what makes the epoch unreachable again.
    next_session.forget_device_key(&mint.key.key_id);
    let third = engine("did:plc:bob", 2);
    assert!(third
        .open_epoch("did:plc:alice", &bundle)
        .unwrap()
        .is_none());
}

#[test]
fn a_checkpoint_import_that_fails_late_installs_nothing() {
    // ⚠⚠ **Same fault, second door.** The import takes the head's root up before the catalog it
    // carries is adopted, so an import refused by the catalog left the root behind — and the doc four
    // lines above the call promises *nothing is installed unless the whole import succeeds*.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mint = bob.mint_device_key("phone", NOW).unwrap();
    let am = member_of(&mut alice, true);
    let bm = cited(
        &bob,
        EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        },
    );
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am, bm]);
    accept(&mut bob, &bundle, readings).unwrap();
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

    let mut next_session = engine("did:plc:bob", 2);
    next_session
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    let contradicted = (
        "did:plc:alice".to_string(),
        device_of(&bundle, "did:plc:alice"),
    );
    next_session.devices.insert(contradicted.clone(), [7u8; 32]);

    assert_eq!(
        next_session.import_channel_checkpoint(&sealed).err(),
        Some(EngineError::Invalid(
            "two different device verify keys are claimed under one key id"
        ))
    );
    assert!(
        !next_session.holds_epoch(&chan(), "chan_epoch_1").unwrap(),
        "no root is held"
    );
    assert!(next_session.channel_head(&chan()).is_none());
    assert!(next_session.identities.is_empty());

    // ⚡ And the retry is the point: a refusal that installed half of itself is one the caller can
    // never make good, because the second attempt is answered *this channel is already held*.
    next_session.devices.remove(&contradicted);
    let head = next_session.import_channel_checkpoint(&sealed).unwrap();
    assert_eq!(head.epoch_number, 1);
    assert!(next_session.holds_epoch(&chan(), "chan_epoch_1").unwrap());
}

#[test]
fn a_checkpoint_carries_retained_message_keys_and_they_still_open_their_messages() {
    // ⚠⚠ **The half of the checkpoint no test had ever written.** Every restart case up to here
    // exported a chain with an empty `skipped` map, so the retained-key branch of the checkpoint
    // codec was serialized but never read back — and a retained key is the one secret in there that
    // is *per message*. Reading it is also the only path that borrows the plaintext rather than
    // copying it, which is a claim that has to be exercised rather than asserted in a comment.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    // ⓘ Bob's seed is kept: a restart without it restores the acceptance and not the access
    // (D48.2), and this test is about what the restart carries through the codec.
    let am = member_of(&mut alice, true);
    let mint = bob.mint_device_key("dev", NOW).unwrap();
    let bm = cited(
        &bob,
        EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        },
    );
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am, bm]);
    accept(&mut bob, &bundle, readings.clone()).unwrap();
    sending(&mut alice, &bundle, &readings);
    let dev = device_of(&bundle, "did:plc:alice");

    let sealed_messages: Vec<_> = (0..3)
        .map(|i| {
            alice
                .seal_message(&chan(), &dev, format!("m{i}").as_bytes())
                .unwrap()
        })
        .collect();

    // Bob hears the last one first, so the two below it are retained rather than lost.
    assert_eq!(
        bob.open_message(&chan(), &sealed_messages[2]).unwrap(),
        b"m2"
    );
    let retained = bob.channels[&chan()].chains.skipped_keys();
    assert_eq!(retained, 2, "positions 0 and 1 are held");

    let checkpoint = bob.export_channel_checkpoint(&chan()).unwrap();
    let mut next_session = engine("did:plc:bob", 2);
    next_session
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    next_session.import_channel_checkpoint(&checkpoint).unwrap();
    assert_eq!(
        next_session.channels[&chan()].chains.skipped_keys(),
        retained,
        "a restart neither drops nor invents a retained key"
    );

    // ⇒ And they are the *same* keys: the messages that were behind open, and the position the
    // restored chain already consumed is still spent.
    assert_eq!(
        next_session
            .open_message(&chan(), &sealed_messages[0])
            .unwrap(),
        b"m0"
    );
    assert_eq!(
        next_session
            .open_message(&chan(), &sealed_messages[1])
            .unwrap(),
        b"m1"
    );
    assert_eq!(
        next_session
            .open_message(&chan(), &sealed_messages[2])
            .unwrap_err(),
        EngineError::Invalid("this position has already been consumed")
    );
    assert_eq!(next_session.channels[&chan()].chains.skipped_keys(), 0);
}

#[test]
fn a_checkpoint_over_a_chain_ceiling_is_refused_whole_and_installs_nothing() {
    // ⚡⚡ **The ceiling a set arriving *whole* used to walk round.** `recv_prepare` refuses the 2049th
    // chain; a checkpoint put them all in at once and was asked nothing — so the bound was a property
    // of *how* the state arrived rather than of the state. ⓘ The seal means a stranger cannot write
    // this blob, so what the guard actually buys is that a build which **lowers** a ceiling cannot be
    // walked back over it by its own older checkpoint. That case cannot be built through this build's
    // API at all, which is why the chains are forced in — see `Chains::force_recv_chains`.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am, bm]);
    accept(&mut bob, &first, readings).unwrap();

    // The honest checkpoint, kept for the retry below.
    let honest = bob.export_channel_checkpoint(&chan()).unwrap();
    bob.channels
        .get_mut(&chan())
        .unwrap()
        .chains
        .force_recv_chains(crate::chains::MAX_RECV_CHAINS + 1);
    let overfull = bob.export_channel_checkpoint(&chan()).unwrap();

    let mut restarted = engine("did:plc:bob", 2);
    assert_eq!(
        restarted.import_channel_checkpoint(&overfull).err(),
        Some(EngineError::ResourceLimit(
            "this channel is holding as many receive chains as it will hold"
        ))
    );
    // ⛔ And **nothing** was installed. A refusal that had already written half the address book, or
    // taken up a root for a channel it then had no state for, is a refusal in name only.
    assert!(restarted.channel_head(&chan()).is_none());
    assert!(restarted.channels.is_empty());
    assert!(restarted.devices.is_empty());
    assert!(restarted.identities.is_empty());
    assert!(restarted.epoch_keys.is_empty());

    // ⇒ And the same engine takes the honest checkpoint immediately afterwards, which is what makes
    // the refusal a refusal rather than a poisoning.
    let head = restarted.import_channel_checkpoint(&honest).unwrap();
    assert_eq!(head.branch_id, bid(&first));
    assert!(!restarted.identities.is_empty());
}

#[test]
fn a_checkpoint_naming_one_branch_id_twice_is_refused_rather_than_resolved() {
    // ⚠⚠ **`first-seen` one layer down, inside this engine's own storage.** The restored records
    // were collected into a map keyed by the record's name, so two entries under one name were
    // silently last-wins — and *which* of two records a restarted channel believed was decided by
    // their order in a `Vec`. ⓘ Any duplicate is refused, not only a contradicting one: the export
    // walks a `BTreeMap`, so this engine cannot have written one, and a checkpoint it did not write
    // is not one to interpret.
    let mut alice = engine("did:plc:alice", 1);
    let members = vec![member_of(&mut alice, true)];
    let first = provision(&mut alice, members.clone());
    let readings = vec![reading_of(&alice, &members[0])];
    accept(&mut alice, &first, readings).unwrap();

    let sealed = alice.channels[&chan()].branches.sealed();
    assert_eq!(sealed.len(), 1);
    let twice = vec![sealed[0].clone(), sealed[0].clone()];
    assert_eq!(
        Branches::restore(
            "did:plc:alice",
            twice,
            Default::default(),
            Default::default()
        )
        .err(),
        Some(EngineError::Invalid(
            "this checkpoint carries two records of the channel under one branch id"
        ))
    );
    // ⇒ And the honest set still restores, so what was refused was the duplication and not the shape.
    Branches::restore(
        "did:plc:alice",
        sealed,
        Default::default(),
        Default::default(),
    )
    .expect("one record under one branch id");
}

#[test]
fn a_checkpoint_carries_no_storage_address_and_a_restart_names_records_the_same_way() {
    // ⛔ **Attack test 9.** A storage address is a fact about one fetch, so a checkpoint that stored
    // one was carrying a value chosen by whoever served the bytes **inside this engine's trusted
    // state**, and handing it to every later session. Worse, it made the state *depend* on where a
    // record had been read: two sessions of one identity that fetched the same record from two mirrors
    // sealed two different chains.
    //
    // ⇒ nothing about the fetch is sealed. The restored engine names every record by what its minter
    // signed, so a restart from a checkpoint written elsewhere agrees with a live session exactly.
    //
    // ⓘ The two readers below now differ in nothing at all, because an address cannot be handed to
    // `accept_epoch` — which is the same claim arrived at from the other side. What is still worth
    // asserting is the durable half: no field of that shape survives into the sealed state.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let am = member_of(&mut alice, true);
    let mint = bob.mint_device_key("dev", NOW).unwrap();
    let bm = cited(
        &bob,
        EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        },
    );
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am, bm]);

    // One reader fetches from the author's repository; the other from a mirror that answers with the
    // same bytes under names of its own — a difference that reaches this call in nothing.
    let mut mirrored = engine("did:plc:bob", 2);
    mirrored
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    for reader in [&mut bob, &mut mirrored] {
        accept(reader, &first, readings.clone()).unwrap();
    }

    // ⇒ The two sessions hold the same channel, and each one's checkpoint restores into a session
    // that had never heard of the mirror. ⓘ Compared through what they restore *to* rather than as
    // blobs: a seal carries a fresh nonce, so two ciphertexts differ for reasons that mean nothing.
    assert_eq!(
        bob.channel_head(&chan()).unwrap(),
        mirrored.channel_head(&chan()).unwrap(),
        "where a record was fetched is not part of what a reader knows"
    );
    let theirs = mirrored.export_channel_checkpoint(&chan()).unwrap();
    let mut restarted = engine("did:plc:bob", 2);
    let head = restarted.import_channel_checkpoint(&theirs).unwrap();
    assert_eq!(head, bob.channel_head(&chan()).unwrap());
    assert_eq!(head.branch_id, bid(&first));

    // ⚠ And the sealed state carries no field of that kind at all — asserted over the plaintext the
    // engine hands its own decoder, because a comparison of two ciphertexts proves only that they
    // agree with each other. ⓘ `channelId` is the deliberate exception and is not looked for here:
    // it is a protocol-level channel identifier that happens to be an rkey, not an address anybody
    // fetched an epoch record at.
    let restored = restarted.channels[&chan()].branches.sealed();
    let json = serde_json::to_string(&restored).unwrap();
    for field in [
        "\"cid\"",
        "\"rkey\"",
        "\"bundleRkey\"",
        "\"previousBundleCid\"",
    ] {
        assert!(
            !json.contains(field),
            "a storage address reached the durable state: {field}"
        );
    }
}
