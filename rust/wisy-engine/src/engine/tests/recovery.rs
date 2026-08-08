use super::*;

#[test]
fn a_restored_session_recovers_access_and_never_replays_it() {
    // ⚡⚡ A checkpoint carries what was ACCEPTED, and `held` is a fact about a key store. Replaying
    // the recorded `held: true` told a fresh session it had a root it did not have — and left it no
    // way to get one, though the wrap addressed to its own device was sitting inside the state it
    // had just loaded. ⇒ the answer is derived from the store every time, and the two events that
    // can change it both take the root up.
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
    assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
    sending(&mut alice, &first, &readings);
    let msg = alice
        .seal_message(&chan(), &device_of(&first, "did:plc:alice"), b"history")
        .unwrap();

    // Without the device key the acceptance restores and the access does not — and it says so.
    let mut keyless = engine("did:plc:bob", 2);
    keyless.import_channel_checkpoint(&sealed).unwrap();
    assert!(!keyless.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(keyless.open_message(&chan(), &msg).is_err());
    assert!(!accept(&mut keyless, &first, readings.clone()).unwrap().held);

    // ⓘ And in either order, a session with the key ends up able to read what it accepted: the
    // key arriving after the checkpoint...
    keyless
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    assert!(keyless.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert_eq!(keyless.open_message(&chan(), &msg).unwrap(), b"history");

    // ...and the checkpoint arriving after the key.
    let mut restored = engine("did:plc:bob", 2);
    restored
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    restored.import_channel_checkpoint(&sealed).unwrap();
    assert!(restored.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(accept(&mut restored, &first, readings).unwrap().held);
    assert_eq!(restored.open_message(&chan(), &msg).unwrap(), b"history");
}

#[test]
fn a_gate_of_one_channel_does_not_open_the_same_named_epoch_of_another() {
    // ⚡ The falsifier the head check alone cannot give: Bob has walked BOTH chains, so both
    // epochs are accepted heads under the same epoch id and the ordering rule passes for either.
    // What refuses is the wrap itself — the gate's HKDF context names the channel, and a channel is
    // the pair, so Mallory's envelope is not addressed to Alice's epoch at all.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let hers_id = founded("did:plc:mallory", "chan");

    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let hers = provision_naming(
        &mut mallory,
        hers_id.clone(),
        1,
        None,
        None,
        vec![mm.clone(), bm.clone()],
    );
    let mine_readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let her_readings = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
    accept(&mut bob, &real, mine_readings).unwrap();
    bob.accept_epoch(EngineAcceptParams {
        next: hers,
        founded_by: "did:plc:mallory".into(),
        resolved: her_readings,
    })
    .unwrap();

    let q = create_question_gate("favorite color?blue").unwrap();
    let env = mallory
        .wrap_epoch_for_gate(&hers_id, "chan_epoch_1", &q.gate_public)
        .unwrap();
    let mut carol = engine("did:plc:carol", 5);
    assert_eq!(
        carol
            .redeem_question_gate(
                &chan(),
                "chan_epoch_1",
                &env,
                &q.wrapped_private,
                "favorite color?blue"
            )
            .err(),
        Some(EngineError::Crypto("decryption failed"))
    );
}

#[test]
fn two_checkpoints_at_one_rkey_do_not_displace_each_other() {
    // ⓘ The last place the rkey stood alone. One reader, two channels of that name, two sealed
    // states — before the pair, the second import was refused as *already held* and a restart
    // recovered whichever had been written first.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let hers_id = founded("did:plc:mallory", "chan");

    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let hers_bundle = provision_naming(
        &mut mallory,
        hers_id.clone(),
        1,
        None,
        None,
        vec![mm.clone(), bm.clone()],
    );
    let mine_readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let her_readings = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
    accept(&mut bob, &real, mine_readings).unwrap();
    bob.accept_epoch(EngineAcceptParams {
        next: hers_bundle.clone(),
        founded_by: "did:plc:mallory".into(),
        resolved: her_readings,
    })
    .unwrap();

    let mine = bob.export_channel_checkpoint(&chan()).unwrap();
    let theirs = bob.export_channel_checkpoint(&hers_id).unwrap();
    let mut next_session = engine("did:plc:bob", 2);
    assert_eq!(
        next_session
            .import_channel_checkpoint(&mine)
            .unwrap()
            .channel,
        chan()
    );
    assert_eq!(
        next_session
            .import_channel_checkpoint(&theirs)
            .unwrap()
            .channel,
        hers_id
    );
    assert_eq!(
        next_session.channel_head(&chan()).unwrap().branch_id,
        bid(&real)
    );
    assert_eq!(
        next_session.channel_head(&hers_id).unwrap().branch_id,
        bid(&hers_bundle)
    );
}

/// A minter who addressed a member and wrote them a ciphertext that decrypts to nothing.
///
/// ⚡ Not tampering after the fact: the digests and the signature are recomputed over the bad wrap
/// with the minter's **own** signing key, so every check between the record and the unwrap passes.
/// That is the only shape this fault can take — a wrap edited under an unchanged signature is caught
/// by the bundle's own digest one gate earlier, and would prove nothing about the gate being tested.
fn with_a_broken_wrap(
    minter: &Engine,
    mut bundle: EngineBundle,
    mut pick: impl FnMut(&EngineWrappedKey) -> bool,
) -> EngineBundle {
    for w in bundle.device_wraps.iter_mut().filter(|w| pick(w)) {
        w.encrypted_key = vec![9u8; w.encrypted_key.len()];
    }
    resigned(minter, bundle)
}

/// A minter who addressed one device twice and sealed a **different** root into the second wrap.
///
/// ⚡ Both wraps decrypt perfectly, which is what separates this from [`with_a_broken_wrap`]: it is
/// the only shape in which *whichever wrap is read first wins* is a decision with a consequence, and
/// the reader that stops at the first has no way to notice it made one.
fn with_a_wrap_of_another_root(
    minter: &Engine,
    mut bundle: EngineBundle,
    key: &EngineDeviceKey,
) -> EngineBundle {
    let packages = to_device_packages(std::slice::from_ref(key)).unwrap();
    let p = &packages[0];
    let elsewhere = wrap_epoch_key_for_device(
        &generate_epoch_key().unwrap(),
        &p.ecdh_public,
        &p.mlkem_public,
        &DeviceWrapContext {
            epoch_key_commitment: &bundle.epoch_key_commitment,
            epoch_id: &bundle.epoch_id,
            key_id: &p.key_id,
            created_by: &bundle.created_by,
        },
    )
    .unwrap();
    let at = bundle
        .device_wraps
        .iter()
        .position(|w| w.key_id == key.key_id)
        .unwrap();
    let did = bundle.device_wraps[at].member_did.clone();
    bundle.device_wraps[at] = device_wrap(did, key.key_id.clone(), elsewhere);
    resigned(minter, bundle)
}

/// The bundle re-digested and re-signed by its own minter, so that every check between the record
/// and the unwrap passes and the test is about the gate it names.
fn resigned(minter: &Engine, mut bundle: EngineBundle) -> EngineBundle {
    let (wraps_digest, claims_digest) = digests(
        &bundle.device_wraps,
        &bundle.device_snapshot,
        &bundle.not_wrapped,
    )
    .unwrap();
    bundle.device_wraps_digest = wraps_digest;
    bundle.device_claims_digest = claims_digest;
    bundle.admissions_digest = wire::admissions_digest(&to_admissions(&bundle.admissions).unwrap());

    let policy = to_policy(&bundle.policy).unwrap();
    let signature = wire::sign_device_bundle(
        minter.identity.signing(),
        &DeviceBundleHeader {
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
        },
    )
    .to_vec();
    EngineBundle {
        signature,
        ..bundle
    }
}

#[test]
fn a_wrap_written_for_this_device_that_does_not_open_is_a_fault_and_never_an_absence() {
    // ⚠⚠ The fault with no call of its own to fail. Bob is addressed while his key is elsewhere, so
    // the epoch is accepted keyless and correctly holds nothing; the unwrap only happens later, in a
    // sweep. Answered there as *not held*, a minter who wrote him a ciphertext that decrypts to
    // nothing is indistinguishable from a minter who never listed him — and coverage passes either
    // way, because the wrap is there. So a faulty distribution would be invisible for ever.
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
    let honest = provision(&mut alice, vec![am, bm]);
    let broken = with_a_broken_wrap(&alice, honest, |w| w.member_did == "did:plc:bob");
    verify_epoch_bundle(&broken).unwrap();

    // Keyless, it is an ordinary acceptance — nothing here can tell yet.
    let mut keyless = engine("did:plc:bob", 2);
    assert!(
        !accept(&mut keyless, &broken, readings.clone())
            .unwrap()
            .held
    );
    let sealed = keyless.export_channel_checkpoint(&chan()).unwrap();

    // The key arrives, and the sweep names the channel, the epoch and the reason.
    let mut restored = engine("did:plc:bob", 2);
    restored.import_channel_checkpoint(&sealed).unwrap();
    let faults = restored
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    assert_eq!(
        faults,
        vec![EngineRecoveryFault {
            channel: chan(),
            epoch_id: "chan_epoch_1".into(),
            reason: "crypto error: decryption failed".into(),
        }]
    );
    assert!(!restored.holds_epoch(&chan(), "chan_epoch_1").unwrap());

    // ⓘ And the other three routes to the same head refuse rather than shrug: re-presenting it,
    // importing the checkpoint into a session that already has the key...
    assert_eq!(
        accept(&mut restored, &broken, readings.clone()).err(),
        Some(EngineError::Crypto("decryption failed"))
    );
    let mut with_key = engine("did:plc:bob", 2);
    with_key
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    assert_eq!(
        with_key.import_channel_checkpoint(&sealed).err(),
        Some(EngineError::Crypto("decryption failed"))
    );
    // ...which installs nothing at all, so the same checkpoint can be handed in again once the
    // fault is fixed rather than being answered *already held*.
    assert!(with_key.channel_head(&chan()).is_none());
    // ...and walking the chain from genesis with the key in hand.
    assert_eq!(
        accept(&mut with_key, &broken, readings.clone()).err(),
        Some(EngineError::Crypto("decryption failed"))
    );

    // ⚡ The control that makes the distinction a distinction: a reader the epoch never addressed
    // sweeps the very same bundle and reports nothing, because nothing is wrong.
    let mut carol = engine("did:plc:carol", 5);
    let hers = carol.mint_device_key("dev", NOW).unwrap();
    let mut reader = engine("did:plc:carol", 5);
    accept(&mut reader, &broken, readings).unwrap();
    assert!(reader
        .load_device_key(&hers.key.key_id, &hers.seed)
        .unwrap()
        .is_empty());
    assert!(!reader.holds_epoch(&chan(), "chan_epoch_1").unwrap());
}

#[test]
fn a_wrap_that_opens_does_not_answer_for_the_other_wrap_this_device_was_addressed_by() {
    // ⚠⚠ A device rotates by holding two keys at once, and an epoch minted during that window
    // addresses **both**. Stopping at the first wrap that opens makes the second one's fault
    // unobservable for exactly as long as the first key lives — and the whole point of the overlap
    // is that the first key is about to be destroyed. ⓘ Then the root is gone and the record that
    // would have shown why is a signed, coverage-passing epoch.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let am = member_of(&mut alice, true);
    let (old, new) = (
        bob.mint_device_key("laptop", NOW).unwrap(),
        bob.mint_device_key("phone", NOW).unwrap(),
    );
    let bm = cited(
        &bob,
        EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![old.key.clone(), new.key.clone()],
        },
    );
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let honest = provision(&mut alice, vec![am, bm]);
    assert_eq!(honest.device_wraps.len(), 3);
    let broken = with_a_broken_wrap(&alice, honest.clone(), |w| w.key_id == new.key.key_id);
    verify_epoch_bundle(&broken).unwrap();

    // The old key alone opens the epoch, and nothing at this point can see anything wrong.
    let mut session = engine("did:plc:bob", 2);
    session.load_device_key(&old.key.key_id, &old.seed).unwrap();
    assert!(
        accept(&mut session, &broken, readings.clone())
            .unwrap()
            .held
    );

    // ⚡⚡ The new key arrives to a root that is already up — and the fault is still the news.
    assert_eq!(
        session.load_device_key(&new.key.key_id, &new.seed).unwrap(),
        vec![EngineRecoveryFault {
            channel: chan(),
            epoch_id: "chan_epoch_1".into(),
            reason: "crypto error: decryption failed".into(),
        }]
    );
    // ⓘ And what the working key opened stays open: one key's fault is not the other's answer.
    assert!(session.holds_epoch(&chan(), "chan_epoch_1").unwrap());

    // The same epoch reaching a session that holds both keys already refuses outright, rather than
    // being accepted on the strength of whichever wrap happened to be listed first.
    let mut both = engine("did:plc:bob", 2);
    both.load_device_key(&old.key.key_id, &old.seed).unwrap();
    both.load_device_key(&new.key.key_id, &new.seed).unwrap();
    assert_eq!(
        accept(&mut both, &broken, readings.clone()).err(),
        Some(EngineError::Crypto("decryption failed"))
    );
    assert!(both.channel_head(&chan()).is_none());
    assert!(!both.holds_epoch(&chan(), "chan_epoch_1").unwrap());

    // ⚡⚡ And the wrap that opens and is *wrong*: a second root, sealed properly, to the same
    // device. Both wraps decrypt, so nothing downstream would ever contradict whichever one was
    // read first — the epoch's own commitment vouches for the root that arrives, and the second
    // wrap is answered against it rather than against the epoch a second time.
    let two_roots = with_a_wrap_of_another_root(&alice, honest.clone(), &new.key);
    verify_epoch_bundle(&two_roots).unwrap();
    let mut split = engine("did:plc:bob", 2);
    split.load_device_key(&old.key.key_id, &old.seed).unwrap();
    split.load_device_key(&new.key.key_id, &new.seed).unwrap();
    assert_eq!(
        accept(&mut split, &two_roots, readings.clone()).err(),
        Some(EngineError::Invalid(
            "two wraps addressed to this device open to different roots"
        ))
    );
    assert!(split.channel_head(&chan()).is_none());

    // ⚡ The control that keeps the refusals about the faults: the same two keys, the honest bundle,
    // both wraps opened, nothing reported.
    assert!(accept(&mut both, &honest, readings).unwrap().held);
    assert!(both
        .load_device_key(&new.key.key_id, &new.seed)
        .unwrap()
        .is_empty());
}

#[test]
fn a_second_seed_under_one_key_id_is_refused_and_the_key_that_works_stays() {
    // ⚠⚠ A key id names a **published** package: peers wrap to it, the identity record lists it, and
    // every wrap's HKDF context binds it. So the id is not a slot a host may reuse — a restore that
    // hands over the wrong seed under a remembered id would silently evict the only key that opens
    // anything, and the evidence would be an epoch that stopped opening for no stated reason.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let am = member_of(&mut alice, true);
    let mine = bob.mint_device_key("dev", NOW).unwrap();
    let other = bob.mint_device_key("spare", NOW).unwrap();
    let bm = cited(
        &bob,
        EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![mine.key.clone()],
        },
    );
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am, bm]);

    let mut session = engine("did:plc:bob", 2);
    session
        .load_device_key(&mine.key.key_id, &mine.seed)
        .unwrap();
    assert!(accept(&mut session, &bundle, readings).unwrap().held);

    // ⓘ The same seed twice is a restore running again, not an event.
    assert!(session
        .load_device_key(&mine.key.key_id, &mine.seed)
        .unwrap()
        .is_empty());

    // A different key pair under that id is refused...
    assert_eq!(
        session.load_device_key(&mine.key.key_id, &other.seed).err(),
        Some(EngineError::Invalid(
            "a different device key is already loaded under this key id"
        ))
    );

    // ...and the key that was there is untouched: forget the root, and it opens its own wrap again.
    assert!(session.holds_device_key(&mine.key.key_id));
    session.forget_epoch(&chan(), "chan_epoch_1").unwrap();
    assert!(session
        .load_device_key(&mine.key.key_id, &mine.seed)
        .unwrap()
        .is_empty());
    assert!(session.holds_epoch(&chan(), "chan_epoch_1").unwrap());

    // ⚡ The control: the refusal is about the collision and not about the seed — under its own id
    // the second key loads, and a device carrying two keys is the ordinary case.
    assert!(session
        .load_device_key(&other.key.key_id, &other.seed)
        .unwrap()
        .is_empty());
    assert!(session.holds_device_key(&other.key.key_id));
}

#[test]
fn a_checkpoint_written_in_a_shape_this_engine_does_not_know_is_refused() {
    // ⚠⚠ The seal proves who wrote it and says nothing about what shape they wrote. Without its own
    // number a later host's layout would be decoded as this one — a silently wrong chain position,
    // authenticated. ⓘ `PROTOCOL_VERSION` cannot answer this: it governs the public arithmetic all
    // parties share, not how one host decodes a blob it wrote for itself.
    let (_alice, mut bob, bundle, readings) = genesis();
    accept(&mut bob, &bundle, readings).unwrap();

    // ⚡⚡ And the payload is nothing this build has ever been able to read — which is the whole
    // test. A version field *inside* the payload is read only after the payload parses, so it
    // answers exactly when the shape did not change and goes quiet the moment it does: the later
    // format would come back as *does not parse*, and a host would be told its own checkpoint was
    // corrupt. ⓘ Since format 7 the number is four leading bytes, so it is **looked at**.
    let scalar = bob.identity.ecdh().scalar_bytes();
    let stamped = |version: u32, body: &str| {
        let mut bytes = version.to_le_bytes().to_vec();
        bytes.extend_from_slice(body.as_bytes());
        let sealed = checkpoint::seal_checkpoint(&scalar, &bytes).unwrap();
        EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
        }
    };
    let named = Some(EngineError::Invalid(
        "this checkpoint was written in a format this engine does not know",
    ));

    let mut next_session = engine("did:plc:bob", 2);
    // A later host's layout, and a format this engine has retired: refused by number, both ways.
    for version in [CHECKPOINT_FORMAT + 1, CHECKPOINT_FORMAT - 1] {
        assert_eq!(
            next_session
                .import_channel_checkpoint(&stamped(version, r#"{"anything":true}"#))
                .err(),
            named
        );
    }
    // ⚠ And a blob too short to carry a number is the same refusal rather than a slice panic —
    // the bytes are authenticated, so this is only reachable by this identity, and it is still not
    // a reason for the engine to index past the end of a buffer.
    let short = checkpoint::seal_checkpoint(&scalar, b"ab").unwrap();
    assert_eq!(
        next_session
            .import_channel_checkpoint(&EngineSealedField {
                iv: b64(&short.iv),
                ciphertext: b64(&short.ciphertext),
            })
            .err(),
        named
    );

    // ⓘ The other half of the promise: at a version it does know, the payload is this engine's own
    // business again, and a payload that is not one is a parse failure and says so.
    assert_eq!(
        next_session
            .import_channel_checkpoint(&stamped(
                CHECKPOINT_FORMAT,
                r#"{"chain":["a shape this build has never seen"],"at":3}"#
            ))
            .err(),
        Some(EngineError::Invalid("checkpoint does not parse"))
    );
}

#[test]
fn a_checkpoints_bytes_do_not_carry_whether_a_key_was_held() {
    // ⚡⚡ The design statement, checked against the bytes rather than against the doc comment: what
    // is sealed is what was accepted, and `held` is a fact about a key store. Written down it is a
    // claim about a session that has ended, waiting for a later code path to read it — and one did.
    let (_alice, mut bob, bundle, readings) = genesis();
    assert!(accept(&mut bob, &bundle, readings).unwrap().held);

    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
    let scalar = bob.identity.ecdh().scalar_bytes();
    let bytes = checkpoint::open_checkpoint(
        &scalar,
        &sealing::SealedField {
            iv: to_array::<12>(&b64_decode(&sealed.iv).unwrap(), "iv").unwrap(),
            ciphertext: b64_decode(&sealed.ciphertext).unwrap(),
        },
    )
    .unwrap();

    assert!(!String::from_utf8_lossy(&bytes).contains("held"));
}
