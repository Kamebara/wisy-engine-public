use super::*;
// ⓘ Borrowed rather than copied: re-signing a tampered bundle has one correct shape, and a second
// copy of it is a fixture that can drift into passing.
use super::bundle::reseal;

#[test]
fn full_provision_unwrap_and_message_roundtrip() {
    let (mut alice, mut bob, bundle, readings) = genesis();

    // The bundle is signed by Alice and verifies.
    assert_eq!(bundle.signing_public_key, alice.signing_public());
    assert_eq!(bundle.device_wraps.len(), 2);
    assert!(bundle.not_wrapped.is_empty());
    assert_eq!(bundle.protocol_version, PROTOCOL_VERSION);
    verify_epoch_bundle(&bundle).unwrap();

    // Bob accepts the epoch, which is the only thing that can have opened it — and his engine now
    // holds the chain's head, so the next height needs no account of this one.
    let accepted = accept(&mut bob, &bundle, readings.clone()).unwrap();
    assert!(accepted.held);
    assert_eq!(accepted.epoch_id, "chan_epoch_1");
    assert!(accepted.unverified.is_empty());
    assert_eq!(accepted.seq_floor.len(), 2);
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    let head = bob.channel_head(&chan()).unwrap();
    assert_eq!(head.epoch_number, 1);
    assert_eq!(head.cid, "bafy-chan_epoch_1");
    assert_eq!(head.channel, chan());

    // ⚡ Alice accepts her own published record before she can send into it. The branch a message
    // is sealed on is that record's address, and an address is assigned by the repository that
    // stored it — so a minter sealing beforehand would be sealing under a name they chose (D57).
    // ⓘ Since the tip drives the send, the refusal now names the channel rather than the epoch:
    // there is no canonical record because there is no accepted record at all.
    let dev = device_of(&bundle, "did:plc:alice");
    assert_eq!(
        alice.seal_message(&chan(), &dev, b"too early").unwrap_err(),
        EngineError::Invalid(
            "this channel has no canonical record to send on: its chain is contested, or nothing has been accepted"
        )
    );
    accept(&mut alice, &bundle, readings).unwrap();

    // Alice sends, Bob reads. Neither states a position: the counter is the engine's.
    let msg = alice.seal_message(&chan(), &dev, b"hello bob").unwrap();
    assert_eq!(msg.pos, 0);
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"hello bob");
    assert_eq!(
        alice.seal_message(&chan(), &dev, b"and again").unwrap().pos,
        1
    );

    // Both derive the same members-only channel tag.
    assert_eq!(
        alice.channel_tag(&chan(), "chan_epoch_1").unwrap(),
        bob.channel_tag(&chan(), "chan_epoch_1").unwrap()
    );
}

#[test]
fn a_non_member_accepts_the_epoch_and_holds_nothing() {
    // ⚡ Mallory holds device keys of her own — she simply is not addressed, and that is an ordinary
    // outcome rather than a fault: a reader walking a chain for a channel it is not in accepts
    // every epoch of it and holds none of them.
    let (_alice, _bob, bundle, readings) = genesis();
    let mut mallory = engine("did:plc:mallory", 9);
    mallory.mint_device_key("hers", NOW).unwrap();

    let accepted = accept(&mut mallory, &bundle, readings).unwrap();
    assert!(!accepted.held);
    assert!(!mallory.holds_epoch(&chan(), "chan_epoch_1").unwrap());
}

#[test]
fn a_wrap_read_from_the_wrong_record_does_not_open() {
    // ⚠ The rkey is not in the bundle — a record cannot state its own address — so it comes from
    // the reader that fetched it, and a wrong one fails closed.
    let (_alice, mut bob, bundle, readings) = genesis();

    assert_eq!(
        bob.accept_epoch(EngineAcceptParams {
            next: EngineLocatedBundle {
                rkey: "3ksomeotherrkey".into(),
                ..located(&bundle)
            },
            founded_by: "did:plc:alice".into(),
            resolved: readings.clone(),
        })
        .err(),
        Some(EngineError::Crypto("decryption failed"))
    );
    // ⓘ And a refused acceptance advanced nothing: no key, no state, and the honest retry works.
    assert!(!bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(bob.channel_head(&chan()).is_none());
    assert!(accept(&mut bob, &bundle, readings).unwrap().held);
}

#[test]
fn a_root_that_does_not_commit_to_this_epoch_is_refused_after_it_decrypts() {
    // ⚡⚡ What manifest item 11 buys on the ordinary path: the wrap opens — it really is a wrap for
    // Bob's device, minted by Alice, at this rkey — and the epoch it belongs to is still checked.
    // The bundle's stated predecessor is edited after signing, so the root no longer commits.
    //
    // ⓘ Asked of the opening step directly, because the commitment is the *last* thing acceptance
    // checks and every rule before it would refuse this bundle first. That ordering is right — the
    // cheap checks come first — and it is exactly why this one needs its own test.
    let (_alice, bob, mut bundle, _readings) = genesis();
    bundle.previous_bundle_cid = Some("bafy-a-different-predecessor".into());

    assert_eq!(
        bob.open_epoch("did:plc:alice", &bundle, "3kbundle1").err(),
        Some(EngineError::Invalid(
            "the unwrapped root does not commit to this epoch"
        ))
    );
}

#[test]
fn a_second_and_different_root_never_replaces_one_already_held() {
    // ⚡⚡ The overwrite this closes. Mallory wraps a root of her own choosing to Bob's *published*
    // device key — she can, it is public — and offers it for the record he already holds.
    //
    // ⚠⚠ **And what the record is has changed, which narrows this rule rather than weakening it.**
    // The slot used to be `(channel, epochId)`, so two *different records* sharing a minter-chosen
    // string collided — that is the rule refusing an honest rival, which is what phase 5.1 removed.
    // A record is now its content address, so what is left is the rule as it was meant: **one
    // record, one root**, and a second answer for the same address is a fault.
    let (_alice, mut bob, real, readings) = genesis();
    assert!(accept(&mut bob, &real, readings).unwrap().held);
    let at = located(&real);

    assert_eq!(
        bob.hold(
            &chan(),
            "chan_epoch_1",
            generate_epoch_key().unwrap(),
            Some(&at)
        )
        .err(),
        Some(EngineError::Invalid(
            "a different key is already held for this epoch"
        ))
    );
    // ⓘ And re-holding what is already held is a no-op, so re-walking a chain is not a fault.
    let same = bob
        .open_epoch("did:plc:alice", &real, "3kbundle1")
        .unwrap()
        .unwrap();
    bob.hold(&chan(), "chan_epoch_1", same, Some(&at)).unwrap();
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
}

#[test]
fn an_epoch_signed_by_a_key_that_is_not_the_minters_is_refused() {
    // ⚡⚡ The join nothing else makes. The chain rule proves `createdBy` is somebody it names, and
    // the signature proves *whoever holds this key* wrote the bytes — and until the two meet, an
    // ex-member with any valid signing key mints epochs in Alice's name and every other check here
    // passes. Resealed with a stranger's key: the bundle is intact, the genesis rule is satisfied,
    // and the only thing wrong is who actually signed it.
    let (_alice, mut bob, bundle, readings) = genesis();
    let forged = reseal(bundle);
    verify_epoch_bundle(&forged).unwrap();
    verify_epoch_genesis(&forged, "did:plc:alice").unwrap();

    assert_eq!(
        accept(&mut bob, &forged, readings).err(),
        Some(EngineError::Invalid(
            "the bundle's signing key is not the one its minter publishes"
        ))
    );
    assert!(!bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
}

#[test]
fn an_epoch_whose_minter_was_not_resolved_is_not_accepted() {
    // ⚠ Not an *unverified* member like any other: who signed the epoch is the question every rule
    // above is measured against, so a reader that could not establish it has no verdict to record.
    let (_alice, mut bob, bundle, readings) = genesis();
    let without_the_minter: Vec<_> = readings
        .into_iter()
        .filter(|r| r.record.did != "did:plc:alice")
        .collect();

    assert_eq!(
            accept(&mut bob, &bundle, without_the_minter).err(),
            Some(EngineError::Invalid(
                "the minter's identity record was not resolved, so who signed this epoch is unestablished"
            ))
        );
}

#[test]
fn an_epoch_built_on_a_rival_at_the_same_height_is_refused() {
    // ⚡⚡ The contested height, closed by state. Alice mints an epoch 2 built on the *rival*
    // record of the genesis Bob accepted: same bundle bytes, same member-set hash, so every field
    // the two records can state about themselves agrees — only the address each was read at
    // differs, and Bob's engine remembers which one it accepted.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);

    let on_the_rival = provision_naming(
        &mut alice,
        chan(),
        2,
        Some(&first),
        Some("bafy-the-other-one".into()),
        vec![am.clone(), bm.clone()],
    );
    // ⓘ The refusal is now *this predecessor is not one I have* rather than *this is not **the**
    // head*: a channel is a set of records, so naming a record it holds is the whole question, and
    // naming one it does not is a gap in the walk rather than a rival being turned away.
    assert_eq!(
        accept(&mut bob, &on_the_rival, readings.clone()).err(),
        Some(EngineError::Invalid(
            "it names a predecessor this engine has not accepted"
        ))
    );

    // And on the record the chain really continues from, the next height is accepted. ⓘ The
    // forget in between is the one-key rule reaching the minter herself: an engine that just
    // minted one epoch 2 refuses to hold a second, different root under the same name.
    alice.forget_epoch(&chan(), "chan_epoch_2").unwrap();
    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
    assert!(accept(&mut bob, &second, readings).unwrap().held);
}

#[test]
fn a_rival_at_genesis_is_refused_by_the_founders_own_exclusivity() {
    // ⚡⚡ **The refusal that is left after `first-seen` is gone, and it is a different refusal.** A
    // second record at height 1 used to be turned away because *this height is already accepted* —
    // true of whichever arrived first, and therefore not a fact about the channel at all. Now the
    // height is **settled**: the only party who could mint a genesis is the founder, so *every
    // authorised minter but the winner's has yielded* holds at height 1 without anybody signing
    // anything, and the settlement is what closes it. ⓘ Re-presenting the accepted record still
    // answers with what acceptance answered — an at-least-once delivery is not a fault.
    let (_alice, mut bob, bundle, readings) = genesis();
    let accepted = accept(&mut bob, &bundle, readings.clone()).unwrap();
    assert_eq!(bob.channel_head(&chan()).unwrap().settled_height, 1);

    let again = accept(&mut bob, &bundle, readings.clone()).unwrap();
    assert_eq!(again, accepted);

    assert_eq!(
        bob.accept_epoch(EngineAcceptParams {
            next: EngineLocatedBundle {
                cid: "bafy-the-other-one".into(),
                ..located(&bundle)
            },
            founded_by: "did:plc:alice".into(),
            resolved: readings,
        })
        .err(),
        Some(EngineError::Invalid(
            "this record sits under a height this channel has already settled"
        ))
    );
    let head = bob.channel_head(&chan()).unwrap();
    assert_eq!(head.cid, "bafy-chan_epoch_1");
    assert!(!head.contested);
}

/// A rival: the same height on the same predecessor, under an epoch id of its own — which is the
/// only thing that makes it a second record rather than the same one twice.
fn provision_rival(
    minter: &mut Engine,
    epoch_id: &str,
    number: u64,
    previous: &EngineBundle,
    previous_cid: &str,
    members: Vec<EngineMember>,
) -> EngineBundle {
    minter
        .provision_epoch(EngineProvisionParams {
            channel: chan(),
            epoch_id: epoch_id.into(),
            bundle_rkey: format!("3kbundle{number}"),
            epoch_number: number,
            previous_epoch_id: Some(previous.epoch_id.clone()),
            previous_member_set_hash: Some(previous.member_set_hash.clone()),
            previous_bundle_cid: Some(previous_cid.into()),
            created_at: NOW,
            policy: default_policy(),
            members,
        })
        .unwrap()
}

#[test]
fn two_readers_served_different_rivals_first_reach_the_same_answer() {
    // ⚡⚡ **This test used to assert the fault and now asserts the guarantee, and it is the same
    // scenario in both.** Two members mint the height after a head they both accepted —
    // `mayMint: anyMember` says they may — and the two records agree on every field either can
    // state. Under `first-seen` each reader kept whichever reached it first and refused the other
    // **for ever**, so one channel became two under one name with no rejoin.
    //
    // ⇒ A rival now **joins the set**. `contested` is absorbing: a reader that learns of the second
    // record afterwards goes back into the argument, so two readers who have seen the same records
    // are in the same state whatever the order they arrived in ([[I13]]).
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let members = vec![am, bm];
    let first = provision(&mut alice, members.clone());
    let head = "bafy-chan_epoch_1";
    accept(&mut alice, &first, readings.clone()).unwrap();
    accept(&mut bob, &first, readings.clone()).unwrap();

    // Two epochs 2, both honest, both built on the head both readers hold.
    let a2 = provision_rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        head,
        members.clone(),
    );
    let b2 = provision_rival(&mut bob, "chan_epoch_2b", 2, &first, head, members.clone());
    // ⓘ Nothing inside the records tells them apart: every field the chain rule reads agrees.
    assert_eq!(a2.epoch_number, b2.epoch_number);
    assert_eq!(a2.previous_bundle_cid, b2.previous_bundle_cid);
    assert_eq!(a2.member_set_hash, b2.member_set_hash);

    // Each reader is served one of them first, and each is right to take it.
    accept(&mut alice, &a2, readings.clone()).unwrap();
    accept(&mut bob, &b2, readings.clone()).unwrap();

    // ⇒ And the other one is **accepted**, in the opposite order on each side.
    accept(&mut alice, &b2, readings.clone()).unwrap();
    accept(&mut bob, &a2, readings.clone()).unwrap();

    // ⚡⚡ The two engines now say the same thing, and what they say is *this is an argument*: the
    // tip has retreated to the record under it, which costs no reader anything because epoch keys
    // are cumulative.
    let (a, b) = (
        alice.channel_head(&chan()).unwrap(),
        bob.channel_head(&chan()).unwrap(),
    );
    assert_eq!(a.cid, head);
    assert_eq!(b.cid, head);
    assert!(a.contested && b.contested);
    assert_eq!(a.settled_height, 1);
    assert_eq!(a.branches, b.branches);
    assert_eq!(
        a.branches,
        vec![
            "bafy-chan_epoch_1",
            "bafy-chan_epoch_2a",
            "bafy-chan_epoch_2b"
        ]
    );

    // ⚡ Both rivals' roots are up on both sides — **holding a key is not a decision**, and it is
    // what keeps the losing branch's messages readable once the argument is over.
    for e in [&alice, &bob] {
        assert!(e.holds_epoch(&chan(), "chan_epoch_2a").unwrap());
        assert!(e.holds_epoch(&chan(), "chan_epoch_2b").unwrap());
    }

    // ⚠⚠ **And what a contested height costs is narrower than *the channel stops*: sending
    // continues, on the record the tip retreated to.** Every member of the contested height is a
    // member of the one below it and still holds its root, because epoch keys are cumulative — which
    // is precisely why the tip is allowed to retreat. What stalls is membership: join, leave, re-key
    // and revocation all need a height nobody is arguing about.
    let dev = device_of(&first, "did:plc:alice");
    let msg = alice.seal_message(&chan(), &dev, b"still talking").unwrap();
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still talking");

    // ⇒ Bob withdraws, yielding to Alice's record, and both readers move on together. ⓘ One
    // signature from a party who is online by definition — the cheap tier, and the common one.
    let yielded = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    alice.accept_withdrawal(&yielded).unwrap();
    // ⓘ `withdrawn` is empty on both sides rather than naming the loser, and that is compaction
    // rather than forgetting: the withdrawal **settled** height 2, so everything at and below it is
    // finished argument and is dropped. What `branches` and `withdrawn` report is the **live**
    // argument above the settled height, which is all a reader can still act on. ⚡ The loser's root
    // is still held, which is the part that matters for reading its messages.
    for e in [&alice, &bob] {
        let head = e.channel_head(&chan()).unwrap();
        assert_eq!(head.cid, "bafy-chan_epoch_2a");
        assert!(!head.contested);
        assert!(head.withdrawn.is_empty());
        assert!(e.holds_epoch(&chan(), "chan_epoch_2b").unwrap());
    }
    // ⚡⚡ And in a two-member channel that one signature **settles** the height, which is [[D62]]
    // rather than a special case: the authorised set is `{alice, bob}`, the winner's own minter is
    // not asked to yield to herself, and that leaves bob — who just did. ⇒ no admissible rival can
    // ever appear at height 2 again, and `settledHeight` is irreversible from here.
    assert_eq!(alice.channel_head(&chan()).unwrap().settled_height, 2);
    assert_eq!(
        alice.channel_head(&chan()).unwrap().settled_cid.as_deref(),
        Some("bafy-chan_epoch_2a")
    );

    // And the chain climbs again, on the branch both of them now read as canonical.
    let a3 = provision_rival(
        &mut alice,
        "chan_epoch_3",
        3,
        &a2,
        "bafy-chan_epoch_2a",
        members,
    );
    accept(&mut alice, &a3, readings.clone()).unwrap();
    accept(&mut bob, &a3, readings).unwrap();
    assert_eq!(
        alice.channel_head(&chan()).unwrap().cid,
        bob.channel_head(&chan()).unwrap().cid
    );
    assert_eq!(bob.channel_head(&chan()).unwrap().cid, "bafy-chan_epoch_3");
}

#[test]
fn the_chain_position_is_the_engines_state_and_not_the_callers_account() {
    // ⚠⚠ What the stateless shape left to the caller. `previous` was an argument, so a self-made
    // "epoch 1" could stand in for the genesis a chain really started from; now the predecessor
    // is the head this engine accepted, and an epoch with no chain under it has nowhere to stand.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let second = provision_at(&mut alice, 2, Some(&first), vec![am.clone(), bm.clone()]);

    assert_eq!(
        accept(&mut bob, &second, readings.clone()).err(),
        Some(EngineError::Invalid(
            "it names a predecessor this engine has not accepted"
        ))
    );

    // With the chain walked in order, a height above the head is refused until the gap is filled.
    assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);
    let fourth = provision_at(&mut alice, 4, Some(&second), vec![am, bm]);
    assert_eq!(
        accept(&mut bob, &fourth, readings.clone()).err(),
        Some(EngineError::Invalid(
            "it names a predecessor this engine has not accepted"
        ))
    );
    assert!(accept(&mut bob, &second, readings).unwrap().held);
}

#[test]
fn the_founder_anchor_is_the_channels_name_and_not_a_field_to_re_state() {
    // ⚡⚡ This used to be a comparison — the anchor stored, and every later call checked against
    // it. D10 made it structural instead: the founder is half of *which channel this is*, so a
    // caller naming a different one is not contradicting the engine, it is asking about a channel
    // whose chain this engine has not walked. ⇒ the refusal is that epoch 2 has no epoch 1, which
    // is exactly what is true, and the anchor can no longer be re-stated because it is not a field.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
    assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);

    assert_eq!(
        bob.accept_epoch(EngineAcceptParams {
            next: located(&second),
            founded_by: "did:plc:eve".into(),
            resolved: readings,
        })
        .err(),
        Some(EngineError::Invalid(
            "it names a predecessor this engine has not accepted"
        ))
    );
    // ⓘ And the real chain is untouched by the attempt — nothing was rolled back or re-anchored.
    assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 1);
    assert!(bob.channel_head(&founded("did:plc:eve", "chan")).is_none());
}

#[test]
fn the_sequence_ratchet_is_the_engines_and_no_argument_can_reset_it() {
    // ⚡ D43 through the acceptance path: the floor an accepted epoch establishes lives in the
    // engine, and the epoch after it cannot cite anything below it — with no floor argument left
    // for a caller to pass empty. ⚠ It still rises only on what the reader confirmed: a claim
    // nobody checked ratchets nothing.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let am = member_of(&mut alice, true);
    let fresh = EngineMember {
        identity_seq: 3,
        ..member_of(&mut bob, false)
    };
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &fresh)];
    let first = provision(&mut alice, vec![am.clone(), fresh.clone()]);
    let accepted = accept(&mut bob, &first, readings.clone()).unwrap();
    assert_eq!(
        accepted.confirmed,
        vec![
            EngineSeqFloor {
                did: "did:plc:alice".into(),
                seq: 1
            },
            EngineSeqFloor {
                did: "did:plc:bob".into(),
                seq: 3
            },
        ]
    );

    let stale = EngineMember {
        identity_seq: 1,
        ..fresh
    };
    let second = provision_at(&mut alice, 2, Some(&first), vec![am, stale]);
    assert_eq!(
        accept(&mut bob, &second, readings).err(),
        Some(EngineError::Invalid(
            "it cites an identity record older than one the chain already cited"
        ))
    );
}

// --- an acceptance is all of it, or none of it ---------------------------

/// The catalog row that will make the *last* step of an acceptance fail, for a device the epoch
/// names. ⓘ Reached by hand because a key id is the hash of its own package, so the engine cannot be
/// talked into this by anything on the wire — which is exactly why the refusal is an alarm and why a
/// test has to build the alarm's cause itself.
fn contradict_catalog(reader: &mut Engine, bundle: &EngineBundle, did: &str) {
    reader
        .devices
        .insert((did.into(), device_of(bundle, did)), [7u8; 32]);
}

#[test]
fn an_acceptance_that_fails_late_leaves_no_root_no_anchor_and_no_catalog_row() {
    // ⚠⚠ **A refusal that has already changed half the engine is not a refusal.** The root is taken
    // up at step 7 and the identities are adopted at step 8, so a failure in the second left a held
    // key, an anchor and a catalog for a chain this engine had just declined to advance — while the
    // function's own doc says the state is unchanged on `Err`. ⓘ Bob's row is the contradicted one
    // on purpose: the loop is DID-ordered, so Alice is adopted first and the partial write is real.
    let (_alice, mut bob, bundle, readings) = genesis();
    contradict_catalog(&mut bob, &bundle, "did:plc:bob");

    assert_eq!(
        accept(&mut bob, &bundle, readings.clone()).err(),
        Some(EngineError::Invalid(
            "two different device verify keys are claimed under one key id"
        ))
    );

    assert!(
        !bob.holds_epoch(&chan(), "chan_epoch_1").unwrap(),
        "no root is held"
    );
    assert!(bob.channel_head(&chan()).is_none(), "no chain was advanced");
    assert!(bob.identities.is_empty(), "no identity was established");
    assert_eq!(bob.devices.len(), 1, "only the row the test planted");
}

#[test]
fn two_rows_of_one_acceptance_cannot_disagree_with_each_other() {
    // ⚠⚠ **One acceptance carries every confirmed member's walk, so the contradiction can be inside
    // the batch.** Checked only against the stored catalog, the first of a contradicting pair is
    // installed and the second is then answered by the row the first just wrote — which makes the
    // alarm depend on iteration order rather than on the contradiction.
    let bob = engine("did:plc:bob", 2);
    let name = ("did:plc:alice".to_string(), "key-one".to_string());
    assert_eq!(
        bob.stage_devices(vec![(name.clone(), [1u8; 32]), (name.clone(), [2u8; 32])])
            .err(),
        Some(EngineError::Invalid(
            "two different device verify keys are claimed under one key id"
        ))
    );
    // ⓘ The positive control: the same row twice is a repetition, not a contradiction.
    assert_eq!(
        bob.stage_devices(vec![(name.clone(), [1u8; 32]), (name, [1u8; 32])])
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn the_same_acceptance_succeeds_once_the_fault_is_removed() {
    // ⚡ The positive control, and the reason atomicity is worth the code: a half-applied refusal is
    // one the caller can never retry, because the second attempt meets the wreckage of the first.
    let (_alice, mut bob, bundle, readings) = genesis();
    contradict_catalog(&mut bob, &bundle, "did:plc:bob");
    assert!(accept(&mut bob, &bundle, readings.clone()).is_err());

    bob.devices
        .remove(&("did:plc:bob".to_string(), device_of(&bundle, "did:plc:bob")));
    let accepted = accept(&mut bob, &bundle, readings).unwrap();
    assert!(accepted.held);
    assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 1);
    assert_eq!(accepted.first_contact, vec!["did:plc:alice", "did:plc:bob"]);
}
