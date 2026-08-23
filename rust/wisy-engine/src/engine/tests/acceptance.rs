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
    // ⚡ **5, not this build's newest.** An ordinary channel excludes nobody, so it needs nothing
    // protocol 5 cannot carry — and staying there is what keeps it readable by every client already
    // shipped. A bump here would mean the version is being stamped on rather than derived.
    assert_eq!(bundle.protocol_version, 5);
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
    assert_eq!(head.branch_id, bid(&bundle));
    assert_eq!(head.channel, chan());

    // ⚡ Alice accepts her own published record before she can send into it. The branch a message is
    // sealed on is that record's own derived name, and that name is a hash of a signed record — so a
    // minter sealing beforehand would be sealing under the `epochId` she chose herself (D57).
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
fn a_wrap_opens_wherever_the_record_was_served_from() {
    // ⛔ **Attack test 7, and this test used to assert the opposite.** The bundle's storage rkey was
    // an input to the wrap's key derivation, so *where a record is filed* decided whether an epoch
    // key opened — a storage name inside a KDF, which is D64's whole objection one layer down. A
    // repository that moved a record, or a client that re-published it, locked every member out of an
    // epoch nobody had touched.
    //
    // ⇒ the wrap is bound to the **commitment to the root itself**, which already binds the channel,
    // the height, the predecessor branch and the member set.
    //
    // ⚡⚡ **And the claim is now made by the shape rather than by this test.** An address cannot be
    // handed to `accept_epoch` at all, so *served from somewhere else* is not a case a caller can
    // express — what is left to check is that the wrap's context is closed under everything a host
    // could vary, which is the whole of what a host still supplies: the bundle's own bytes.
    let (_alice, mut bob, bundle, readings) = genesis();

    let accepted = bob
        .accept_epoch(EngineAcceptParams {
            next: bundle.clone(),
            founded_by: "did:plc:alice".into(),
            resolved: readings.clone(),
        })
        .unwrap();
    assert!(accepted.held);
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    // ⓘ And a second delivery of the same record is the same record, which is what a mirror serving
    // it a second time amounts to now that where it came from crosses no boundary.
    assert_eq!(accept(&mut bob, &bundle, readings).unwrap(), accepted);
}

#[test]
fn a_root_that_does_not_commit_to_this_epoch_is_refused_after_it_decrypts() {
    // ⚡⚡ What manifest item 11 buys on the ordinary path: the wrap opens — it really is a wrap for
    // Bob's device, minted by Alice — and the epoch it belongs to is still checked. The bundle's
    // stated predecessor is edited after signing, so the root no longer commits.
    //
    // ⓘ Asked of the opening step directly, because the commitment is the *last* thing acceptance
    // checks and every rule before it would refuse this bundle first. That ordering is right — the
    // cheap checks come first — and it is exactly why this one needs its own test.
    let (_alice, bob, mut bundle, _readings) = genesis();
    bundle.previous_branch_id = Some("bafy-a-different-predecessor".into());

    assert_eq!(
        bob.open_epoch("did:plc:alice", &bundle).err(),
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
    // A record is now named by a hash of its own signed bytes, so what is left is the rule as it was
    // meant: **one record, one root**, and a second answer under one name is a fault.
    let (_alice, mut bob, real, readings) = genesis();
    assert!(accept(&mut bob, &real, readings).unwrap().held);
    let at = branch_id_of(&real).unwrap();

    assert_eq!(
        bob.hold(
            &chan(),
            "chan_epoch_1",
            generate_epoch_key().unwrap(),
            Some((&at, &real))
        )
        .err(),
        Some(EngineError::Invalid(
            "a different key is already held for this epoch"
        ))
    );
    // ⓘ And re-holding what is already held is a no-op, so re-walking a chain is not a fault.
    let same = bob.open_epoch("did:plc:alice", &real).unwrap().unwrap();
    bob.hold(&chan(), "chan_epoch_1", same, Some((&at, &real)))
        .unwrap();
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
    // ⚡⚡ The contested height, closed by state. Alice mints an epoch 2 naming a predecessor Bob's
    // engine has never accepted — a well-formed branch id for a record that, as far as this reader
    // is concerned, does not exist.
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
        Some(EngineError::MissingDependency(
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
fn one_signed_record_served_from_two_places_is_one_branch() {
    // ⛔ **Attack test 1, and the fault it closes was live in Protocol 5 v1.** A record's identity was
    // the *storage address* the caller said it fetched at — a value the repository chooses. So one
    // correctly signed genesis, served twice under two addresses, arrived as **two records nobody
    // minted**: a contested height with no equivocator behind it, two branch tags, two message
    // chains, two rows against the evidence budget, and membership stalled until the founder signed a
    // renunciation for something they never did.
    //
    // ⇒ D64: the name is derived from the bytes the minter signed. The second delivery is the first
    // record, arriving again.
    //
    // ⓘ Which also makes at-least-once delivery ordinary rather than dangerous: re-presenting an
    // accepted record answers with what acceptance answered, however it got here.
    //
    // ⚡⚡ **And *two places* is no longer a thing a caller can say.** The address came off the
    // acceptance boundary entirely, so the two deliveries below are byte-identical calls — which is
    // the strongest form this claim has: the fault is not detected, it is unstateable.
    let (_alice, mut bob, bundle, readings) = genesis();
    let accepted = accept(&mut bob, &bundle, readings.clone()).unwrap();
    assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 1);

    for _ in 0..2 {
        assert_eq!(
            accept(&mut bob, &bundle, readings.clone()).unwrap(),
            accepted
        );
    }

    let head = bob.channel_head(&chan()).unwrap();
    assert!(!head.contested, "nobody equivocated, so nobody is accused");
    assert_eq!(head.branch_id, bid(&bundle));
    assert_eq!(head.branches, vec![bid(&bundle)]);
    // ⚡⚡ **And the budget was charged once**, which is the resource half of the same fault: *how much
    // you may cost me* stops being a question the party serving the bytes answers.
    assert_eq!(bob.channels[&chan()].branches.sealed().len(), 1);
    // ⓘ One root, one branch tag, one chain namespace.
    assert_eq!(bob.epoch_keys.len(), 1);
}

#[test]
fn a_re_presentation_carrying_a_broken_proof_is_refused_rather_than_answered_from_the_record() {
    // ⛔ **The other half of the same delivery, and it was open.** Re-presenting an accepted record
    // answers from what acceptance established — which is right, and is what makes at-least-once
    // delivery ordinary. But the branch id is a hash of the **signed transcript**, and a signature is
    // not in a transcript over itself: `signature` and `signingPublicKey` are outside it by
    // construction. So the caller could keep every signed field and replace the proof, get the same
    // name, take the early return, and be told `Ok`.
    //
    // ⚠⚠ **Nothing downstream was corrupted — and that is not the answer.** Every fact came off the
    // stored bundle, so no root, head or evidence moved. What moved is what the caller was *told*: a
    // host asking *is this record proven* got `Ok` for a document nobody signed. ⇒ D64.1's own
    // sentence, one layer up: a proof nothing reads is one somebody eventually reports as checked.
    //
    // ⓘ The answer is not to re-verify: it is that a duplicate must **be** a duplicate. The engine
    // holds the record it accepted, so *the same record arriving again* is a statement it can settle
    // by itself, without an argument about which signatures over one transcript are equivalent.
    let (_alice, mut bob, bundle, readings) = genesis();
    let accepted = accept(&mut bob, &bundle, readings.clone()).unwrap();
    let before = (
        bob.epoch_keys.len(),
        bob.identities.len(),
        bob.devices.clone(),
    );

    for forged in [
        {
            let mut b = bundle.clone();
            b.signature[0] ^= 0xff;
            b
        },
        {
            let mut b = bundle.clone();
            b.signing_public_key[0] ^= 0xff;
            b
        },
        // ⚡ And the lists the transcript only carries a digest of. They are checked at a first
        // acceptance and never looked at again, so an early return is exactly where a swapped wrap
        // list would have gone unread.
        {
            let mut b = bundle.clone();
            b.device_wraps.clear();
            b
        },
    ] {
        // The transcript is untouched, so this is the accepted record's own name.
        assert_eq!(bid(&forged), bid(&bundle));
        assert_eq!(
            accept(&mut bob, &forged, readings.clone()).err(),
            Some(EngineError::Invalid(
                "a record already accepted under this branch id was re-presented with different bytes"
            ))
        );
    }

    // ⇒ nothing moved, and the honest re-presentation still answers exactly as acceptance did.
    let head = bob.channel_head(&chan()).unwrap();
    assert_eq!(head.branches, vec![bid(&bundle)]);
    assert!(!head.contested);
    assert_eq!(
        (
            bob.epoch_keys.len(),
            bob.identities.len(),
            bob.devices.clone()
        ),
        before
    );
    assert_eq!(accept(&mut bob, &bundle, readings).unwrap(), accepted);
}

/// A rival: the same height on the same predecessor, under an epoch id of its own — which is the
/// only thing that makes it a second record rather than the same one twice.
fn provision_rival(
    minter: &mut Engine,
    epoch_id: &str,
    number: u64,
    previous: &EngineBundle,
    previous_branch_id: &str,
    members: Vec<EngineMember>,
) -> EngineBundle {
    minter
        .provision_epoch(EngineProvisionParams {
            channel: chan(),
            epoch_id: epoch_id.into(),

            epoch_number: number,
            previous_epoch_id: Some(previous.epoch_id.clone()),
            previous_member_set_hash: Some(previous.member_set_hash.clone()),
            previous_branch_id: Some(previous_branch_id.into()),
            previous_protocol_version: Some(previous.protocol_version),
            created_at: NOW,
            policy: open_policy(),
            members,
            admissions: vec![],
            renewals: vec![],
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
    let head = bid(&first);
    accept(&mut alice, &first, readings.clone()).unwrap();
    accept(&mut bob, &first, readings.clone()).unwrap();

    // Two epochs 2, both honest, both built on the head both readers hold.
    let a2 = provision_rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        &head,
        members.clone(),
    );
    let b2 = provision_rival(&mut bob, "chan_epoch_2b", 2, &first, &head, members.clone());
    // ⓘ Nothing inside the records tells them apart: every field the chain rule reads agrees.
    assert_eq!(a2.epoch_number, b2.epoch_number);
    assert_eq!(a2.previous_branch_id, b2.previous_branch_id);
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
    assert_eq!(a.branch_id, head);
    assert_eq!(b.branch_id, head);
    assert!(a.contested && b.contested);
    assert_eq!(a.branches, b.branches);
    assert_eq!(a.branches, {
        let mut ids = vec![bid(&first), bid(&a2), bid(&b2)];
        ids.sort();
        ids
    });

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
    let yielded = bob
        .withdraw_at(&chan(), 2, Some(&branch_id_of(&first).unwrap()))
        .unwrap();
    alice.accept_withdrawal(&yielded).unwrap();
    // ⓘ The loser is **named** rather than dropped, and that is Protocol 5 v1: nothing is compacted,
    // so *dead* and *never seen* do not look alike to a reader — and the statement that killed it is
    // still held, which is what lets a reader that hears a contradiction later change its mind.
    // ⚡ The loser's root is still held, which is the part that matters for reading its messages.
    for e in [&alice, &bob] {
        let head = e.channel_head(&chan()).unwrap();
        assert_eq!(head.branch_id, bid(&a2));
        assert!(!head.contested);
        assert_eq!(head.withdrawn, vec![bid(&b2)]);
        assert!(e.holds_epoch(&chan(), "chan_epoch_2b").unwrap());
    }

    // And the chain climbs again, on the branch both of them now read as canonical.
    let a3 = provision_rival(&mut alice, "chan_epoch_3", 3, &a2, &bid(&a2), members);
    accept(&mut alice, &a3, readings.clone()).unwrap();
    accept(&mut bob, &a3, readings).unwrap();
    assert_eq!(
        alice.channel_head(&chan()).unwrap().branch_id,
        bob.channel_head(&chan()).unwrap().branch_id
    );
    assert_eq!(bob.channel_head(&chan()).unwrap().branch_id, bid(&a3));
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
        Some(EngineError::MissingDependency(
            "it names a predecessor this engine has not accepted"
        ))
    );

    // With the chain walked in order, a height above the head is refused until the gap is filled.
    assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);
    let fourth = provision_at(&mut alice, 4, Some(&second), vec![am, bm]);
    assert_eq!(
        accept(&mut bob, &fourth, readings.clone()).err(),
        Some(EngineError::MissingDependency(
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
            next: second,
            founded_by: "did:plc:eve".into(),
            resolved: readings,
        })
        .err(),
        Some(EngineError::MissingDependency(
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
    let at_three = EngineMember {
        identity_seq: 3,
        ..member_of(&mut bob, false)
    };
    let fresh = cited(&bob, at_three);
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

#[test]
fn one_record_delivered_a_thousand_times_is_charged_once() {
    // ⛔ **Attack test 2 — the resource half of D64, and the half that had no attacker behind it.**
    // With a record's identity taken from the address it arrived at, a repository could hand one
    // signed bundle back under as many addresses as it cared to invent, and each one became a
    // separate accepted record: its own row against the 4096-record ceiling, its own branch tag, its
    // own message-chain namespace, its own entry in every checkpoint written afterwards.
    //
    // ⚡⚡ That is *how much you may cost me* answered by whoever serves the bytes — the sentence
    // [[D62.2]] exists to make false, arriving one layer below where D62.2 was looking.
    //
    // ⓘ The deliveries are identical calls, because the field they used to differ in is gone. What
    // this still proves is the part that was never about the address: **a repeat costs nothing**, so
    // a host replaying one record has bought no state at all.
    let (_alice, mut bob, bundle, readings) = genesis();
    for _ in 0..64 {
        accept(&mut bob, &bundle, readings.clone()).unwrap();
    }

    assert_eq!(bob.channels[&chan()].branches.sealed().len(), 1);
    assert_eq!(bob.epoch_keys.len(), 1);
    assert_eq!(
        bob.channel_head(&chan()).unwrap().branches,
        vec![bid(&bundle)]
    );
}

#[test]
fn a_predecessor_is_the_record_whose_own_bytes_name_it_and_nothing_else_answers_for_it() {
    // ⛔ **Attack test 4.** A child names its parent by branch id, so *satisfying* that name means
    // handing over a record whose recomputed id matches. A host that wants to substitute a parent has
    // nothing left to substitute *with*: it can only fail to supply the one named.
    //
    // ⚡ And the refusal for a parent that has not arrived is **`MissingDependency`** — retryable,
    // because a record this reader has not fetched is not a record that is wrong. It was `Invalid`
    // while the name was an address, which was right then and wrong now.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let members = vec![am, bm];
    let first = provision(&mut alice, members.clone());
    let head = bid(&first);
    // A rival genesis of the same channel: a real, correctly signed record, and not the one the
    // child below was built on.
    alice.forget_epoch(&chan(), "chan_epoch_1").unwrap();
    let decoy = provision_naming(&mut alice, chan(), 1, None, None, members.clone());
    assert_ne!(bid(&decoy), head);

    let second = provision_naming(&mut alice, chan(), 2, Some(&first), Some(head), members);

    // ⇒ Bob accepts the decoy — it is a valid genesis of this channel and there is no reason to
    // refuse it — and the child is still waiting for a parent, because those bytes do not produce the
    // id the child names.
    accept(&mut bob, &decoy, readings.clone()).unwrap();
    assert_eq!(
        accept(&mut bob, &second, readings.clone()).err(),
        Some(EngineError::MissingDependency(
            "it names a predecessor this engine has not accepted"
        ))
    );

    // ⓘ And the honest record settles the dependency.
    accept(&mut bob, &first, readings.clone()).unwrap();
    accept(&mut bob, &second, readings).unwrap();

    // ⚡⚡ **And what is left is a real accusation rather than an invented one.** Two *different*
    // signed genesis records is alice equivocating — she signed both — so height 1 is an argument and
    // the chain has no tip until she renounces the slot. That is the outcome D64 leaves standing, and
    // it is the one the evidence supports: what it removed was the argument nobody had made.
    let head = bob.channel_head(&chan()).unwrap();
    assert!(head.contested);
    assert_eq!(head.branch_id, "");
    assert!(head.branches.contains(&bid(&second)));
}
