//! The fork closure driven through the **engine** rather than through the pure function: two rivals
//! held at once, a withdrawal that ends the argument, a newcomer rebased off a settled slot, and the
//! whole of it surviving a restart.
//!
//! ⚡⚡ **The canonicalization already has its own tests, and they are not these.** Those assert that a
//! set of evidence has one reading; these assert that an engine *produces* that evidence honestly —
//! which record it files a root under, which statements it will sign, whose it will believe, and what
//! it seals.

use super::*;

/// A rival: the same height on the same predecessor, under an epoch id of its own.
fn rival(
    minter: &mut Engine,
    epoch_id: &str,
    number: u64,
    previous: &EngineBundle,
    previous_cid: &str,
    policy: EnginePolicy,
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
            policy,
            members,
        })
        .unwrap()
}

/// The channel every test here forks: alice and bob at genesis, both able to mint.
fn forked() -> (
    Engine,
    Engine,
    EngineBundle,
    Vec<EngineMember>,
    Vec<EngineLocatedIdentity>,
) {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let members = vec![am, bm];
    let first = provision(&mut alice, members.clone());
    accept(&mut alice, &first, readings.clone()).unwrap();
    accept(&mut bob, &first, readings.clone()).unwrap();
    (alice, bob, first, members, readings)
}

#[test]
fn a_minter_holds_its_own_root_before_the_record_has_an_address_and_the_slot_is_promoted() {
    // ⚡⚡ **The knot phase 5.1 had to untie, asserted.** A minter draws the epoch key on its own
    // machine, and the record's content address is assigned by the repository that stores it — so
    // between the mint and the read-back there is nothing to key the root on except the `epochId` its
    // own minter chose. That is not a name the protocol trusts, so it is not a name the engine keeps:
    // the first acceptance supplying an address **promotes** the slot.
    let mut alice = engine("did:plc:alice", 1);
    let am = member_of(&mut alice, true);
    let readings = vec![reading_of(&alice, &am)];
    let bundle = provision(&mut alice, vec![am]);

    // Held, and unsendable: there is no record, so there is no branch.
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(alice
        .epoch_keys
        .contains_key(&(chan(), EpochSlot::Pending("chan_epoch_1".into()))));
    assert!(alice.channel_head(&chan()).is_none());

    accept(&mut alice, &bundle, readings).unwrap();

    // ⇒ Promoted: the chosen name is gone and the root is filed under the address nobody chose.
    assert!(!alice
        .epoch_keys
        .contains_key(&(chan(), EpochSlot::Pending("chan_epoch_1".into()))));
    assert!(alice.holds_branch(&chan(), "bafy-chan_epoch_1"));
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    // ⓘ And exactly one root is held: the promotion moved it rather than copying it.
    assert_eq!(alice.epoch_keys.len(), 1);
}

#[test]
fn two_rivals_sharing_one_epoch_id_are_two_roots_and_not_a_collision() {
    // ⚠⚠ **The rule that was refusing an honest rival.** An `epochId` is a string its minter chooses,
    // so two members forking a height can pick the same one — and under a `(channel, epochId)` slot
    // the second root was refused by *an epoch has one key*, a rule shipped on purpose doing the
    // opposite of what it was for. ⇒ the slot is the record's content address, so the two land in two
    // places and both are readable.
    let (mut alice, mut bob, first, members, readings) = forked();
    let head = "bafy-chan_epoch_1";
    let a2 = rival(
        &mut alice,
        "chan_epoch_2",
        2,
        &first,
        head,
        default_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2",
        2,
        &first,
        head,
        default_policy(),
        members,
    );
    // ⓘ The same minter-chosen name on both, which is the whole point of the test.
    assert_eq!(a2.epoch_id, b2.epoch_id);

    let a_at = EngineLocatedBundle {
        bundle: a2.clone(),
        rkey: "3kbundle2".into(),
        cid: "bafy-two-a".into(),
    };
    let b_at = EngineLocatedBundle {
        bundle: b2.clone(),
        rkey: "3kbundle2".into(),
        cid: "bafy-two-b".into(),
    };
    for at in [&a_at, &b_at] {
        bob.accept_epoch(EngineAcceptParams {
            next: at.clone(),
            founded_by: "did:plc:alice".into(),
            resolved: readings.clone(),
        })
        .unwrap();
    }

    // ⇒ Both roots up, under two addresses, and neither refused the other.
    assert!(bob.holds_branch(&chan(), "bafy-two-a"));
    assert!(bob.holds_branch(&chan(), "bafy-two-b"));
    // ⚠⚠ And *which epoch is `chan_epoch_2`* is a question with no answer — **reported, not
    // answered `false`**. It used to come back as *no, nothing held*, which is the reply a
    // non-member gets, about an epoch this engine holds both halves of.
    let ambiguous = EngineError::Invalid(
        "two accepted records of this channel carry that epoch id, so which one is meant is unestablished",
    );
    assert_eq!(
        bob.holds_epoch(&chan(), "chan_epoch_2").err(),
        Some(ambiguous.clone())
    );
    assert_eq!(
        bob.build_epoch_code_gate(&chan(), "chan_epoch_2", "J4K7-Q2ZP")
            .err(),
        Some(ambiguous.clone())
    );
    // ⚠⚠ **And forgetting one used to be a silent no-op**, which is the worst answer this API can
    // give: the person is told the key is gone and it is not.
    assert_eq!(
        bob.forget_epoch(&chan(), "chan_epoch_2").err(),
        Some(ambiguous)
    );
    assert!(bob.holds_branch(&chan(), "bafy-two-a"));
    assert!(bob.holds_branch(&chan(), "bafy-two-b"));

    // ⇒ The form that can express it: each rival is named by its own address, and forgetting one
    // reaches that one's root and that one's chains and stops there.
    bob.forget_branch(&chan(), "bafy-two-a");
    assert!(!bob.holds_branch(&chan(), "bafy-two-a"));
    assert!(
        bob.holds_branch(&chan(), "bafy-two-b"),
        "the rival's root is its own and this call never spoke about it"
    );
    assert!(
        !bob.channels[&chan()]
            .chains
            .branches()
            .contains("bafy-two-a"),
        "and every secret derived from the forgotten root went with it"
    );
    bob.forget_branch(&chan(), "bafy-two-b");
    assert!(!bob.holds_branch(&chan(), "bafy-two-b"));
    // ⓘ A record this engine holds no root for is not an error to forget: that is what every
    // non-member sees, and asking twice is not a fault.
    bob.forget_branch(&chan(), "bafy-two-a");
}

#[test]
fn a_withdrawal_is_believed_only_from_the_key_the_did_it_names_is_established_on() {
    // ⛔ **The join a transcript cannot make.** A signature proves somebody holding a key wrote the
    // bytes; `by` is a name written *inside* those bytes. Without the anchor, anybody with any key at
    // all withdraws in a member's name — and a withdrawal is irrevocable, so what that buys is not a
    // bad record but a height **settled** to a record its supposed yielder never agreed to.
    let (mut alice, mut bob, first, members, readings) = forked();
    let head = "bafy-chan_epoch_1";
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        head,
        default_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        head,
        default_policy(),
        members,
    );
    for e in [&mut alice, &mut bob] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    assert!(alice.channel_head(&chan()).unwrap().contested);

    // Mallory signs a withdrawal in Bob's name, over the right slot and the right target.
    let mut mallory = engine("did:plc:bob", 9);
    let honest = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    let forged = EngineForkStatement {
        signing_public_key: mallory.signing_public().to_vec(),
        signature: mallory
            .withdraw_at(&chan(), "x")
            .err()
            .map(|_| Vec::new())
            .unwrap_or_default(),
        ..honest.clone()
    };
    // ⓘ A signature that does not even verify is the cheap half; the sharp half is below it.
    assert!(alice.accept_withdrawal(&forged).is_err());

    // ⚡ The sharp half: bytes Mallory really did sign, under a key that is really hers, naming Bob.
    let hers = {
        let slot = wisy_protocol::wire::ForkSlot {
            founded_by: "did:plc:alice",
            channel_id: "chan",
            height: 2,
            parent: Some(head),
        };
        EngineForkStatement {
            signing_public_key: mallory.signing_public().to_vec(),
            signature: wisy_protocol::wire::sign_withdrawal(
                mallory.identity.signing(),
                &slot,
                "bafy-chan_epoch_2a",
            )
            .to_vec(),
            ..honest.clone()
        }
    };
    assert_eq!(
        alice.accept_withdrawal(&hers).err(),
        Some(EngineError::Invalid(
            "this statement is signed by a key that is not the current one of the DID it names"
        ))
    );
    // ⛔ Nothing moved: the height is still an argument, which is the whole of what was at stake.
    assert!(alice.channel_head(&chan()).unwrap().contested);
    assert_eq!(
        alice.channel_head(&chan()).unwrap().withdrawn,
        Vec::<String>::new()
    );

    // The positive control — Bob's own statement, and the argument ends.
    alice.accept_withdrawal(&honest).unwrap();
    let head = alice.channel_head(&chan()).unwrap();
    assert!(!head.contested);
    assert_eq!(head.settled_cid.as_deref(), Some("bafy-chan_epoch_2a"));
}

#[test]
fn a_newcomers_record_on_a_settled_height_comes_back_to_be_minted_again() {
    // ⚡⚡ **[[D62.1]] through the engine, and it is reachable because `selfAdmit` exists.** A
    // newcomer is outside the parent's `mayMint` set by construction, so no withdrawal at that slot
    // speaks about them: their record can neither contest the settled height — that would drag
    // `settledHeight` backwards — nor be discarded, because nothing about the join was wrong. ⇒ the
    // claim is on the **channel** rather than on a slot, so it is made again on the canonical tip.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 4);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let cm = member_of(&mut carol, false);
    let open = EnginePolicy {
        self_admit: true,
        ..default_policy()
    };
    let readings = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];
    let first = alice
        .provision_epoch(EngineProvisionParams {
            channel: chan(),
            epoch_id: "chan_epoch_1".into(),
            bundle_rkey: "3kbundle1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_bundle_cid: None,
            created_at: NOW,
            policy: open.clone(),
            members: vec![am.clone(), bm.clone()],
        })
        .unwrap();
    for e in [&mut alice, &mut bob] {
        accept(e, &first, readings.clone()).unwrap();
    }

    // Height 2 is settled: alice mints it, and bob — the only other authorised minter — yields.
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        "bafy-chan_epoch_1",
        open.clone(),
        vec![am.clone(), bm.clone()],
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        "bafy-chan_epoch_1",
        open.clone(),
        vec![am.clone(), bm.clone()],
    );
    for e in [&mut alice, &mut bob] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    let yielded = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    alice.accept_withdrawal(&yielded).unwrap();
    assert_eq!(alice.channel_head(&chan()).unwrap().settled_height, 2);

    // ⇒ Carol, offline throughout, admits herself at height 2 on the genesis both of them left.
    let joined = rival(
        &mut carol,
        "chan_epoch_2c",
        2,
        &first,
        "bafy-chan_epoch_1",
        open,
        vec![am, bm, cm],
    );
    let answer = alice
        .accept_epoch(EngineAcceptParams {
            next: EngineLocatedBundle {
                bundle: joined,
                rkey: "3kbundle2".into(),
                cid: "bafy-carol-joined".into(),
            },
            founded_by: "did:plc:alice".into(),
            resolved: readings,
        })
        .unwrap();

    // ⚠⚠ Neither accepted nor refused: **rebase**, naming the record to mint it again on.
    assert_eq!(answer.rebase_onto.as_deref(), Some("bafy-chan_epoch_2a"));
    assert!(!answer.held);
    // ⛔ And nothing moved. The settlement is where it was, the root was not taken up, and the
    // record is not a branch — because re-minting is a decision somebody takes again, which is why
    // it is a rebase and never a union.
    let head = alice.channel_head(&chan()).unwrap();
    assert_eq!(head.settled_height, 2);
    assert_eq!(head.settled_cid.as_deref(), Some("bafy-chan_epoch_2a"));
    assert!(!head.branches.contains(&"bafy-carol-joined".to_string()));
    assert!(!alice.holds_branch(&chan(), "bafy-carol-joined"));
}

#[test]
fn a_checkpoint_carries_the_argument_and_the_answer_is_derived_again_from_it() {
    // ⚠⚠ **Format 8, and it is not *more of the same field*.** A checkpoint that carried one head
    // came back as an engine that had made a decision it could no longer justify: the rival it had
    // seen, the withdrawal that settled the height, and the branch whose root it still held were all
    // gone. ⇒ every accepted record, every verified statement, and the compacted floor are sealed —
    // and the **answer is recomputed**, never restored, because it is `f(evidence)` and a stored copy
    // is a second answer a corrected build would keep believing.
    // ⓘ Built inline rather than from the fixture, because a restart needs the device key back: the
    // wrap is inside the state being loaded, and without the key nothing in it opens.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let am = member_of(&mut alice, true);
    let mint = bob.mint_device_key("dev", NOW).unwrap();
    let bm = EngineMember {
        did: "did:plc:bob".into(),
        is_operator: false,
        identity_cid: "bafy-did:plc:bob".into(),
        identity_seq: 1,
        device_keys: vec![mint.key.clone()],
    };
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let members = vec![am, bm];
    let first = provision(&mut alice, members.clone());
    accept(&mut alice, &first, readings.clone()).unwrap();
    accept(&mut bob, &first, readings.clone()).unwrap();

    let head = "bafy-chan_epoch_1";
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        head,
        default_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        head,
        default_policy(),
        members,
    );
    accept(&mut bob, &a2, readings.clone()).unwrap();
    accept(&mut bob, &b2, readings.clone()).unwrap();
    let before_withdrawal = bob.channel_head(&chan()).unwrap();
    assert!(before_withdrawal.contested);

    // ⓘ Sealed while the argument is still open, which is the state a naive checkpoint cannot hold.
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
    let mut restarted = engine("did:plc:bob", 2);
    restarted
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    assert_eq!(
        restarted.import_channel_checkpoint(&sealed).unwrap(),
        before_withdrawal
    );
    // ⚡ Both branches' roots come back, not only the tip's — a losing branch's messages stay
    // readable, and that is what *holding a key is not a decision* means in storage.
    assert!(restarted.holds_branch(&chan(), "bafy-chan_epoch_2a"));
    assert!(restarted.holds_branch(&chan(), "bafy-chan_epoch_2b"));

    // ⇒ And the restored engine can still be argued with: the withdrawal it never saw settles the
    // height, from evidence rather than from a verdict it was handed.
    let yielded = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    restarted.accept_withdrawal(&yielded).unwrap();
    let after = restarted.channel_head(&chan()).unwrap();
    assert_eq!(after.settled_cid.as_deref(), Some("bafy-chan_epoch_2a"));
    assert!(!after.contested);

    // ⓘ And a second checkpoint round trip carries the settlement with it, compacted.
    let again = restarted.export_channel_checkpoint(&chan()).unwrap();
    let mut third = engine("did:plc:bob", 2);
    assert_eq!(third.import_channel_checkpoint(&again).unwrap(), after);
}

#[test]
fn a_quorum_carries_a_rival_and_settles_nothing() {
    // ⓘ Tier 2, through the engine: the contest nobody withdraws from, which is also the
    // anti-griefing mechanism. `k` votes move the **tip** — that is all — and `settledHeight` does
    // not budge, because a majority's opinion is not every authorised minter's signature.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 4);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let cm = member_of(&mut carol, false);
    let readings = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];
    let members = vec![am, bm, cm];
    let first = provision(&mut alice, members.clone());
    for e in [&mut alice, &mut bob, &mut carol] {
        accept(e, &first, readings.clone()).unwrap();
    }
    let head = "bafy-chan_epoch_1";
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        head,
        default_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        head,
        default_policy(),
        members,
    );
    for e in [&mut alice, &mut carol] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    assert!(alice.channel_head(&chan()).unwrap().contested);

    // ⓘ `k = ⌊3/2⌋ + 1 = 2`, derived and never a policy field.
    let one = alice.vote_for(&chan(), "bafy-chan_epoch_2a").unwrap();
    assert!(alice.channel_head(&chan()).unwrap().contested);
    let two = carol.vote_for(&chan(), "bafy-chan_epoch_2a").unwrap();
    alice.accept_vote(&two).unwrap();
    carol.accept_vote(&one).unwrap();

    for e in [&alice, &carol] {
        let head = e.channel_head(&chan()).unwrap();
        assert_eq!(head.cid, "bafy-chan_epoch_2a", "the tip moves");
        assert_eq!(head.settled_height, 1, "and nothing settles");
        assert!(!head.contested);
        // ⚡ The loser is still a branch and its root is still held: a quorum is a working answer,
        // not a verdict, and a conflicting certificate returns the height to an argument.
        assert!(head.branches.contains(&"bafy-chan_epoch_2b".to_string()));
        assert!(e.holds_branch(&chan(), "bafy-chan_epoch_2b"));
    }
}
