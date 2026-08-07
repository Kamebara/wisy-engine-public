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
    assert_eq!(head.cid, "bafy-chan_epoch_2a");
    assert_eq!(head.withdrawn, vec!["bafy-chan_epoch_2b"]);
}

#[test]
fn a_newcomers_record_off_the_canonical_chain_is_advised_where_to_be_minted_again() {
    // ⚡⚡ **A portable join through the engine, and it is reachable because `selfAdmit` exists.** A
    // newcomer is outside the parent's `mayMint` set by construction, so no withdrawal at that slot
    // speaks about them, and their record cannot be discarded either — nothing about the join was
    // wrong. ⇒ it is accepted like any other record, and what a reader owes the joiner is *where the
    // chain is now*.
    //
    // ⚠⚠ **Which is nowhere, while the tip has retreated onto the join's own parent.** Advising a
    // re-mint there would add a fourth rival at the height being argued about, so no advice is given
    // until the argument moves the tip past it — and then the advice appears.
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

    // Height 2 is quiet: alice mints it, and bob — the only other authorised minter — yields.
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
    assert_eq!(
        alice.channel_head(&chan()).unwrap().cid,
        "bafy-chan_epoch_2a"
    );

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

    // ⚡ Accepted, and it is a live record of the channel. What it did was re-open height 2: alice's
    // record and carol's are two live rivals on one parent, so the tip retreats to genesis.
    assert!(
        answer.rebase_onto.is_none(),
        "the tip is the join's own parent"
    );
    let head = alice.channel_head(&chan()).unwrap();
    assert_eq!(head.cid, "bafy-chan_epoch_1");
    assert!(head.contested);
    assert!(head.branches.contains(&"bafy-carol-joined".to_string()));
    assert!(head.rebase.is_empty());

    // ⇒ And the way out is the ordinary one. Alice and bob carry her rival's rival; the tip moves
    // onto it, and only *now* is there anywhere to tell carol to mint her join again.
    alice.vote_for(&chan(), "bafy-chan_epoch_2a").unwrap();
    let two = bob.vote_for(&chan(), "bafy-chan_epoch_2a").unwrap();
    alice.accept_vote(&two).unwrap();
    let head = alice.channel_head(&chan()).unwrap();
    assert_eq!(
        head.cid, "bafy-chan_epoch_2a",
        "the tip moves past the join"
    );
    assert_eq!(
        head.rebase,
        vec![EngineRebase {
            cid: "bafy-carol-joined".into(),
            onto: "bafy-chan_epoch_2a".into(),
        }]
    );
    // ⚠⚠ **And the join is still a live record of this channel, with its root up.** The advice is
    // advice: nothing was refused, nothing was deleted, and if the argument later resolves carol's
    // way the entry simply disappears — which is why 5.1 never re-mints anything by itself.
    assert!(head.branches.contains(&"bafy-carol-joined".to_string()));
    assert!(alice.holds_branch(&chan(), "bafy-carol-joined"));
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
    assert_eq!(after.cid, "bafy-chan_epoch_2a");
    assert_eq!(after.withdrawn, vec!["bafy-chan_epoch_2b"]);
    assert!(!after.contested);

    // ⓘ And a second round trip carries the whole argument with it — the normalized statement
    // included, because what a reader must be able to do after a restart is change its mind.
    let again = restarted.export_channel_checkpoint(&chan()).unwrap();
    let mut third = engine("did:plc:bob", 2);
    assert_eq!(third.import_channel_checkpoint(&again).unwrap(), after);
}

#[test]
fn a_quorum_carries_a_rival_and_closes_nothing() {
    // ⓘ Tier 2, through the engine: the contest nobody withdraws from, which is also the
    // anti-griefing mechanism. `k` votes move the **tip** — that is all — and the loser stays a live
    // record, because a majority's opinion is a working answer rather than a verdict.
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
        assert!(head.withdrawn.is_empty(), "and nothing is dead");
        assert!(!head.contested);
        // ⚡ The loser is still a branch and its root is still held: a quorum is a working answer,
        // not a verdict, and a conflicting certificate returns the height to an argument.
        assert!(head.branches.contains(&"bafy-chan_epoch_2b".to_string()));
        assert!(e.holds_branch(&chan(), "bafy-chan_epoch_2b"));
    }
}

// --- standing: what a statement must survive before any of it is stored --------------------------

/// Alice and bob at genesis, each holding a rival at height 2 — the shape every standing test below
/// argues about.
fn arguing() -> (Engine, Engine, EngineBundle, Vec<EngineLocatedIdentity>) {
    let (mut alice, mut bob, first, members, readings) = forked();
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        "bafy-chan_epoch_1",
        default_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        "bafy-chan_epoch_1",
        default_policy(),
        members,
    );
    for e in [&mut alice, &mut bob] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    (alice, bob, first, readings)
}

#[test]
fn a_statement_about_a_record_this_engine_has_not_accepted_is_not_yet_rather_than_wrong() {
    // ⚡⚡ **Retryable, and that is the whole distinction from `Invalid`.** A reader that has not
    // fetched the record a withdrawal is about cannot check it *yet*. Answered as malformed, delivery
    // order would decide which honest statements a channel ever holds; answered as *not established
    // yet*, the caller fetches what is named and the **same** statement is accepted.
    let (alice, mut bob, first, readings) = arguing();
    let yielded = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    let (a2, b2) = (
        alice.channels[&chan()].branches.sealed()[1].located.clone(),
        alice.channels[&chan()].branches.sealed()[2].located.clone(),
    );

    // A reader that has the channel but neither rival.
    let mut late = engine("did:plc:alice", 1);
    accept(&mut late, &first, readings.clone()).unwrap();
    assert_eq!(
        late.accept_withdrawal(&yielded).err(),
        Some(EngineError::MissingDependency(
            "this engine has not accepted the record this statement is about"
        ))
    );
    assert!(late.channel_head(&chan()).unwrap().withdrawn.is_empty());

    // ⇒ And the same statement, unchanged, once the record it names arrives.
    for at in [a2, b2] {
        late.accept_epoch(EngineAcceptParams {
            next: at,
            founded_by: "did:plc:alice".into(),
            resolved: readings.clone(),
        })
        .unwrap();
    }
    late.accept_withdrawal(&yielded).unwrap();
    assert_eq!(
        late.channel_head(&chan()).unwrap().withdrawn,
        vec!["bafy-chan_epoch_2b"]
    );
}

#[test]
fn a_statement_naming_a_slot_its_own_target_does_not_sit_in_is_refused_and_stored_nowhere() {
    // ⚠⚠ **The right height on the wrong parent is the dangerous one**, because it looks like a
    // statement that ends this argument and is a statement about a different one. ⇒ the slot is read
    // off the record this engine accepted and then **compared**, never taken from the statement.
    //
    // ⚡⚡ **And the forger has to be the signer, which is the point.** The slot is *inside* the signed
    // transcript, so a caller who edits a statement in flight breaks the signature — that door is
    // shut by cryptography. What is left is a member signing a self-consistent pair that is a lie:
    // this slot, that target, and the target does not sit there. Only the reader's own records can
    // catch it.
    let (mut alice, mut bob, _, _) = arguing();
    let honest = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    let forge = |height: u64, parent: Option<&str>| {
        let slot = wisy_protocol::wire::ForkSlot {
            founded_by: "did:plc:alice",
            channel_id: "chan",
            height,
            parent,
        };
        EngineForkStatement {
            height,
            parent: parent.map(str::to_string),
            signature: wisy_protocol::wire::sign_withdrawal(
                bob.identity.signing(),
                &slot,
                "bafy-chan_epoch_2a",
            )
            .to_vec(),
            ..honest.clone()
        }
    };

    for wrong in [
        // The right parent, one height up — a slot that exists and is not this record's.
        forge(3, Some("bafy-chan_epoch_1")),
        // The right height on a parent nobody minted on.
        forge(2, Some("bafy-somewhere-else")),
        // Genesis, where this record certainly does not sit.
        forge(1, None),
    ] {
        assert_eq!(
            alice.accept_withdrawal(&wrong).err(),
            Some(EngineError::Invalid(
                "this statement names a slot the record it is about does not sit in"
            )),
        );
    }
    // ⛔ Nothing was stored by any of them: the argument is exactly where it was.
    let head = alice.channel_head(&chan()).unwrap();
    assert!(head.contested);
    assert!(head.withdrawn.is_empty());

    // ⓘ The positive control — the same statement, with the slot it really sits in.
    alice.accept_withdrawal(&honest).unwrap();
    assert!(!alice.channel_head(&chan()).unwrap().contested);
}

#[test]
fn a_statement_by_somebody_the_slot_never_authorised_is_refused_rather_than_kept() {
    // ⚡⚡ **It changed no answer, and that is precisely why it was worth refusing.** The
    // canonicalization already filters a stranger out of every quorum, so keeping their statement was
    // harmless to the verdict — and unbounded in the store: anybody with a key could grow this
    // channel's persistent evidence, and the budget that refuses the whole channel, with statements
    // that were never going to count for anything.
    //
    // ⓘ Carol is a real member of this engine's world — her identity is established, her signature is
    // good, her slot exists — and she is still turned away, because the record **below** that slot is
    // genesis, and genesis's `mayMint` names alice and bob and not her. She joined at height 2, which
    // is the height she is trying to speak about. That is the check being tested; a stranger would
    // have failed one step earlier, at the identity anchor.
    let (mut alice, mut bob, first, members, mut readings) = forked();
    let mut carol = engine("did:plc:carol", 4);
    let cm = member_of(&mut carol, false);
    readings.push(reading_of(&carol, &cm));
    let mut joined = members;
    joined.push(cm);
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        "bafy-chan_epoch_1",
        default_policy(),
        joined.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        "bafy-chan_epoch_1",
        default_policy(),
        joined,
    );
    accept(&mut alice, &a2, readings.clone()).unwrap();
    accept(&mut alice, &b2, readings).unwrap();
    assert!(alice.identities.contains_key("did:plc:carol"));

    let slot = wisy_protocol::wire::ForkSlot {
        founded_by: "did:plc:alice",
        channel_id: "chan",
        height: 2,
        parent: Some("bafy-chan_epoch_1"),
    };
    let forged = EngineForkStatement {
        channel: chan(),
        height: 2,
        parent: Some("bafy-chan_epoch_1".into()),
        target: "bafy-chan_epoch_2a".into(),
        by: "did:plc:carol".into(),
        signing_public_key: carol.identity.signing_public().to_vec(),
        signature: wisy_protocol::wire::sign_withdrawal(
            carol.identity.signing(),
            &slot,
            "bafy-chan_epoch_2a",
        )
        .to_vec(),
    };
    assert_eq!(
        alice.accept_withdrawal(&forged).err(),
        Some(EngineError::Invalid(
            "this statement is made by a DID the record below that slot did not authorise to mint there"
        ))
    );
    assert!(alice.channel_head(&chan()).unwrap().withdrawn.is_empty());
    // ⇒ And she cannot be talked into signing one either: the refusal is asked before the signature
    // is made, because a statement this engine would decline to store is one it should not sign.
    assert_eq!(
        carol.vote_for(&chan(), "bafy-chan_epoch_2a").err(),
        Some(EngineError::Invalid(
            "no acceptance state is held for this channel"
        ))
    );
}

#[test]
fn a_signer_who_keeps_signing_costs_this_channel_one_row() {
    // ⚡⚡ **A signature is cheap to make, so *how much you may cost me* is not a question a signer
    // gets to answer.** Held as the list they arrived in, one member with a key could grow a
    // channel's persistent evidence without limit. ⇒ per `(slot, signer, kind)` there are three
    // states, and the third absorbs everything after it.
    let (mut alice, mut bob, _, _) = arguing();
    let yielded = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    for _ in 0..500 {
        alice.accept_withdrawal(&yielded).unwrap();
    }
    assert_eq!(
        alice.channels[&chan()].branches.withdrawals().len(),
        1,
        "five hundred deliveries of one statement are one row"
    );

    // ⇒ A *second, different* target from the same signer is the second state and not a second row.
    let other = bob.withdraw_at(&chan(), "bafy-chan_epoch_2b").unwrap();
    alice.accept_withdrawal(&other).unwrap();
    assert_eq!(alice.channels[&chan()].branches.withdrawals().len(), 1);
    // ⓘ And bob's own records at the slot are dead either way, because what a withdrawal *does* is
    // renounce the slot — a contradiction does not give one back.
    assert_eq!(
        alice.channel_head(&chan()).unwrap().withdrawn,
        vec!["bafy-chan_epoch_2b"]
    );
}

#[test]
fn a_channel_at_its_evidence_ceiling_refuses_the_next_statement_and_moves_nothing() {
    // ⚠⚠ **The refusal a retry never fixes, and the one place it must not look like *this device is
    // full*.** Nothing here can be forgotten to make room: what is stored is already one row per
    // signer per slot, so a channel at the ceiling has an argument that has outgrown any reader, and
    // the answer is a cryptographic continuation of the same channel — same place, new chain, old
    // history still readable. ⓘ Not built this round; the mechanism is in the plan.
    let (mut alice, mut bob, _, _) = arguing();
    let before = alice.channel_head(&chan()).unwrap();
    let ceiling = wisy_protocol::fork::EvidenceBudget::STANDARD.max_withdrawals;
    alice
        .channels
        .get_mut(&chan())
        .unwrap()
        .branches
        .force_withdrawals(ceiling);

    let yielded = bob.withdraw_at(&chan(), "bafy-chan_epoch_2a").unwrap();
    assert_eq!(
        alice.accept_withdrawal(&yielded).err(),
        Some(EngineError::ChannelReinitializationRequired(
            "this channel's fork argument holds as many withdrawals as a reader will carry"
        ))
    );
    // ⛔ **Nothing moved**, which is what keeps the records readable while the continuation is
    // arranged: the row was not added, and the answer was not recomputed with it.
    assert_eq!(
        alice.channels[&chan()].branches.withdrawals().len(),
        ceiling
    );
    assert_eq!(alice.channel_head(&chan()).unwrap(), before);
}
