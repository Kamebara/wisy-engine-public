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

            epoch_number: number,
            previous_epoch_id: Some(previous.epoch_id.clone()),
            previous_member_set_hash: Some(previous.member_set_hash.clone()),
            previous_branch_id: Some(previous_cid.into()),
            previous_protocol_version: Some(previous.protocol_version),
            created_at: NOW,
            policy,
            members,
            admissions: vec![],
            renewals: vec![],
        })
        .unwrap()
}

/// The channel every test here forks: alice and bob at genesis, both able to mint.
fn forked() -> (
    Account,
    Account,
    EngineBundle,
    Vec<EngineMember>,
    Vec<EngineResolvedIdentity>,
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
fn a_minter_holds_its_own_root_before_the_record_has_a_name_and_the_slot_is_promoted() {
    // ⚡⚡ **The knot phase 5.1 had to untie, asserted.** A minter draws the epoch key on its own
    // machine, and a record's name is a hash of what its minter *signed* — so between drawing the key
    // and signing the bundle there is nothing to key the root on except the `epochId` the same minter
    // chose. That is not a name the protocol trusts, so it is not a name the engine keeps: the first
    // acceptance of the signed record **promotes** the slot.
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

    // ⇒ Promoted: the chosen name is gone and the root is filed under the derived one.
    assert!(!alice
        .epoch_keys
        .contains_key(&(chan(), EpochSlot::Pending("chan_epoch_1".into()))));
    assert!(alice.holds_branch(&chan(), &bid(&bundle)));
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    // ⓘ And exactly one root is held: the promotion moved it rather than copying it.
    assert_eq!(alice.epoch_keys.len(), 1);
}

#[test]
fn two_rivals_sharing_one_epoch_id_are_two_roots_and_not_a_collision() {
    // ⚠⚠ **The rule that was refusing an honest rival.** An `epochId` is a string its minter chooses,
    // so two members forking a height can pick the same one — and under a `(channel, epochId)` slot
    // the second root was refused by *an epoch has one key*, a rule shipped on purpose doing the
    // opposite of what it was for. ⇒ the slot is the record's own derived name, so the two land in two
    // places and both are readable.
    let (mut alice, mut bob, first, members, readings) = forked();
    let head = bid(&first);
    let a2 = rival(
        &mut alice,
        "chan_epoch_2",
        2,
        &first,
        &head,
        open_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2",
        2,
        &first,
        &head,
        open_policy(),
        members,
    );
    // ⓘ The same minter-chosen name on both, which is the whole point of the test.
    assert_eq!(a2.epoch_id, b2.epoch_id);

    let (a_id, b_id) = (bid(&a2), bid(&b2));
    for rival in [&a2, &b2] {
        accept(&mut bob, rival, readings.clone()).unwrap();
    }

    // ⇒ Both roots up, under two names, and neither refused the other.
    assert!(bob.holds_branch(&chan(), &a_id));
    assert!(bob.holds_branch(&chan(), &b_id));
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
    // ⓘ And every other call that names an epoch by that id says the same thing, rather than picking
    // a rival. `build_epoch_code_gate` stood here until the v4 gate was deleted; `channel_tag` makes
    // the same point and is a live call.
    assert_eq!(
        bob.channel_tag(&chan(), "chan_epoch_2").err(),
        Some(ambiguous.clone())
    );
    // ⚠⚠ **And forgetting one used to be a silent no-op**, which is the worst answer this API can
    // give: the person is told the key is gone and it is not.
    assert_eq!(
        bob.forget_epoch(&chan(), "chan_epoch_2").err(),
        Some(ambiguous)
    );
    assert!(bob.holds_branch(&chan(), &a_id));
    assert!(bob.holds_branch(&chan(), &b_id));

    // ⇒ The form that can express it: each rival is named by its own address, and forgetting one
    // reaches that one's root and that one's chains and stops there.
    bob.forget_branch(&chan(), &a_id);
    assert!(!bob.holds_branch(&chan(), &a_id));
    assert!(
        bob.holds_branch(&chan(), &b_id),
        "the rival's root is its own and this call never spoke about it"
    );
    assert!(
        !bob.channels[&chan()]
            .chains
            .branches()
            .contains(a_id.as_str()),
        "and every secret derived from the forgotten root went with it"
    );
    bob.forget_branch(&chan(), &b_id);
    assert!(!bob.holds_branch(&chan(), &b_id));
    // ⓘ A record this engine holds no root for is not an error to forget: that is what every
    // non-member sees, and asking twice is not a fault.
    bob.forget_branch(&chan(), &a_id);
}

#[test]
fn a_withdrawal_is_believed_only_from_the_key_the_did_it_names_is_established_on() {
    // ⛔ **The join a transcript cannot make.** A signature proves somebody holding a key wrote the
    // bytes; `by` is a name written *inside* those bytes. Without the anchor, anybody with any key at
    // all withdraws in a member's name — and a withdrawal is irrevocable, so what that buys is not a
    // bad record but a height **settled** to a record its supposed yielder never agreed to.
    let (mut alice, mut bob, first, members, readings) = forked();
    let head = bid(&first);
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        &head,
        open_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        &head,
        open_policy(),
        members,
    );
    for e in [&mut alice, &mut bob] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    assert!(alice.channel_head(&chan()).unwrap().contested);

    // Mallory signs a withdrawal in Bob's name, over the right slot and the right target.
    let mallory = engine("did:plc:bob", 9);
    let honest = bob.withdraw_at(&chan(), 2, Some(&head)).unwrap();
    let forged = EngineForkStatement {
        signing_public_key: mallory.signing_public().to_vec(),
        signature: vec![0u8; 64],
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
            parent: Some(&head),
        };
        EngineForkStatement {
            signing_public_key: mallory.signing_public().to_vec(),
            signature: wisy_protocol::wire::sign_withdrawal(mallory.identity_signing_key(), &slot)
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
    assert_eq!(head.branch_id, bid(&a2));
    assert_eq!(head.withdrawn, vec![bid(&b2)]);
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
    // ⓘ `open` is what this test needed `selfAdmit` for: a newcomer carrying their own mint. The
    // switch is gone and the door says it — and it is stated rather than defaulted, because the
    // default is `invite` and a newcomer under `invite` owes a proof this test is not about.
    let open = open_policy();
    let readings = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];
    let first = alice
        .provision_epoch(EngineProvisionParams {
            channel: chan(),
            epoch_id: "chan_epoch_1".into(),

            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_branch_id: None,
            previous_protocol_version: None,
            created_at: NOW,
            policy: open.clone(),
            members: vec![am.clone(), bm.clone()],
            admissions: vec![],
            renewals: vec![],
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
        &bid(&first),
        open.clone(),
        vec![am.clone(), bm.clone()],
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        &bid(&first),
        open.clone(),
        vec![am.clone(), bm.clone()],
    );
    for e in [&mut alice, &mut bob] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    let yielded = bob.withdraw_at(&chan(), 2, Some(&bid(&first))).unwrap();
    alice.accept_withdrawal(&yielded).unwrap();
    assert_eq!(alice.channel_head(&chan()).unwrap().branch_id, bid(&a2));

    // ⇒ Carol, offline throughout, admits herself at height 2 on the genesis both of them left.
    let joined = rival(
        &mut carol,
        "chan_epoch_2c",
        2,
        &first,
        &bid(&first),
        open,
        vec![am, bm, cm],
    );
    let answer = alice
        .accept_epoch(EngineAcceptParams {
            next: joined.clone(),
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
    assert_eq!(head.branch_id, bid(&first));
    assert!(head.contested);
    assert!(head.branches.contains(&bid(&joined)));
    assert!(head.rebase.is_empty());

    // ⇒ And the way out is the ordinary one. Alice and bob carry her rival's rival; the tip moves
    // onto it, and only *now* is there anywhere to tell carol to mint her join again.
    alice.vote_for(&chan(), &bid(&a2)).unwrap();
    let two = bob.vote_for(&chan(), &bid(&a2)).unwrap();
    alice.accept_vote(&two).unwrap();
    let head = alice.channel_head(&chan()).unwrap();
    assert_eq!(head.branch_id, bid(&a2), "the tip moves past the join");
    assert_eq!(
        head.rebase,
        vec![EngineRebase {
            branch_id: bid(&joined),
            onto: bid(&a2),
        }]
    );
    // ⚠⚠ **And the join is still a live record of this channel, with its root up.** The advice is
    // advice: nothing was refused, nothing was deleted, and if the argument later resolves carol's
    // way the entry simply disappears — which is why 5.1 never re-mints anything by itself.
    assert!(head.branches.contains(&bid(&joined)));
    assert!(alice.holds_branch(&chan(), &bid(&joined)));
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
    let bm = cited(
        &bob,
        EngineMember {
            did: "did:plc:bob".into(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        },
    );
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let members = vec![am, bm];
    let first = provision(&mut alice, members.clone());
    accept(&mut alice, &first, readings.clone()).unwrap();
    accept(&mut bob, &first, readings.clone()).unwrap();

    let head = bid(&first);
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        &head,
        open_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        &head,
        open_policy(),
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
    assert!(restarted.holds_branch(&chan(), &bid(&a2)));
    assert!(restarted.holds_branch(&chan(), &bid(&b2)));

    // ⇒ And the restored engine can still be argued with: the withdrawal it never saw settles the
    // height, from evidence rather than from a verdict it was handed.
    let yielded = bob.withdraw_at(&chan(), 2, Some(&head)).unwrap();
    restarted.accept_withdrawal(&yielded).unwrap();
    let after = restarted.channel_head(&chan()).unwrap();
    assert_eq!(after.branch_id, bid(&a2));
    assert_eq!(after.withdrawn, vec![bid(&b2)]);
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
    let head = bid(&first);
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        &head,
        open_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        &head,
        open_policy(),
        members,
    );
    for e in [&mut alice, &mut carol] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    assert!(alice.channel_head(&chan()).unwrap().contested);

    // ⓘ `k = ⌊3/2⌋ + 1 = 2`, derived and never a policy field.
    let one = alice.vote_for(&chan(), &bid(&a2)).unwrap();
    assert!(alice.channel_head(&chan()).unwrap().contested);
    let two = carol.vote_for(&chan(), &bid(&a2)).unwrap();
    alice.accept_vote(&two).unwrap();
    carol.accept_vote(&one).unwrap();

    for e in [&alice, &carol] {
        let head = e.channel_head(&chan()).unwrap();
        assert_eq!(head.branch_id, bid(&a2), "the tip moves");
        assert!(head.withdrawn.is_empty(), "and nothing is dead");
        assert!(!head.contested);
        // ⚡ The loser is still a branch and its root is still held: a quorum is a working answer,
        // not a verdict, and a conflicting certificate returns the height to an argument.
        assert!(head.branches.contains(&bid(&b2)));
        assert!(e.holds_branch(&chan(), &bid(&b2)));
    }
}

// --- standing: what a statement must survive before any of it is stored --------------------------

/// Alice and bob at genesis, each holding a rival at height 2 — the shape every standing test below
/// argues about.
fn arguing() -> (
    Account,
    Account,
    EngineBundle,
    EngineBundle,
    EngineBundle,
    Vec<EngineResolvedIdentity>,
) {
    let (mut alice, mut bob, first, members, readings) = forked();
    let a2 = rival(
        &mut alice,
        "chan_epoch_2a",
        2,
        &first,
        &bid(&first),
        open_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        &bid(&first),
        open_policy(),
        members,
    );
    for e in [&mut alice, &mut bob] {
        accept(e, &a2, readings.clone()).unwrap();
        accept(e, &b2, readings.clone()).unwrap();
    }
    (alice, bob, first, a2, b2, readings)
}

#[test]
fn a_statement_about_a_record_this_engine_has_not_accepted_is_not_yet_rather_than_wrong() {
    // ⚡⚡ **Retryable, and that is the whole distinction from `Invalid`.** A reader that cannot yet
    // place the slot a statement is about cannot check it *yet*. Answered as malformed, delivery order
    // would decide which honest statements a channel ever holds; answered as *not established yet*,
    // the caller fetches what is missing and the **same** statement is accepted.
    //
    // ⚡ **And what is missing is now the *parent*, for a withdrawal (D63).** A renunciation names no
    // record, so the only thing it depends on is the record below the slot — which is also why a
    // minter can yield without having fetched the rival they are yielding to.
    let (_alice, mut bob, first, a2, b2, readings) = arguing();
    let yielded = bob.withdraw_at(&chan(), 3, Some(&bid(&a2))).unwrap();

    // A reader that has the channel but neither rival, so it cannot place a slot above one of them.
    let mut late = engine("did:plc:alice", 1);
    accept(&mut late, &first, readings.clone()).unwrap();
    assert_eq!(
        late.accept_withdrawal(&yielded).err(),
        Some(EngineError::MissingDependency(
            "this engine has not accepted the record the slot this statement names was built on"
        ))
    );
    assert!(late.channel_head(&chan()).unwrap().withdrawn.is_empty());

    // ⇒ And the same statement, unchanged, once the record the slot sits on arrives.
    for at in [&a2, &b2] {
        accept(&mut late, at, readings.clone()).unwrap();
    }
    late.accept_withdrawal(&yielded).unwrap();

    // ⓘ A vote keeps the other shape of the same answer, because a vote names a record: what it waits
    // for is the record it carries.
    let mut voter = engine("did:plc:alice", 1);
    accept(&mut voter, &first, readings.clone()).unwrap();
    let vote = bob.vote_for(&chan(), &bid(&a2)).unwrap();
    assert_eq!(
        voter.accept_vote(&vote).err(),
        Some(EngineError::MissingDependency(
            "this engine has not accepted the record this statement is about"
        ))
    );
    accept(&mut voter, &a2, readings.clone()).unwrap();
    accept(&mut voter, &b2, readings).unwrap();
    voter.accept_vote(&vote).unwrap();
}

#[test]
fn a_stated_slot_is_checked_against_the_parent_and_never_taken_from_the_statement() {
    // ⚠⚠ **A withdrawal states its own slot since D63, so the check moved and got stronger.** It used
    // to be *does the slot you claim match the record you named* — an agreement between two things the
    // signer chose. Now the parent is the only thing named, and it fixes the height by arithmetic:
    // `height == parent.height + 1`, with the authority read off that same parent.
    //
    // ⚡⚡ **And the forger has to be the signer, which is the point.** The slot is *inside* the signed
    // transcript, so a caller who edits a statement in flight breaks the signature — that door is shut
    // by cryptography. What is left is a member signing a self-consistent slot that is a lie, and only
    // the reader's own records can catch it.
    let (mut alice, mut bob, first, a2, _b2, _readings) = arguing();
    let honest = bob.withdraw_at(&chan(), 2, Some(&bid(&first))).unwrap();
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
            signature: wisy_protocol::wire::sign_withdrawal(bob.identity_signing_key(), &slot)
                .to_vec(),
            ..honest.clone()
        }
    };

    // A height the parent does not lead to — genesis is height 1, so its slot is height 2 and no other.
    assert_eq!(
        alice.accept_withdrawal(&forge(3, Some(&bid(&first)))).err(),
        Some(EngineError::Invalid(
            "this statement names a height the record it says the slot sits on does not lead to"
        ))
    );
    // A parent nobody minted: *not yet*, because a record that has not arrived is not a record that
    // is wrong.
    assert_eq!(
        alice
            .accept_withdrawal(&forge(2, Some("bafy-nowhere")))
            .err(),
        Some(EngineError::MissingDependency(
            "this engine has not accepted the record the slot this statement names was built on"
        ))
    );
    // Genesis itself: a real slot, and one whose authority is the founder alone.
    assert_eq!(
        alice.accept_withdrawal(&forge(1, None)).err(),
        Some(EngineError::Invalid(
            "this statement is made by a DID the record below that slot did not authorise to mint there"
        ))
    );
    // ⛔ Nothing was stored by any of them: the argument is exactly where it was.
    let head = alice.channel_head(&chan()).unwrap();
    assert!(head.contested);
    assert!(head.withdrawn.is_empty());

    // ⓘ A vote still names a record, so it keeps the comparison a withdrawal no longer needs.
    let vote = bob.vote_for(&chan(), &bid(&a2)).unwrap();
    assert_eq!(
        alice
            .accept_vote(&EngineForkStatement {
                height: 3,
                ..vote.clone()
            })
            .err(),
        Some(EngineError::Invalid(
            "this statement names a slot the record it is about does not sit in"
        ))
    );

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
        &bid(&first),
        open_policy(),
        joined.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2b",
        2,
        &first,
        &bid(&first),
        open_policy(),
        joined,
    );
    accept(&mut alice, &a2, readings.clone()).unwrap();
    accept(&mut alice, &b2, readings).unwrap();
    assert!(alice.identities.contains_key("did:plc:carol"));

    let slot = wisy_protocol::wire::ForkSlot {
        founded_by: "did:plc:alice",
        channel_id: "chan",
        height: 2,
        parent: Some(&bid(&first)),
    };
    let forged = EngineForkStatement {
        channel: chan(),
        height: 2,
        parent: Some(bid(&first)),
        target: None,
        by: "did:plc:carol".into(),
        signing_public_key: carol.signing_public().to_vec(),
        signature: wisy_protocol::wire::sign_withdrawal(carol.identity_signing_key(), &slot)
            .to_vec(),
        authority_version: None,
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
        carol.vote_for(&chan(), &bid(&a2)).err(),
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
    // ⚡⚡ **And D63 took it one step further: a renunciation is one *bit*, not one row with three
    // states.** A withdrawal names nothing, so a signer cannot contradict themselves about one — there
    // is no second statement for them to make at this slot at all.
    let (mut alice, mut bob, first, _a2, b2, _readings) = arguing();
    let yielded = bob.withdraw_at(&chan(), 2, Some(&bid(&first))).unwrap();
    for _ in 0..500 {
        alice.accept_withdrawal(&yielded).unwrap();
    }
    assert_eq!(
        alice.channels[&chan()].branches.withdrawals().len(),
        1,
        "five hundred deliveries of one statement are one row"
    );

    // ⇒ And bob signing again is byte-for-byte the statement he already made.
    let again = bob.withdraw_at(&chan(), 2, Some(&bid(&first))).unwrap();
    assert_eq!(again, yielded);
    alice.accept_withdrawal(&again).unwrap();
    assert_eq!(alice.channels[&chan()].branches.withdrawals().len(), 1);
    // ⓘ And bob's own records at the slot are dead, because what a withdrawal *does* is renounce.
    assert_eq!(
        alice.channel_head(&chan()).unwrap().withdrawn,
        vec![bid(&b2)]
    );
}

#[test]
fn a_channel_at_its_evidence_ceiling_refuses_the_next_statement_and_moves_nothing() {
    // ⚠⚠ **The refusal a retry never fixes, and the one place it must not look like *this device is
    // full*.** Nothing here can be forgotten to make room: what is stored is already one row per
    // signer per slot, so a channel at the ceiling has an argument that has outgrown any reader, and
    // the answer is a cryptographic continuation of the same channel — same place, new chain, old
    // history still readable. ⓘ Not built this round; the mechanism is in the plan.
    let (mut alice, mut bob, first, _a2, _b2, _readings) = arguing();
    let before = alice.channel_head(&chan()).unwrap();
    let ceiling = wisy_protocol::fork::EvidenceBudget::STANDARD.max_withdrawals;
    alice
        .channels
        .get_mut(&chan())
        .unwrap()
        .branches
        .force_withdrawals(ceiling);

    let yielded = bob.withdraw_at(&chan(), 2, Some(&bid(&first))).unwrap();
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

#[test]
fn a_withdrawal_that_names_a_record_is_not_one_this_engine_made() {
    // ⚠⚠ **The half of D63 that has to be *checked* rather than merely not written.** One statement
    // type carries both kinds, so `target` is `Option` — and an optional field nobody looks at is an
    // optional field somebody eventually writes a meaning into. A withdrawal naming a record is
    // either a caller inventing a preference the protocol ignores or a decoder of somebody else's
    // shape; both are refused, and the reverse — a vote with nothing to carry — is refused too.
    let (mut alice, mut bob, first, a2, _b2, _readings) = arguing();
    let honest = bob.withdraw_at(&chan(), 2, Some(&bid(&first))).unwrap();
    assert_eq!(honest.target, None, "a renunciation names nothing");

    assert_eq!(
        alice
            .accept_withdrawal(&EngineForkStatement {
                target: Some(bid(&a2)),
                ..honest.clone()
            })
            .err(),
        Some(EngineError::Invalid(
            "a withdrawal names no record, so one carrying a target is not one this engine made"
        ))
    );
    assert_eq!(
        alice
            .accept_vote(&EngineForkStatement {
                target: None,
                ..honest.clone()
            })
            .err(),
        Some(EngineError::Invalid(
            "a vote is a statement about which record to carry, and this one names none"
        ))
    );
    // ⛔ Neither one moved anything: the argument is where it was.
    assert!(alice.channel_head(&chan()).unwrap().contested);
    assert!(alice.channel_head(&chan()).unwrap().withdrawn.is_empty());

    // ⓘ And the honest statement still lands.
    alice.accept_withdrawal(&honest).unwrap();
    assert!(!alice.channel_head(&chan()).unwrap().contested);
}

#[test]
fn every_readable_branch_is_routable_including_the_rival_that_lost() {
    // ⚡⚡ **The hole this closes is on the host's side, not the engine's.** A host has to ask an
    // index for a conversation and then hand back what it gets, and it could do neither at a
    // contested height: `channelTag` is only reachable by naming an `epochId`, which two rivals
    // share — so the one call that produced the name an index is asked by *refuses* at exactly the
    // height where a second branch exists to be asked about. And `branchTag` was reachable by
    // nothing at all: `open_message` matches it internally, so a host held two branches it could
    // read and could name neither.
    // ⓘ Built out rather than taken from [`forked`], for one reason: this test restarts Alice, and a
    // second session is only her *device* if it loads the seed her first one minted.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, alice_seed) = member_and_seed(&mut alice, true);
    let bm = member_of(&mut bob, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let members = vec![am, bm];
    let first = provision(&mut alice, members.clone());
    accept(&mut alice, &first, readings.clone()).unwrap();
    accept(&mut bob, &first, readings.clone()).unwrap();

    let head = bid(&first);
    let a2 = rival(
        &mut alice,
        "chan_epoch_2",
        2,
        &first,
        &head,
        open_policy(),
        members.clone(),
    );
    let b2 = rival(
        &mut bob,
        "chan_epoch_2",
        2,
        &first,
        &head,
        open_policy(),
        members,
    );
    // ⓘ Each minter accepts only their own, so each has an uncontested tip and can send on it. The
    // messages exist before anybody holds both, which is the honest order: a fork is discovered
    // after it has been written into, never before.
    sending(&mut alice, &a2, &readings);
    sending(&mut bob, &b2, &readings);
    let from_alice = alice
        .seal_message(&chan(), &device_of(&a2, "did:plc:alice"), b"on mine")
        .unwrap();
    let from_bob = bob
        .seal_message(&chan(), &device_of(&b2, "did:plc:bob"), b"on mine")
        .unwrap();

    // Now Alice hears the rival, and holds both roots.
    accept(&mut alice, &b2, readings.clone()).unwrap();
    assert!(alice.channel_head(&chan()).unwrap().contested);

    let routes = alice.readable_branch_routes(&chan());
    let at_two: Vec<&EngineBranchRoute> = routes.iter().filter(|r| r.epoch_number == 2).collect();
    // ⚠⚠ **Two routes at one height, under one `epochId`.** Which is the requirement stated as an
    // assertion: the branch ids differ, the tags differ, and the minter-chosen name does not
    // distinguish them — so a routing table keyed on `epochId` would have held one row here and
    // lost half the channel's history.
    assert_eq!(at_two.len(), 2);
    assert_eq!(at_two[0].epoch_id, at_two[1].epoch_id);
    assert_ne!(at_two[0].branch_id, at_two[1].branch_id);
    assert_ne!(at_two[0].channel_tag, at_two[1].channel_tag);
    assert_ne!(at_two[0].branch_tag, at_two[1].branch_tag);
    // ⓘ Genesis is listed too — three roots held, three ways to reach the records under them.
    assert_eq!(routes.len(), 3);

    // ⇒ Both messages are findable by a name the host now has, and both open. The route is what a
    // host would have filed them under; the engine still selects the key schedule itself.
    for msg in [&from_alice, &from_bob] {
        assert!(
            routes.iter().any(|r| r.branch_tag == msg.branch_tag),
            "a message on a branch this engine reads is filed under a route it can name"
        );
        assert_eq!(alice.open_message(&chan(), msg).unwrap(), b"on mine");
    }

    // ⚠ **The same answer after a restart, because a route is derived and never stored.** Nothing
    // was added to the checkpoint for this: the roots and the records are already in it, and a
    // route is a function of the two. A stored copy would be a second answer able to disagree.
    let sealed = alice.export_channel_checkpoint(&chan()).unwrap();
    let mut next_session = engine("did:plc:alice", 1);
    next_session
        .load_device_key(&device_of(&a2, "did:plc:alice"), &alice_seed)
        .unwrap();
    next_session.import_channel_checkpoint(&sealed).unwrap();
    assert_eq!(next_session.readable_branch_routes(&chan()), routes);
    // ⓘ And the rival's route still reaches its root, asserted by the refusal rather than by a
    // second open: the position was spent before the checkpoint, so *already consumed* is the reply
    // that proves both halves came back — the root that answers the tag, and the chain over it.
    assert_eq!(
        next_session.open_message(&chan(), &from_bob).err(),
        Some(EngineError::Invalid(
            "this position has already been consumed"
        ))
    );

    // ⓘ And a channel this engine reads nothing of is an empty list rather than a refusal: there is
    // no secret in *how many branches somebody else's channel has*, and nothing to report about one.
    assert!(alice
        .readable_branch_routes(&founded("did:plc:mallory", "hers"))
        .is_empty());
}
