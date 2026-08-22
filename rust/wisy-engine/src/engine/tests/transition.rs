use super::*;

// --- inspect_epoch_transition --------------------------------------------
//
// Every bundle in this section is intact: each one passes `verify_epoch_bundle` before the
// transition is asked about, which is the point. A stranger's epoch is not malformed — it is
// perfectly well-formed and simply not this chain's next height.
//
// ⚠ These are the **chain rule's** tests and nothing more. What the exhibits an epoch carries were
// signed by is `accept_epoch`'s, and the boundary between the two is asserted in `admission.rs`.

#[test]
fn a_real_chain_of_two_epochs_is_accepted_and_names_the_newcomer() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);

    let alone = vec![member_of(&mut alice, true)];
    let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];

    let first = provision_at(&mut alice, 1, None, alone);
    let second = provision_at(&mut alice, 2, Some(&first), both);
    verify_epoch_bundle(&first).unwrap();
    verify_epoch_bundle(&second).unwrap();

    verify_epoch_genesis(&first, "did:plc:alice").unwrap();
    let delta = inspect_epoch_transition(&first, &second, "did:plc:alice").unwrap();
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
    assert!(delta.removed.is_empty());
}

#[test]
fn a_stranger_mints_a_valid_bundle_and_what_stops_them_is_the_door() {
    // ⚠⚠ **This test asserted a refusal and now asserts the door, and the difference is a real
    // loosening of the default.** It used to pass because `default_policy()` was `open` **plus
    // `selfAdmit: false`**, and that pair was `invite` with the signature left off — the absence of a
    // proof, promoted to a policy value. With the switch gone, `open` means what it says: Mallory
    // carrying exactly her own arrival is an ordinary portable admission (D31).
    //
    // ⓘ **The default has moved to `invite` since**, so this is no longer what a channel gets by
    // asking for nothing — it is what a channel gets by asking for `open`, which is why the helper
    // this test mints through states the door outright.
    let mut alice = engine("did:plc:alice", 1);
    let mut mallory = engine("did:plc:mallory", 9);

    let alone = vec![member_of(&mut alice, true)];
    let with_her = vec![member_of(&mut alice, true), member_of(&mut mallory, false)];

    let first = provision_at(&mut alice, 1, None, alone);
    let hers = provision_at(&mut mallory, 2, Some(&first), with_her);

    verify_epoch_bundle(&hers).unwrap();
    assert!(inspect_epoch_transition(&first, &hers, "did:plc:alice").is_ok());

    // ⛔ And bringing anybody but herself is refused whatever the door says — a stranger has no
    // standing to report another person's arrival or departure.
    let mut carol = engine("did:plc:carol", 4);
    let with_a_friend = vec![
        member_of(&mut alice, true),
        member_of(&mut carol, false),
        member_of(&mut mallory, false),
    ];
    // ⓘ The forget is the one-key rule reaching the minter herself: an engine that just minted one
    // epoch 2 refuses to hold a second, different root under the same name.
    mallory.forget_epoch(&chan(), "chan_epoch_2").unwrap();
    let greedy = provision_at(&mut mallory, 2, Some(&first), with_a_friend);
    assert_eq!(
        inspect_epoch_transition(&first, &greedy, "did:plc:alice").err(),
        Some(EngineError::Invalid(
            "a newcomer's own admission changed something besides admitting them"
        ))
    );
}

#[test]
fn a_member_cannot_promote_themselves_in_the_epoch_they_mint() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);

    let before = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
    let promoted = vec![member_of(&mut alice, true), member_of(&mut bob, true)];

    let first = provision_at(&mut alice, 1, None, before);
    let bobs = provision_at(&mut bob, 2, Some(&first), promoted);

    verify_epoch_bundle(&bobs).unwrap();
    assert_eq!(
        inspect_epoch_transition(&first, &bobs, "did:plc:alice").err(),
        Some(EngineError::Invalid("a member's role changed in a mint"))
    );
}

#[test]
fn a_departure_is_reported_rather_than_refused() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);

    let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
    let alone = vec![member_of(&mut alice, true)];

    let first = provision_at(&mut alice, 1, None, both);
    let second = provision_at(&mut alice, 2, Some(&first), alone);

    let delta = inspect_epoch_transition(&first, &second, "did:plc:alice").unwrap();
    assert_eq!(delta.removed, vec!["did:plc:bob".to_string()]);
}

#[test]
fn the_previous_epoch_is_verified_here_and_not_taken_on_trust() {
    let mut alice = engine("did:plc:alice", 1);
    let mut mallory = engine("did:plc:mallory", 9);

    let alone = vec![member_of(&mut alice, true)];
    let with_her = vec![member_of(&mut alice, true), member_of(&mut mallory, false)];

    let mut first = provision_at(&mut alice, 1, None, alone);
    let hers = provision_at(&mut mallory, 2, Some(&first), with_her);

    // The attack the caller-verifies-first contract left open: write yourself into the *previous*
    // epoch's member set and you are somebody it named. The hash and the signature over it are
    // untouched and still Alice's, so nothing but checking the predecessor catches this.
    first.member_set.push(EngineMemberSetEntry {
        did: "did:plc:mallory".into(),
        is_operator: false,
    });

    assert_eq!(
        inspect_epoch_transition(&first, &hers, "did:plc:alice").err(),
        Some(EngineError::Invalid(
            "member set does not hash to the signed memberSetHash"
        ))
    );
}

#[test]
fn a_forged_genesis_member_set_is_refused_without_a_separate_call() {
    let mut alice = engine("did:plc:alice", 1);
    let alone = vec![member_of(&mut alice, true)];
    let mut first = provision_at(&mut alice, 1, None, alone);

    first.member_set.push(EngineMemberSetEntry {
        did: "did:plc:mallory".into(),
        is_operator: true,
    });

    assert_eq!(
        verify_epoch_genesis(&first, "did:plc:alice").err(),
        Some(EngineError::Invalid(
            "member set does not hash to the signed memberSetHash"
        ))
    );
}

#[test]
fn a_first_epoch_somebody_else_minted_is_not_a_genesis() {
    let mut mallory = engine("did:plc:mallory", 9);
    let hers = vec![member_of(&mut mallory, true)];
    let first = provision_naming(
        &mut mallory,
        founded("did:plc:mallory", "chan"),
        1,
        None,
        None,
        hers,
    );

    verify_epoch_bundle(&first).unwrap();
    assert_eq!(
        verify_epoch_genesis(&first, "did:plc:alice").err(),
        Some(EngineError::Invalid(
            "the first epoch was not minted by the channel's creator"
        ))
    );
}

#[test]
fn two_channels_at_one_rkey_founded_by_two_people_are_two_channels() {
    // ⚡⚡ D10, and the denial it closes. An rkey is unique inside ONE repository, and everything
    // derived from it was global — so Mallory creating a channel of her own at the rkey of yours
    // needed no copying and no attack, just the string. Whichever genesis reached the engine first
    // took the slot and the second was refused as a creator that contradicted the anchor; run the
    // other way round, that is a stranger permanently denying you your own channel.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let mm = member_of(&mut mallory, true);
    let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    assert!(accept(&mut bob, &real, readings.clone()).unwrap().held);

    // Mallory's OWN channel, whose record happens to sit at the same rkey in her repository — and
    // naming its genesis with the epoch id of Alice's, which nothing forbids either.
    let hers = provision_naming(
        &mut mallory,
        founded("did:plc:mallory", "chan"),
        1,
        None,
        None,
        vec![mm.clone(), bm.clone()],
    );
    let resolved = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
    assert!(
        bob.accept_epoch(EngineAcceptParams {
            next: hers,
            founded_by: "did:plc:mallory".into(),
            resolved,
            exclusion: EngineExclusion::nobody(),
        })
        .unwrap()
        .held
    );

    // Two chains, two heads, two roots — and neither can be reached under the other's name.
    let hers_id = founded("did:plc:mallory", "chan");
    assert_eq!(bob.channel_head(&chan()).unwrap().channel, chan());
    assert_eq!(bob.channel_head(&hers_id).unwrap().channel, hers_id);
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(bob.holds_epoch(&hers_id, "chan_epoch_1").unwrap());
    sending(&mut alice, &real, &readings);
    let msg = alice
        .seal_message(
            &chan(),
            &device_of(&real, "did:plc:alice"),
            b"still reachable",
        )
        .unwrap();
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still reachable");
    assert!(bob.open_message(&hers_id, &msg).is_err());
}
