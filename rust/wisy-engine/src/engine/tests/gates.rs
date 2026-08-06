use super::*;

// --- admission gates ----------------------------------------------------

#[test]
fn epoch_code_gate_admits_a_joiner_through_the_engine() {
    let mut alice = engine("did:plc:alice", 1);
    let am = member_of(&mut alice, true);
    let readings = vec![reading_of(&alice, &am)];
    let bundle = provision(&mut alice, vec![am]);

    // Alice mints a one-time code gate from the held epoch; Bob redeems it — and holds nothing
    // yet — the redemption proved the code, and nothing has vouched for the key inside.
    let gate = alice
        .build_epoch_code_gate(&chan(), "chan_epoch_1", "J4K7-Q2ZP")
        .unwrap();
    let mut bob = engine("did:plc:bob", 2);
    assert_eq!(
        bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &gate, "J4K7-Q2ZP")
            .err(),
        Some(EngineError::Invalid(
            "this epoch is not the accepted head of that channel, so nothing can vouch for the key"
        ))
    );

    // ⚡ Accepting the epoch first is the whole of it, and it costs a joiner nothing: a non-member
    // accepts every epoch and holds none. Now the epoch's own commitment can vouch, and does.
    assert!(!accept(&mut bob, &bundle, readings.clone()).unwrap().held);
    bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &gate, "J4K7-Q2ZP")
        .unwrap();
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));

    // Proof the key is right: Alice's message opens for Bob.
    sending(&mut alice, &bundle, &readings);
    let msg = alice
        .seal_message(
            &chan(),
            "chan_epoch_1",
            &device_of(&bundle, "did:plc:alice"),
            b"code-gate hi",
        )
        .unwrap();
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"code-gate hi");

    // A wrong code fails closed — ⓘ before the epoch is even consulted, so a joiner who mistypes
    // learns that and not "accept the chain first".
    let mut mallory = engine("did:plc:mallory", 9);
    assert_eq!(
        mallory
            .redeem_epoch_code_gate(&chan(), "chan_epoch_1", &gate, "WRONG")
            .err(),
        Some(EngineError::Crypto("decryption failed"))
    );
    assert!(!mallory.holds_epoch(&chan(), "chan_epoch_1"));
}

#[test]
fn question_gate_admits_a_joiner_through_the_engine() {
    let mut alice = engine("did:plc:alice", 1);
    let am = member_of(&mut alice, true);
    let readings = vec![reading_of(&alice, &am)];
    let bundle = provision(&mut alice, vec![am]);

    // Channel mints a question-gate; Alice wraps the held epoch for its public key (no answer).
    let q = create_question_gate("favorite color?blue").unwrap();
    let env = alice
        .wrap_epoch_for_gate(&chan(), "chan_epoch_1", &q.gate_public)
        .unwrap();

    // Bob walks the chain first, so the epoch is his accepted head and its commitment can vouch.
    let mut bob = engine("did:plc:bob", 2);
    assert!(!accept(&mut bob, &bundle, readings.clone()).unwrap().held);
    bob.redeem_question_gate(
        &chan(),
        "chan_epoch_1",
        &env,
        &q.wrapped_private,
        "favorite color?blue",
    )
    .unwrap();
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
    sending(&mut alice, &bundle, &readings);
    let msg = alice
        .seal_message(
            &chan(),
            "chan_epoch_1",
            &device_of(&bundle, "did:plc:alice"),
            b"answer-gate hi",
        )
        .unwrap();
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"answer-gate hi");

    // A wrong answer never recovers the gate key.
    let mut mallory = engine("did:plc:mallory", 9);
    assert_eq!(
        mallory
            .redeem_question_gate(&chan(), "chan_epoch_1", &env, &q.wrapped_private, "red")
            .err(),
        Some(EngineError::Crypto("decryption failed"))
    );
    assert!(!mallory.holds_epoch(&chan(), "chan_epoch_1"));
}

#[test]
fn a_forged_gate_key_cannot_bar_the_real_one() {
    // ⚡⚡ The lockout this closes. A gate envelope is signed by nobody, so Mallory wraps a key of
    // her own choosing under a code and points it at Alice's channel and epoch — nothing in the
    // envelope stops her naming them. Held on the redeemer's say-so, her key takes the slot and
    // the one-key rule then refuses the real root **for ever**, for the price of one record.
    let mut alice = engine("did:plc:alice", 1);
    let am = member_of(&mut alice, true);
    let readings = vec![reading_of(&alice, &am)];
    let bundle = provision(&mut alice, vec![am]);
    let real = alice
        .build_epoch_code_gate(&chan(), "chan_epoch_1", "J4K7-Q2ZP")
        .unwrap();

    // Mallory's own channel, her own root, offered under Alice's coordinates.
    let mut mallory = engine("did:plc:mallory", 9);
    let hers = member_of(&mut mallory, true);
    mallory
        .provision_epoch(EngineProvisionParams {
            channel: founded("did:plc:mallory", "hers"),
            epoch_id: "hers_epoch_1".into(),
            bundle_rkey: RKEY.into(),
            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_bundle_cid: None,
            created_at: NOW,
            policy: default_policy(),
            members: vec![hers],
        })
        .unwrap();
    let trap = mallory
        .build_epoch_code_gate(
            &founded("did:plc:mallory", "hers"),
            "hers_epoch_1",
            "COME-ON-IN",
        )
        .unwrap();

    // Bob accepts the honest chain, then falls for the trap. The epoch's own commitment is what
    // answers, so the forgery is refused where it is offered — it never reaches the slot.
    let mut bob = engine("did:plc:bob", 2);
    assert!(!accept(&mut bob, &bundle, readings.clone()).unwrap().held);
    assert_eq!(
        bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &trap, "COME-ON-IN")
            .err(),
        Some(EngineError::Invalid(
            "a redeemed gate key does not commit to this epoch"
        ))
    );
    assert!(!bob.holds_epoch(&chan(), "chan_epoch_1"));

    // ⚡⚡ And nothing was barred: the real code still works afterwards. ⓘ The order matters as a
    // test — under hold-on-redemption this line is where the lockout showed itself.
    bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &real, "J4K7-Q2ZP")
        .unwrap();
    assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
    sending(&mut alice, &bundle, &readings);
    let msg = alice
        .seal_message(
            &chan(),
            "chan_epoch_1",
            &device_of(&bundle, "did:plc:alice"),
            b"still here",
        )
        .unwrap();
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still here");

    // ⚠ And a forgery cannot make an honest epoch's *acceptance* fail either, which an earlier
    // draft allowed: a refused gate is the gate's fault, and the chain never hears about it.
    let mut carol = engine("did:plc:carol", 4);
    assert_eq!(
        carol
            .redeem_epoch_code_gate(&chan(), "chan_epoch_1", &trap, "COME-ON-IN")
            .err(),
        Some(EngineError::Invalid(
            "this epoch is not the accepted head of that channel, so nothing can vouch for the key"
        ))
    );
    let mut alice_again = engine("did:plc:alice", 1);
    let am2 = member_of(&mut alice_again, true);
    let readings2 = vec![reading_of(&alice_again, &am2)];
    let bundle2 = provision(&mut alice_again, vec![am2]);
    assert!(!accept(&mut carol, &bundle2, readings2).unwrap().held);
}
