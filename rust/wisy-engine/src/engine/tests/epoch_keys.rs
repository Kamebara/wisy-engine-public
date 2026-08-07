use super::*;

#[test]
fn message_needs_the_held_key() {
    let mut alice = engine("did:plc:alice", 1);
    // No epoch provisioned/unwrapped yet.
    assert_eq!(
        alice
            .seal_message(&chan(),"dev", b"x")
            .unwrap_err(),
        EngineError::Invalid(
            "this channel has no canonical record to send on: its chain is contested, or nothing has been accepted"
        )
    );
}

#[test]
fn epoch_ref_roundtrip_through_engine() {
    let mut alice = engine("did:plc:alice", 1);
    let members = vec![member_of(&mut alice, true)];
    provision(&mut alice, members);
    let reference = EngineEpochRef {
        channel: chan(),
        epoch_id: "chan_epoch_1".into(),
        epoch_number: 1,
        previous_epoch_id: None,
    };
    let env = alice
        .encrypt_epoch_ref(&chan(), "chan_epoch_1", &reference)
        .unwrap();
    assert_eq!(
        alice
            .decrypt_epoch_ref(&chan(), "chan_epoch_1", &env)
            .unwrap(),
        reference
    );
}

#[test]
fn forget_epoch_drops_the_key() {
    let mut alice = engine("did:plc:alice", 1);
    let members = vec![member_of(&mut alice, true)];
    provision(&mut alice, members);
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    alice.forget_epoch(&chan(), "chan_epoch_1").unwrap();
    assert!(!alice.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert_eq!(
        alice
            .seal_message(&chan(),"dev", b"x")
            .unwrap_err(),
        EngineError::Invalid(
            "this channel has no canonical record to send on: its chain is contested, or nothing has been accepted"
        )
    );
}

#[test]
fn a_promotion_never_overwrites_a_destination_it_has_not_compared() {
    // ⚠⚠ **The one refusal guarding `epoch_keys` was unreachable from the one path that moves an
    // entry across it.** A minter holds its root under the name it chose, and the first acceptance
    // that supplies an address promotes it. That promotion *inserted first*, so it overwrote whatever
    // the address already held — and the *"an epoch has one key"* check below then compared the
    // incoming root against the copy the promotion had just written, agreed with itself, and passed.
    let mut alice = engine("did:plc:alice", 1);
    let members = vec![member_of(&mut alice, true)];
    let first = provision(&mut alice, members);
    let at = branch_id_of(&first).unwrap();
    // ⓘ A channel of its own, so this is about the two slots and nothing else.
    let ch = founded("did:plc:zed", "z");
    let published = Zeroizing::new([1u8; EPOCH_KEY_LEN]);
    let pending = Zeroizing::new([2u8; EPOCH_KEY_LEN]);

    alice
        .hold(&ch, "E", published.clone(), Some((&at, &first)))
        .unwrap();
    alice.hold(&ch, "E", pending.clone(), None).unwrap();

    // The promotion now wants to move `pending` onto an address already holding a different root.
    assert_eq!(
        alice
            .hold(&ch, "E", pending.clone(), Some((&at, &first)))
            .unwrap_err(),
        EngineError::Invalid("a different key is already held for this epoch"),
        "the refusal is reachable, which is what it was not"
    );
    // ⇒ And **both** slots are exactly as they were: a refusal that had already moved a key is the
    // shape this engine has paid for once already.
    let at_published = alice.epoch_keys[&(ch.clone(), EpochSlot::Published(at.clone()))]
        .root
        .clone();
    let at_pending = alice.epoch_keys[&(ch.clone(), EpochSlot::Pending("E".into()))]
        .root
        .clone();
    assert_eq!(at_published.as_slice(), published.as_slice());
    assert_eq!(at_pending.as_slice(), pending.as_slice());
}

#[test]
fn an_answer_is_never_invented_for_a_record_this_engine_does_not_hold() {
    // ⚡ Every caller has just adopted or just looked up the record it names, so this cannot happen —
    // and *cannot happen* was being backed by returning an `AcceptedRecord` with an empty `epochId`,
    // no delta and nobody confirmed. That value is indistinguishable from a real acceptance that
    // established nothing, so the day the impossible happened the caller would have been handed a
    // well-formed lie instead of an error.
    let mut alice = engine("did:plc:alice", 1);
    let members = vec![member_of(&mut alice, true)];
    provision(&mut alice, members);
    assert_eq!(
        alice.answer(&chan(), "bafy-never-accepted").unwrap_err(),
        EngineError::Invalid(
            "this engine holds no accepted record under the branch id it was asked to answer for"
        )
    );
}

#[test]
fn a_seed_of_the_wrong_length_is_rejected() {
    // ⓘ The only refusal left in the constructor. A 32-byte seed is never out of range — the P-256
    // scalar is drawn from it by rejection sampling rather than handed in — so what a caller can
    // still get wrong is the length, and nothing else.
    assert_eq!(
        Engine::from_identity_seed("did:plc:x", &[0u8; 16]).err(),
        Some(EngineError::Invalid("identity seed must be 32 bytes"))
    );
    assert!(Engine::from_identity_seed("did:plc:x", &[0u8; 32]).is_ok());
}
