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
    assert!(alice.holds_epoch(&chan(), "chan_epoch_1"));
    alice.forget_epoch(&chan(), "chan_epoch_1");
    assert!(!alice.holds_epoch(&chan(), "chan_epoch_1"));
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
