use super::*;

// --- sealing a value to yourself ----------------------------------------

#[test]
fn a_self_index_value_comes_back_on_a_new_engine_from_the_same_scalar() {
    // The claim the whole primitive exists for: restore the identity somewhere that has never
    // seen this channel, and the address on your own record still reads.
    let sealed = engine("did:plc:a", 1)
        .seal_self_index("at://did:plc:a/coll/rkey")
        .unwrap();
    assert_eq!(
        engine("did:plc:a", 1).open_self_index(&sealed).unwrap(),
        "at://did:plc:a/coll/rkey"
    );
}

#[test]
fn another_identity_cannot_open_a_self_index_value() {
    let sealed = engine("did:plc:a", 1)
        .seal_self_index("at://did:plc:a/coll/rkey")
        .unwrap();
    assert!(engine("did:plc:b", 2).open_self_index(&sealed).is_err());
}

#[test]
fn a_malformed_self_index_envelope_is_refused_rather_than_panicking() {
    let e = engine("did:plc:a", 1);
    let short = EngineSealedField {
        iv: b64(&[0u8; 8]),
        ciphertext: b64(&[0u8; 32]),
        key_version: None,
    };
    assert_eq!(
        e.open_self_index(&short).err(),
        Some(EngineError::Invalid("a sealed field iv must be 12 bytes"))
    );
}
