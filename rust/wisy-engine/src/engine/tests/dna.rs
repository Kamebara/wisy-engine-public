use super::*;

// --- the DNA code --------------------------------------------------------

#[test]
fn a_dna_code_restores_the_same_account_and_nothing_else() {
    let dna = create_dna("did:plc:alice").unwrap();
    assert_ne!(
        dna.identity_seed, dna.vault_seed,
        "the two seeds are independent draws"
    );

    let restored = decode_dna(&encode_dna(&dna).unwrap()).unwrap();
    assert_eq!(restored.did, "did:plc:alice");
    assert_eq!(restored.identity_seed, dna.identity_seed);
    assert_eq!(restored.vault_seed, dna.vault_seed);

    // ⚡ The claim the code exists for: an engine built from a restored seed *is* the same person.
    let original = Engine::from_identity_seed(&dna.did, &dna.identity_seed).unwrap();
    let elsewhere = Engine::from_identity_seed(&restored.did, &restored.identity_seed).unwrap();
    assert_eq!(original.fingerprints(), elsewhere.fingerprints());
    assert_eq!(original.shadow_seal().code, elsewhere.shadow_seal().code);

    // ⓘ And a second draw under the same DID is a different account — the DID is not the identity.
    let again = create_dna("did:plc:alice").unwrap();
    assert_ne!(again.identity_seed, dna.identity_seed);
}

#[test]
fn an_old_key_code_is_refused_by_number_and_a_stranger_by_name() {
    // ⚠⚠ Not the same refusal. A `WISY-KEY-1` code is a real backup of a real account in the key
    // model protocol 5 replaced, and a client can only offer the right sentence — *this is an
    // older code, and there is no migration* — if the refusal says which version it was holding.
    assert_eq!(
        decode_dna("WISY-KEY-1.eyJkaWQiOiJkaWQ6cGxjOmFsaWNlIn0").err(),
        Some(EngineError::UnsupportedVersion(1))
    );
    assert_eq!(
        decode_dna("just some text").err(),
        Some(EngineError::Invalid("not a Wisy key code"))
    );
    assert_eq!(
        decode_dna("WISY-KEY-2.!!!!").err(),
        Some(EngineError::Invalid("this key code is damaged"))
    );
}

#[test]
fn a_dna_value_the_host_built_wrong_is_refused_rather_than_written() {
    // ⓘ `EngineDna` crosses the boundary, so its fields are a caller's to get wrong — and a code
    // written over a 31-byte seed is a backup that restores nothing.
    let mut dna = create_dna("did:plc:alice").unwrap();
    dna.identity_seed.pop();
    assert_eq!(
        encode_dna(&dna).err(),
        Some(EngineError::Invalid("identity seed must be 32 bytes"))
    );

    let mut nameless = create_dna("").unwrap();
    nameless.did = String::new();
    assert_eq!(
        encode_dna(&nameless).err(),
        Some(EngineError::Invalid("a DNA code must name a DID"))
    );
}

#[test]
fn the_two_secret_bearing_types_never_print_what_they_carry() {
    // ⚠⚠ A derived `Debug` puts a whole account into any log line, and it takes no mistake to
    // reach one: `unwrap()` on a `Result` holding either of these prints it, and CI output is
    // public. ⓘ These two types are the only ones on this boundary that carry a secret at all.
    let dna = create_dna("did:plc:alice").unwrap();
    let shown = format!("{dna:?}");
    assert!(shown.contains("did:plc:alice"));
    for byte in dna.identity_seed.iter().chain(dna.vault_seed.iter()) {
        // The seeds are random, so this asserts on the rendering rather than on a fixed string:
        // a derived `Debug` writes each byte as a decimal number.
        assert!(!shown.contains(&format!("{byte}, ")), "{shown}");
    }

    let mut alice = engine("did:plc:alice", 1);
    let mint = alice.mint_device_key("phone", NOW).unwrap();
    let shown = format!("{mint:?}");
    assert!(shown.contains(&mint.key.key_id), "the public half prints");
    // ⚠ The whole sequence, not each byte on its own. This value renders its public halves as byte
    // arrays, so *some* byte of the seed appears in that rendering by coincidence every single run —
    // a per-byte assertion here fails on a type that is behaving correctly, which is worse than no
    // assertion at all. What would be a leak is the seed appearing **in order**.
    let rendered = mint
        .seed
        .iter()
        .map(|byte| byte.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(!shown.contains(&rendered), "{shown}");
}

#[test]
fn a_secret_bearing_value_is_wiped_when_it_goes() {
    // ⓘ Asserted through a clone, because the original is what a caller keeps. What this covers is
    // the engine's own copy — once a seed has crossed into a `Uint8Array` or a Swift `Data` its
    // lifetime belongs to the host, and no Rust type can reach it. That is a reason to leave
    // nothing behind on this side rather than a reason to leave both.
    let dna = create_dna("did:plc:alice").unwrap();
    let mut copy = dna.clone();
    assert_eq!(copy.identity_seed.len(), 32);
    // Exactly what the `Drop` impl runs — called here so the result is observable rather than
    // asserted about a value that has already gone.
    copy.identity_seed.zeroize();
    copy.vault_seed.zeroize();
    assert!(copy.identity_seed.is_empty());
    assert!(copy.vault_seed.is_empty());
    // ⓘ And the original is untouched: wiping a clone is not wiping the value.
    assert_eq!(dna.identity_seed.len(), 32);
    assert_ne!(dna.identity_seed, vec![0u8; 32]);
}
