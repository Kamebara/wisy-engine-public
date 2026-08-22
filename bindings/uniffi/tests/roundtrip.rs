//! Native round-trip tests for the UniFFI binding.
//!
//! The exported functions are ordinary Rust functions, so they run in-process here — no Swift/Kotlin
//! toolchain needed. Each test builds the engine DTOs, serializes them to the exact JSON a foreign
//! caller would send, drives the binding, and parses the JSON it returns: the same marshalling path
//! the mobile app exercises, minus the language bridge (which UniFFI generates and CI bindgen-checks).

use wisy_engine::{
    EngineAcceptParams, EngineAcceptedEpoch, EngineBundle, EngineChannelHead,
    EngineChannelIdentity, EngineDeviceKey, EngineDeviceKeyMint, EngineExclusion,
    EngineFingerprints, EngineMember, EngineProvisionParams, EngineRecoveryFault,
    EngineResolvedIdentity, EngineSealedQuote,
};
use wisy_engine::{
    EngineSpaceGenesis, EngineSpaceManager, EngineSpacePolicyDraft, EngineSpaceProfileDraft,
};
use wisy_uniffi::{
    derive_channel_ref, space_policy_head, space_policy_id, space_profile_current,
    verify_epoch_bundle, verify_identity_record, verify_identity_successor, verify_space_genesis,
    verify_space_policy, verify_space_profile, Engine,
};

/// A deterministic 32-byte `identitySeed` (same helper shape as the Node smoke suite).
fn identity_seed(seed: u8) -> Vec<u8> {
    (0u8..32).map(|i| i.wrapping_add(seed)).collect()
}

const NOW: u64 = 1_721_800_000_000;

/// The founder of the channel these tests use. ⓘ A channel is `(foundedBy, channelId)` and crosses
/// this bridge as its two strings — see the binding's `channel_of` for why not as JSON (D10).
const ALICE: &str = "did:plc:alice";

/// Build the single-member provision params for `engine` as JSON, ready for `provision_epoch`.
///
/// ⓘ Minting the device key here is part of the path under test: the seed crosses the bridge as
/// Base64 inside the returned JSON, and the package that names it goes straight back in as a member's
/// `deviceKeys`.
fn provision_json(engine: &Engine) -> String {
    let mint: EngineDeviceKeyMint =
        serde_json::from_str(&engine.mint_device_key("dev".to_string(), NOW).unwrap()).unwrap();
    let params = EngineProvisionParams {
        channel: EngineChannelIdentity {
            founded_by: ALICE.to_string(),
            channel_id: "chan".to_string(),
        },
        epoch_id: "ep1".to_string(),
        epoch_number: 1,
        previous_epoch_id: None,
        previous_member_set_hash: None,
        previous_branch_id: None,
        created_at: NOW,
        policy: serde_json::from_str(&wisy_uniffi::default_policy().unwrap()).unwrap(),
        members: vec![EngineMember {
            did: engine.did(),
            is_operator: true,
            identity_record_id: record_id(engine, 1, std::slice::from_ref(&mint.key)),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        }],
        admissions: vec![],
        renewals: vec![],
    };
    serde_json::to_string(&params).unwrap()
}

// ⚡ The catalog crossing the bridge unchanged. What this adds over the Rust test is exactly that —
// the bytes are the same core's, so what could differ is the marshalling, and a catalog that arrives
// reordered or with a truncated field would be a spec a foreign caller cannot be held to.
#[test]
fn the_conformance_catalog_crosses_the_bridge_unchanged() {
    let want: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/kat/catalog.json")).unwrap();
    let got: serde_json::Value =
        serde_json::from_str(&wisy_uniffi::conformance_catalog().unwrap()).unwrap();
    assert_eq!(got, want);
}

// The DNA code across the bridge: a code written on one side restores the same account on the other,
// and an old code comes back as a version rather than as damage.
#[test]
fn a_dna_code_crosses_the_bridge_and_an_old_one_is_refused_by_number() {
    let dna_json = wisy_uniffi::create_dna("did:plc:alice".to_string()).unwrap();
    let dna: serde_json::Value = serde_json::from_str(&dna_json).unwrap();
    assert_eq!(dna["did"], "did:plc:alice");

    let code = wisy_uniffi::encode_dna(dna_json).unwrap();
    assert!(code.starts_with("WISY-KEY-2."));
    let restored: serde_json::Value =
        serde_json::from_str(&wisy_uniffi::decode_dna(code).unwrap()).unwrap();
    assert_eq!(restored, dna);

    // ⚠⚠ The message a person is shown depends on this crossing as a version and not as a parse error.
    let refused = wisy_uniffi::decode_dna("WISY-KEY-1.eyJkaWQiOiJ4In0".to_string()).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("unsupported protocol version: 1"),
        "{refused}"
    );
}

// Full marshalling path AND OS randomness (provision mints a fresh epoch key): provision an epoch for
// a single member, seal a message, round-trip the sealed JSON, and open it back to plaintext.
#[test]
fn provision_and_message_round_trip() {
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(1)).unwrap();

    let bundle_json = alice.provision_epoch(provision_json(&alice)).unwrap();
    let bundle: EngineBundle = serde_json::from_str(&bundle_json).unwrap();
    assert_eq!(bundle.epoch_id, "ep1");
    assert_eq!(bundle.created_by, alice.did());
    assert_eq!(bundle.signature.len(), 64, "signature crosses as raw bytes");
    assert!(alice
        .holds_epoch(ALICE.to_string(), "chan".to_string(), "ep1".to_string())
        .unwrap());

    // ⚡ And a minted epoch is not yet a sendable one, which crosses as a named refusal rather than as
    // a panic or a silent nothing: a message is sealed on the address of the record the epoch was
    // accepted at, and that record does not exist until it is published and read back (D57). The
    // round trip itself lives in `epoch_accept_...` below, where an engine has accepted something.
    let refused = alice
        .seal_message(
            ALICE.to_string(),
            "chan".to_string(),
            "devA".to_string(),
            b"through uniffi".to_vec(),
        )
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("no canonical record to send on"),
        "{refused}"
    );
}

// The identity record round-trips through JSON and verifies; the returned fingerprints match the engine.
/// ⚡⚡ A Space across the bridge: the founder's copy and a copy that has been through the wire encoding
/// derive **one** id, and a single moved byte is refused rather than renamed.
#[test]
fn a_space_is_founded_and_replicated_across_the_bridge() {
    let founder =
        Engine::from_identity_seed("did:plc:founder".to_string(), identity_seed(21)).unwrap();
    let manager =
        Engine::from_identity_seed("did:plc:manager".to_string(), identity_seed(22)).unwrap();

    let genesis_json = founder
        .found_space("2026-08-13T00:00:00.000Z".to_string())
        .unwrap();
    let space_id = verify_space_genesis(genesis_json.clone()).unwrap();
    assert_eq!(space_id.len(), 52);

    // The copy a participant stores, after a JSON round trip.
    let replica: EngineSpaceGenesis = serde_json::from_str(&genesis_json).unwrap();
    let restored = serde_json::to_string(&replica).unwrap();
    assert_eq!(verify_space_genesis(restored).unwrap(), space_id);

    let mut tampered = replica.clone();
    tampered.created_at = "2026-08-13T00:00:00.001Z".to_string();
    assert!(verify_space_genesis(serde_json::to_string(&tampered).unwrap()).is_err());

    let draft = |seq: u64| {
        serde_json::to_string(&EngineSpaceProfileDraft {
            space_id: space_id.clone(),
            seq,
            updated_at: "2026-08-13T00:00:01.000Z".to_string(),
            name: "Kamebara".to_string(),
            description: None,
            logo: None,
            about: None,
            cover: None,
            accent: None,
            tags: Vec::new(),
            language: None,
            listed: true,
            filing: None,
        })
        .unwrap()
    };

    // ⓘ No founder transition has been signed for this Space, so every call below hands in an empty
    // succession — which is the ordinary case and says *the genesis key still holds it*.
    let unmoved = "[]".to_string();
    // ⛔⛔ The founder's identity line — one record here, because this account has never rotated. It is
    // what a read comes back `current` under. Without it the answer is `unknown`: the record still
    // stands on its own signature, and what is missing is any claim about the account.
    let line = format!(
        "[{}]",
        founder
            .sign_identity_record(
                "2026-08-13T00:00:00.000Z".to_string(),
                None,
                serde_json::json!({ "identitySeq": 1, "keys": [] }).to_string(),
            )
            .unwrap()
    );
    let unread = "[]".to_string();

    let mine = founder.sign_space_profile(draft(1)).unwrap();
    assert_eq!(
        verify_space_profile(
            mine.clone(),
            genesis_json.clone(),
            None,
            unmoved.clone(),
            line.clone(),
            None,
        )
        .unwrap(),
        "current",
    );
    // ⛔⛔ A caller that has not read the founder's identity has not read the Space — and *not reading*
    // is not the same as *being told no*. A Space outlives its founder, so an identity server that is
    // simply down must not take it off the screen; what is withheld is the word, not the record.
    assert_eq!(
        verify_space_profile(
            mine.clone(),
            genesis_json.clone(),
            None,
            unmoved.clone(),
            unread.clone(),
            None,
        )
        .unwrap(),
        "unknown",
    );

    // A stranger cannot speak for the Space until the founder's policy names their key.
    let theirs = manager.sign_space_profile(draft(2)).unwrap();
    assert!(verify_space_profile(
        theirs.clone(),
        genesis_json.clone(),
        None,
        unmoved.clone(),
        line.clone(),
        None,
    )
    .is_err());

    let policy = founder
        .sign_space_policy(
            serde_json::to_string(&EngineSpacePolicyDraft {
                space_id: space_id.clone(),
                prev: None,
                updated_at: "2026-08-13T00:00:03.000Z".to_string(),
                managers: vec![EngineSpaceManager {
                    did: "did:plc:manager".to_string(),
                    signing_public: manager.signing_public(),
                }],
            })
            .unwrap(),
        )
        .unwrap();
    verify_space_policy(
        policy.clone(),
        genesis_json.clone(),
        format!("[{policy}]"),
        unmoved.clone(),
        line.clone(),
        None,
    )
    .unwrap();
    verify_space_profile(
        theirs.clone(),
        genesis_json.clone(),
        Some(policy.clone()),
        unmoved.clone(),
        line.clone(),
        None,
    )
    .unwrap();

    // ⚡⚡ Two managers answering one parent is a fork, and both records are admissible. What must not
    // depend on anything is which of them a reader lands on — so the same set is walked in both
    // orders and the answer compared.
    let child = |engine: &Engine, at: &str| {
        engine
            .sign_space_policy(
                serde_json::to_string(&EngineSpacePolicyDraft {
                    space_id: space_id.clone(),
                    prev: Some(space_policy_id(policy.clone()).unwrap()),
                    updated_at: at.to_string(),
                    managers: vec![],
                })
                .unwrap(),
            )
            .unwrap()
    };
    let mine_next = child(&founder, "2026-08-13T01:00:00.000Z");
    let theirs_next = child(&manager, "2026-08-13T01:00:01.000Z");
    let held = |a: &str, b: &str, c: &str| format!("[{a},{b},{c}]");
    assert_eq!(
        space_policy_head(
            genesis_json.clone(),
            held(&policy, &mine_next, &theirs_next),
            unmoved.clone(),
            line.clone(),
            None,
        )
        .unwrap(),
        space_policy_head(
            genesis_json.clone(),
            held(&theirs_next, &mine_next, &policy),
            unmoved.clone(),
            line.clone(),
            None,
        )
        .unwrap(),
        "a fork must not be settled by which copy was read first"
    );

    // And the same for a pair of rival display revisions.
    let rival = manager.sign_space_profile(draft(2)).unwrap();
    assert_eq!(
        space_profile_current(format!("[{mine},{rival}]")).unwrap(),
        space_profile_current(format!("[{rival},{mine}]")).unwrap(),
    );
    let _ = theirs;
}

#[test]
fn identity_record_signs_and_verifies() {
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(2)).unwrap();

    // The device key crosses the boundary as JSON and comes back inside the record it was listed in.
    let mint_json = alice
        .mint_device_key("phone".to_string(), 1_721_800_000_000)
        .unwrap();
    let mint: serde_json::Value = serde_json::from_str(&mint_json).unwrap();
    // ⓘ An array of 32 numbers, not a string. This binding hands the seed over as JSON, so
    // `serde_bytes` has no `Uint8Array` to become here and renders a sequence — which is the same
    // 32 bytes a Swift host decodes into `Data`, and the reason to assert the length rather than
    // merely that something is there.
    assert_eq!(mint["seed"].as_array().map(Vec::len), Some(32));
    let devices_json = serde_json::json!({ "identitySeq": 1, "keys": [mint["key"].clone()] });

    let record_json = alice
        .sign_identity_record(
            "2026-07-25T00:00:00.000Z".to_string(),
            Some("alice".to_string()),
            devices_json.to_string(),
        )
        .unwrap();
    let verified_json = verify_identity_record(record_json).unwrap();

    let verified: EngineFingerprints = serde_json::from_str(&verified_json).unwrap();
    let expected: EngineFingerprints =
        serde_json::from_str(&alice.fingerprints().unwrap()).unwrap();
    assert_eq!(verified, expected);
}

// ⚠⚠ A succession is a claim about two records, so it crosses as two. No single record can settle it:
// anyone can sign a valid rotation proof with their own key and write somebody else's fingerprint
// beside it, and a Swift caller must reach for this rather than compare four fields itself.
#[test]
fn a_succession_verifies_across_two_records_and_a_stranger_is_not_a_predecessor() {
    let old = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(11)).unwrap();
    let next = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(12)).unwrap();
    let mallory =
        Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(13)).unwrap();
    let rotated_at = "2026-07-25T01:00:00.000Z".to_string();
    let devices = |n: u64| serde_json::json!({ "identitySeq": n, "keys": [] }).to_string();
    let next_fp: EngineFingerprints = serde_json::from_str(&next.fingerprints().unwrap()).unwrap();

    let previous = old
        .sign_identity_record("2026-07-25T00:00:00.000Z".to_string(), None, devices(1))
        .unwrap();
    let rotated = |proof: String| {
        next.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z".to_string(),
            None,
            rotated_at.clone(),
            proof,
            devices(2),
        )
        .unwrap()
    };

    let real = rotated(
        old.attest_successor(next_fp.identity.clone(), rotated_at.clone())
            .unwrap(),
    );
    let verified: EngineFingerprints =
        serde_json::from_str(&verify_identity_successor(previous.clone(), real).unwrap()).unwrap();
    assert_eq!(verified, next_fp);

    // Mallory's own key attests to the same successor; her record is perfectly valid on its own, and
    // it is not the record `previous` names.
    let forged = rotated(
        mallory
            .attest_successor(next_fp.identity.clone(), rotated_at.clone())
            .unwrap(),
    );
    verify_identity_record(forged.clone()).unwrap();
    assert!(verify_identity_successor(previous, forged).is_err());
}

// A bundle survives the JSON crossing intact and verifies; a member set edited on the far side does
// not. The edit is the one that matters — the member set decides who may mint the next epoch, and the
// signature covers only its hash, so nothing but the recomputation catches this.
#[test]
fn epoch_bundle_verifies_and_a_swapped_member_set_does_not() {
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(5)).unwrap();
    let bundle_json = alice.provision_epoch(provision_json(&alice)).unwrap();
    verify_epoch_bundle(bundle_json.clone()).unwrap();

    let mut bundle: EngineBundle = serde_json::from_str(&bundle_json).unwrap();
    bundle.member_set[0].did = "did:plc:mallory".to_string();
    assert!(verify_epoch_bundle(serde_json::to_string(&bundle).unwrap()).is_err());
}

// Wrong key fails closed: a second identity cannot open a message of Alice's channel, because no root
// it holds answers the tag the message was filed under.
#[test]
fn non_member_cannot_open_foreign_epoch() {
    let sealed_json = serde_json::json!({
        "branchTag": "a-tag-mallory-holds-no-root-for",
        "senderDid": "did:plc:alice",
        "senderKeyId": "a-key-id",
        "pos": 0,
        "iv": vec![0u8; 12],
        "ciphertext": vec![1u8, 2, 3],
        "signature": vec![0u8; 64],
    })
    .to_string();

    let mallory =
        Engine::from_identity_seed("did:plc:mallory".to_string(), identity_seed(9)).unwrap();
    assert!(mallory
        .open_message(ALICE.to_string(), "chan".to_string(), sealed_json)
        .is_err());
}

/// This identity's record as a reader would have fetched it — the record itself crosses the bridge,
/// and the engine derives every acceptance fact from what verifies.
/// The record id a minter cites for one member — derived from the record that member would sign, and
/// never from where anybody fetched it (D64).
/// The branch id of this channel's accepted head — what the next epoch names as its predecessor.
fn head_of(engine: &Engine) -> String {
    let head: EngineChannelHead = serde_json::from_str(
        &engine
            .channel_head(ALICE.to_string(), "chan".to_string())
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    head.branch_id
}

fn record_id(engine: &Engine, seq: u64, keys: &[EngineDeviceKey]) -> String {
    wisy_uniffi::identity_record_id(signed_record(engine, seq, keys)).unwrap()
}

fn signed_record(engine: &Engine, seq: u64, keys: &[EngineDeviceKey]) -> String {
    let devices = serde_json::json!({
        "identitySeq": seq,
        "keys": serde_json::to_value(keys).unwrap(),
    });
    engine
        .sign_identity_record(
            "2026-07-25T00:00:00.000Z".to_string(),
            None,
            devices.to_string(),
        )
        .unwrap()
}

fn reading(engine: &Engine, keys: &[EngineDeviceKey]) -> EngineResolvedIdentity {
    let devices = serde_json::json!({
        "identitySeq": 1,
        "keys": serde_json::to_value(keys).unwrap(),
    });
    let record_json = engine
        .sign_identity_record(
            "2026-07-25T00:00:00.000Z".to_string(),
            None,
            devices.to_string(),
        )
        .unwrap();
    EngineResolvedIdentity {
        record: serde_json::from_str(&record_json).unwrap(),
        chain: Vec::new(),
        renewals: Vec::new(),
    }
}

// The acceptance decision across the bridge: a two-member epoch is accepted by the member it
// addressed, its state survives a restart through the sealed checkpoint, and the same epoch is
// refused when the minter's own record publishes a different signing key. The refusal is the crossing
// worth testing — the reader's findings are the half of the decision the phone supplies, so a field
// that does not marshal turns a refusal into an acceptance.
#[test]
fn an_epoch_is_accepted_through_the_bridge_and_refused_when_the_minter_key_is_not_theirs() {
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(5)).unwrap();
    let bob = Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(6)).unwrap();
    let bobs_mint: EngineDeviceKeyMint =
        serde_json::from_str(&bob.mint_device_key("phone".to_string(), NOW).unwrap()).unwrap();

    let mut params: EngineProvisionParams = serde_json::from_str(&provision_json(&alice)).unwrap();
    params.members.push(EngineMember {
        did: bob.did(),
        is_operator: false,
        identity_record_id: record_id(&bob, 1, std::slice::from_ref(&bobs_mint.key)),
        identity_seq: 1,
        device_keys: vec![bobs_mint.key.clone()],
    });
    let bundle: EngineBundle = serde_json::from_str(
        &alice
            .provision_epoch(serde_json::to_string(&params).unwrap())
            .unwrap(),
    )
    .unwrap();

    let readings = vec![
        reading(&alice, &params.members[0].device_keys),
        reading(&bob, &params.members[1].device_keys),
    ];
    let accept = |resolved: Vec<EngineResolvedIdentity>| {
        serde_json::to_string(&EngineAcceptParams {
            next: bundle.clone(),
            founded_by: ALICE.to_string(),
            resolved,
            exclusion: EngineExclusion::nobody(),
        })
        .unwrap()
    };

    let accepted: EngineAcceptedEpoch =
        serde_json::from_str(&bob.accept_epoch(accept(readings.clone())).unwrap()).unwrap();
    assert!(accepted.held);
    // ⓘ Reloading the same key answers with the channels where it was addressed and could not open —
    // empty here, and a host that drops the answer is one where a faulty wrap reads as an absence.
    let faults: Vec<EngineRecoveryFault> = serde_json::from_str(
        &bob.load_device_key(
            params.members[1].device_keys[0].key_id.clone(),
            bobs_mint.seed.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(faults.is_empty());
    assert_eq!(accepted.epoch_id, "ep1");
    assert!(bob
        .holds_epoch(ALICE.to_string(), "chan".to_string(), "ep1".to_string())
        .unwrap());

    // ⚡ The message round trip lives here, because an engine can only send on a branch it accepted.
    // Bob has: the whole marshalling path, OS randomness and the ratchet, across the bridge.
    let sealed_json = bob
        .seal_message(
            ALICE.to_string(),
            "chan".to_string(),
            params.members[1].device_keys[0].key_id.clone(),
            b"through uniffi".to_vec(),
        )
        .unwrap();
    let sealed: serde_json::Value = serde_json::from_str(&sealed_json).unwrap();
    assert_eq!(
        sealed["pos"], 0,
        "the engine owns the counter, and starts it"
    );
    assert!(sealed.get("epochId").is_none(), "no epoch id on the wire");
    assert_eq!(
        bob.open_message(ALICE.to_string(), "chan".to_string(), sealed_json.clone())
            .unwrap(),
        b"through uniffi"
    );

    // ⓘ And the branch it went out on is one a phone can name: the pair of tags a host asks an index
    // for and files the answers under, as JSON like everything else on this bridge.
    let routes: serde_json::Value = serde_json::from_str(
        &bob.readable_branch_routes(ALICE.to_string(), "chan".to_string())
            .unwrap(),
    )
    .unwrap();
    let routes = routes.as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["branchTag"], sealed["branchTag"]);
    assert_ne!(routes[0]["channelTag"], routes[0]["branchTag"]);

    // ⓘ A quotation across the epoch boundary, over the bridge. The interesting half — a later joiner
    // being locked out of it — needs a third member and lives in the Rust suite; what crosses here is
    // the shape, and that a torn fragment is refused rather than opened.
    let quote_json = bob
        .seal_quote(
            ALICE.to_string(),
            "chan".to_string(),
            params.members[1].device_keys[0].key_id.clone(),
            sealed_json.clone(),
            b"the old line".to_vec(),
        )
        .unwrap();
    assert_eq!(
        bob.open_quote(ALICE.to_string(), "chan".to_string(), quote_json.clone())
            .unwrap(),
        b"the old line"
    );
    let mut torn: EngineSealedQuote = serde_json::from_str(&quote_json).unwrap();
    *torn.ciphertext.last_mut().unwrap() ^= 1;
    assert!(bob
        .open_quote(
            ALICE.to_string(),
            "chan".to_string(),
            serde_json::to_string(&torn).unwrap()
        )
        .is_err());

    // The chain's head crosses a restart through the sealed checkpoint, and only for this identity.
    let sealed = bob
        .export_channel_checkpoint(ALICE.to_string(), "chan".to_string())
        .unwrap();
    let restarted =
        Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(6)).unwrap();
    let head: EngineChannelHead =
        serde_json::from_str(&restarted.import_channel_checkpoint(sealed.clone()).unwrap())
            .unwrap();
    assert_eq!(head.epoch_number, 1);
    assert_eq!(head.branch_id, head_of(&bob));
    let mallory =
        Engine::from_identity_seed("did:plc:mallory".to_string(), identity_seed(9)).unwrap();
    assert!(mallory.import_channel_checkpoint(sealed).is_err());

    // The impostor's record is self-consistent, verifying, and names Alice's DID — and publishes the
    // wrong key, which is what a reader fetching from the wrong repository would be holding.
    let stranger =
        Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(7)).unwrap();
    let strangers_mint: EngineDeviceKeyMint =
        serde_json::from_str(&stranger.mint_device_key("dev".to_string(), NOW).unwrap()).unwrap();
    let mut lied_about = readings;
    lied_about[0] = reading(&stranger, std::slice::from_ref(&strangers_mint.key));
    let elsewhere =
        Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(6)).unwrap();
    assert!(elsewhere.accept_epoch(accept(lied_about)).is_err());

    // ⚠⚠ And the identity this acceptance *established* crosses back, because a phone that cannot
    // tell first contact from every contact after it can never know when to show a Shadow Seal — the
    // one moment an out-of-band comparison is worth anything. ⓘ Anchored is not verified: nothing sat
    // behind these two records, and everything handed in for them afterwards is checked against them.
    assert_eq!(
        accepted.first_contact,
        vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
    );

    // The same forgery one epoch later, where the chain has an answer: a whole new identity under
    // Alice's DID, faultless on its own, refused because this engine remembers what it accepted.
    let forger =
        Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(11)).unwrap();
    let forgers_mint: EngineDeviceKeyMint =
        serde_json::from_str(&forger.mint_device_key("dev".to_string(), NOW).unwrap()).unwrap();
    let forged = EngineMember {
        did: forger.did(),
        is_operator: true,
        identity_record_id: record_id(&forger, 2, std::slice::from_ref(&forgers_mint.key)),
        identity_seq: 2,
        device_keys: vec![forgers_mint.key.clone()],
    };
    let second_params = EngineProvisionParams {
        epoch_id: "ep2".to_string(),
        epoch_number: 2,
        previous_epoch_id: Some(bundle.epoch_id.clone()),
        previous_member_set_hash: Some(bundle.member_set_hash.clone()),
        previous_branch_id: Some(
            wisy_uniffi::branch_id(serde_json::to_string(&bundle).unwrap()).unwrap(),
        ),
        members: vec![forged, params.members[1].clone()],
        ..params.clone()
    };
    let second: EngineBundle = serde_json::from_str(
        &forger
            .provision_epoch(serde_json::to_string(&second_params).unwrap())
            .unwrap(),
    )
    .unwrap();
    let forged_reading = reading(&forger, std::slice::from_ref(&forgers_mint.key));
    let refused = serde_json::to_string(&EngineAcceptParams {
        next: second,
        founded_by: ALICE.to_string(),
        resolved: vec![
            forged_reading.clone(),
            reading(&bob, &params.members[1].device_keys),
        ],
        exclusion: EngineExclusion::nobody(),
    })
    .unwrap();
    assert!(bob.accept_epoch(refused).is_err());

    // ⚡⚡ And the same forgery in a channel the attacker founded. A phone runs one engine for every
    // conversation it is in, so an anchor kept per channel would meet Alice as a stranger again the
    // moment somebody opened a new one — *first contact* is the first time this engine met that DID
    // anywhere, and a person is not a person once per place.
    let mallorys_mint: EngineDeviceKeyMint =
        serde_json::from_str(&mallory.mint_device_key("dev".to_string(), NOW).unwrap()).unwrap();
    let hers_params = EngineProvisionParams {
        channel: EngineChannelIdentity {
            founded_by: "did:plc:mallory".to_string(),
            channel_id: "hers".to_string(),
        },
        epoch_id: "hers1".to_string(),
        epoch_number: 1,
        previous_epoch_id: None,
        previous_member_set_hash: None,
        previous_branch_id: None,
        members: vec![
            EngineMember {
                did: mallory.did(),
                is_operator: true,
                identity_record_id: record_id(
                    &mallory,
                    1,
                    std::slice::from_ref(&mallorys_mint.key),
                ),
                identity_seq: 1,
                device_keys: vec![mallorys_mint.key.clone()],
            },
            EngineMember {
                did: forger.did(),
                is_operator: false,
                identity_record_id: record_id(&forger, 2, std::slice::from_ref(&forgers_mint.key)),
                identity_seq: 2,
                device_keys: vec![forgers_mint.key.clone()],
            },
            params.members[1].clone(),
        ],
        ..params.clone()
    };
    let hers: EngineBundle = serde_json::from_str(
        &mallory
            .provision_epoch(serde_json::to_string(&hers_params).unwrap())
            .unwrap(),
    )
    .unwrap();
    let elsewhere = serde_json::to_string(&EngineAcceptParams {
        next: hers,
        founded_by: "did:plc:mallory".to_string(),
        resolved: vec![
            reading(&mallory, std::slice::from_ref(&mallorys_mint.key)),
            forged_reading,
            reading(&bob, &params.members[1].device_keys),
        ],
        exclusion: EngineExclusion::nobody(),
    })
    .unwrap();
    assert!(bob.accept_epoch(elsewhere).is_err());
}

/// ⛔⛔ **The whole gate path across the bridge, and the window bound at it.**
///
/// ⚠⚠ **Nothing here was covered on this surface at all** — the four admission calls landed on all
/// three bindings and only two of them had a test. A binding is exactly the layer where *the engine
/// refuses it* and *the caller can express it* stop being the same question, so a rule with no test
/// here is a rule a phone finds out about from a stack trace.
///
/// ⓘ The instants matter more here than in Rust: this bridge hands `u64` to Swift and Kotlin, which
/// carry it fine — and then to a JSON document a browser may have to read back. The bound is the
/// protocol's, so it is the same number on every surface rather than the one runtime that noticed.
/// ⚡⚡ **Choosing between invitations, across the bridge.** A joiner can be holding several and only
/// some open the door; what tells them apart is the channel's own signed policy, so the question is
/// asked of the engine rather than answered again in whichever client holds the documents.
///
/// ⛔⛔ It is **not** an acceptance verdict and its name says so: what crosses is a *refusal*, or
/// nothing. The epoch minted on the survivor is judged in full by `accept_epoch`, by every reader.
///
/// ⓘ `Option<String>` in both directions, which is what makes *no reason to look elsewhere* and
/// *this issuer's keys could not be read* two different values rather than one empty string.
#[test]
fn which_capability_is_worth_spending_crosses_as_a_refusal_or_nothing() {
    let alice = Engine::from_identity_seed(ALICE.to_string(), identity_seed(31)).unwrap();
    let bob = Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(32)).unwrap();
    let params: EngineProvisionParams = serde_json::from_str(&provision_json(&alice)).unwrap();
    let genesis_json = alice
        .provision_epoch(serde_json::to_string(&params).unwrap())
        .unwrap();
    let channel_json = serde_json::to_string(&EngineChannelIdentity {
        founded_by: ALICE.to_string(),
        channel_id: "chan".to_string(),
    })
    .unwrap();
    let record = alice
        .sign_identity_record(
            "2026-07-25T00:00:00.000Z".to_string(),
            None,
            serde_json::to_string(&wisy_engine::EngineDeviceList {
                identity_seq: 1,
                keys: params.members[0].device_keys.clone(),
                key_version: None,
            })
            .unwrap(),
        )
        .unwrap();
    let cap = alice
        .issue_invite_capability(
            channel_json.clone(),
            genesis_json.clone(),
            bob.did(),
            0,
            NOW,
        )
        .unwrap();
    let ask = |issuer: Option<String>, at| {
        wisy_uniffi::capability_refusal(
            channel_json.clone(),
            genesis_json.clone(),
            cap.clone(),
            issuer,
            at,
        )
        .unwrap()
    };

    assert_eq!(ask(Some(record.clone()), NOW), None);
    assert!(ask(None, NOW)
        .unwrap()
        .contains("no identity this reader could resolve"));
    assert!(ask(Some(record), NOW + 1)
        .unwrap()
        .contains("expired or is not yet valid"));
}

#[test]
fn a_gate_is_created_issued_under_and_spent_across_the_bridge() {
    const SECRET: &str = "a generated code, not a chosen word";
    /// 2100-01-01, and an instant this protocol carries.
    const FAR_FUTURE: u64 = 4_102_444_800_000;

    let alice = Engine::from_identity_seed(ALICE.to_string(), identity_seed(11)).unwrap();
    let bob = Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(12)).unwrap();
    // ⓘ A **question** gate, so the key this test names is the key the channel carries. Since D32.1j a
    // code gate's key is drawn by the engine at every height — what crosses the bridge here is the
    // gate's *ABI*, and a door whose key the caller states is what makes that assertable.
    let created: serde_json::Value =
        serde_json::from_str(&wisy_uniffi::create_gate("question".into(), SECRET.into()).unwrap())
            .unwrap();
    let sealed_seed = created["sealedSeed"].to_string();

    // Alice's channel, gated by the key that was just minted.
    let mut params: EngineProvisionParams = serde_json::from_str(&provision_json(&alice)).unwrap();
    params.policy.join = "gated".to_string();
    params.policy.gate = serde_json::from_value(created["gate"].clone()).unwrap();
    let genesis: EngineBundle = serde_json::from_str(
        &alice
            .provision_epoch(serde_json::to_string(&params).unwrap())
            .unwrap(),
    )
    .unwrap();
    let genesis_json = serde_json::to_string(&genesis).unwrap();
    let channel_json = serde_json::to_string(&EngineChannelIdentity {
        founded_by: ALICE.to_string(),
        channel_id: "chan".to_string(),
    })
    .unwrap();

    // ⓘ A free function, because a gate is a key: whoever holds the code issues, member or not.
    let issue = |not_before, not_after| {
        wisy_uniffi::issue_gate_capability(
            channel_json.clone(),
            genesis_json.clone(),
            sealed_seed.clone(),
            SECRET.to_string(),
            bob.did(),
            not_before,
            not_after,
        )
    };
    let cap = issue(0, FAR_FUTURE).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&cap).unwrap();
    assert_eq!(parsed["capability"]["mode"], "gate");
    assert_eq!(parsed["capability"]["issuer"], created["gate"]["verifyKey"]);
    // ⓘ And what comes back is a signature and its capability — the envelope is not echoed and the
    // seed inside it never had a form on this side of the call. ⚠ A weak assertion on purpose: what
    // makes the seed unreachable is that `issue_gate_capability` returns a signed document, and the
    // strong version of this claim is the signature of that function rather than a search of its
    // output.
    assert!(!cap.contains(&sealed_seed));
    assert_eq!(parsed["signature"].as_array().map(Vec::len), Some(64));

    // Bob spends it, and the derived fields are the engine's rather than the caller's.
    let mints: EngineDeviceKeyMint =
        serde_json::from_str(&bob.mint_device_key("dev".to_string(), NOW).unwrap()).unwrap();
    let members = vec![
        params.members[0].clone(),
        EngineMember {
            did: bob.did(),
            is_operator: false,
            identity_record_id: record_id(&bob, 1, std::slice::from_ref(&mints.key)),
            identity_seq: 1,
            device_keys: vec![mints.key.clone()],
        },
    ];
    let proof: serde_json::Value = serde_json::from_str(
        &bob.redeem_capability(
            cap,
            genesis_json.clone(),
            serde_json::to_string(&members).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(proof["redemption"]["epochNumber"], 2);
    assert_eq!(proof["redemption"]["joinerDid"], bob.did());

    // ⛔⛔ **The bound, on the surface that has to agree with the browser's.** `MAX_INSTANT` is the last
    // integer JavaScript carries exactly, so a capability minted here past it is one a web client
    // could never read back — refused by name instead of by a serialiser.
    assert!(issue(0, wisy_engine::MAX_INSTANT).is_ok());
    for claimed in [wisy_engine::MAX_INSTANT + 1, u64::MAX] {
        assert!(issue(0, claimed).is_err());
        assert!(issue(claimed, FAR_FUTURE).is_err());
        assert!(alice
            .issue_invite_capability(
                channel_json.clone(),
                genesis_json.clone(),
                bob.did(),
                0,
                claimed
            )
            .is_err());
    }

    // ⛔⛔ **And the same bound on the instants a clock writes**, which is where it was missing. ⓘ A
    // mobile caller crosses these as JSON, so an unrepresentable one is a `Long` on one side and a
    // number a JavaScript peer in the same channel cannot read back on the other — the disagreement is
    // between clients, which is exactly what a protocol bound is for.
    let mut dated = params.clone();
    dated.epoch_id = "chan_epoch_dated".to_string();
    let mint = |created_at| {
        Engine::from_identity_seed(ALICE.to_string(), identity_seed(11))
            .unwrap()
            .provision_epoch(
                serde_json::to_string(&EngineProvisionParams {
                    created_at,
                    ..dated.clone()
                })
                .unwrap(),
            )
    };
    assert!(mint(wisy_engine::MAX_INSTANT).is_ok());
    for claimed in [wisy_engine::MAX_INSTANT + 1, u64::MAX] {
        assert!(mint(claimed).is_err());
        assert!(bob.mint_device_key("dev".to_string(), claimed).is_err());
    }
}

// Malformed JSON is rejected with a generic, secret-free message — the offending input is not echoed.
#[test]
fn malformed_json_is_rejected_generically() {
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(4)).unwrap();
    let err = alice
        .provision_epoch("{ not valid json".to_string())
        .unwrap_err();
    let wisy_uniffi::WisyError::Engine { message } = err else {
        panic!("a marshalling failure is an engine error, not a platform one");
    };
    assert_eq!(message, "invalid parameters");
}

/// ⚡ **A platform with no randomness is its own case on this boundary**, so a Swift or Kotlin caller
/// can catch *the device cannot do this right now* separately from *what you handed in was wrong* —
/// the only failure here that is worth retrying and worth a sentence of its own.
#[test]
fn a_platform_with_no_randomness_is_its_own_error_case() {
    wisy_crypto::random::fault::fail_after(0);
    let refused = wisy_uniffi::create_dna("did:plc:alice".to_string());
    wisy_crypto::random::fault::restore();
    assert!(matches!(
        refused.unwrap_err(),
        wisy_uniffi::WisyError::RandomnessUnavailable
    ));
}

// The key-free channel reference is deterministic and independent of any identity.
#[test]
fn derive_channel_ref_is_deterministic() {
    assert_eq!(
        derive_channel_ref(ALICE.into(), "chan".to_string()),
        derive_channel_ref(ALICE.into(), "chan".to_string())
    );
    assert_ne!(
        derive_channel_ref(ALICE.into(), "chan".to_string()),
        derive_channel_ref(ALICE.into(), "other".to_string())
    );
    // ⚡ And the same rkey in somebody else's repository is a different channel (D10) — this address
    // files a membership record and an epoch copy, so sharing it is a data collision.
    assert_ne!(
        derive_channel_ref(ALICE.into(), "chan".to_string()),
        derive_channel_ref("did:plc:mallory".to_string(), "chan".to_string())
    );
}

// A value sealed to an identity survives the JSON boundary, comes back on a device rebuilt from the
// same scalar, and comes back for nobody else — which is the whole of what the field protects.
#[test]
fn self_index_seals_to_the_identity_and_to_nobody_else() {
    let uri = "at://did:plc:alice/network.wisy.alpha.wsync.channel/nyjbadqeeirow".to_string();
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(6)).unwrap();
    let restored =
        Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(6)).unwrap();
    let bob = Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(7)).unwrap();

    let sealed = alice.seal_self_index(uri.clone()).unwrap();
    assert_eq!(restored.open_self_index(sealed.clone()).unwrap(), uri);
    assert!(bob.open_self_index(sealed).is_err());
}

// ⚡⚡ **The four fork statements across the bridge, because existing in Rust is not the same as
// existing for a phone.** A channel whose height is an argument cannot change its membership until
// somebody withdraws or a quorum carries — so a mobile client with no way to *make* either statement
// has a stall it cannot end. This walks the whole path in one test: both engines accept two rivals,
// one minter withdraws through the binding, and the other reads the statement in through it.
#[test]
fn a_withdrawal_signed_and_read_through_the_bridge_ends_an_argument() {
    let alice = Engine::from_identity_seed("did:plc:alice".to_string(), identity_seed(5)).unwrap();
    let bob = Engine::from_identity_seed("did:plc:bob".to_string(), identity_seed(6)).unwrap();
    let bobs_mint: EngineDeviceKeyMint =
        serde_json::from_str(&bob.mint_device_key("phone".to_string(), NOW).unwrap()).unwrap();

    let mut params: EngineProvisionParams = serde_json::from_str(&provision_json(&alice)).unwrap();
    params.members.push(EngineMember {
        did: bob.did(),
        is_operator: false,
        identity_record_id: record_id(&bob, 1, std::slice::from_ref(&bobs_mint.key)),
        identity_seq: 1,
        device_keys: vec![bobs_mint.key.clone()],
    });
    let first: EngineBundle = serde_json::from_str(
        &alice
            .provision_epoch(serde_json::to_string(&params).unwrap())
            .unwrap(),
    )
    .unwrap();
    let readings = vec![
        reading(&alice, &params.members[0].device_keys),
        reading(&bob, &params.members[1].device_keys),
    ];
    let accept = |bundle: &EngineBundle| {
        serde_json::to_string(&EngineAcceptParams {
            next: bundle.clone(),
            founded_by: ALICE.to_string(),
            resolved: readings.clone(),
            exclusion: EngineExclusion::nobody(),
        })
        .unwrap()
    };
    for e in [&alice, &bob] {
        e.accept_epoch(accept(&first)).unwrap();
    }

    // Two rivals at height 2 — alice's and bob's, on the genesis they both accepted.
    let rival = |minter: &Engine, epoch_id: &str| -> EngineBundle {
        let mut at_two = params.clone();
        at_two.epoch_id = epoch_id.to_string();
        at_two.epoch_number = 2;
        at_two.previous_epoch_id = Some(first.epoch_id.clone());
        at_two.previous_member_set_hash = Some(first.member_set_hash.clone());
        at_two.previous_branch_id = Some(head_of(&alice));
        serde_json::from_str(
            &minter
                .provision_epoch(serde_json::to_string(&at_two).unwrap())
                .unwrap(),
        )
        .unwrap()
    };
    let genesis_id = head_of(&alice);
    let a2 = rival(&alice, "ep2a");
    let b2 = rival(&bob, "ep2b");
    for e in [&alice, &bob] {
        e.accept_epoch(accept(&a2)).unwrap();
        e.accept_epoch(accept(&b2)).unwrap();
    }
    let (a2_id, b2_id) = (
        wisy_uniffi::branch_id(serde_json::to_string(&a2).unwrap()).unwrap(),
        wisy_uniffi::branch_id(serde_json::to_string(&b2).unwrap()).unwrap(),
    );
    let contested = |e: &Engine| -> EngineChannelHead {
        serde_json::from_str(
            &e.channel_head(ALICE.to_string(), "chan".to_string())
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    };
    assert!(contested(&alice).contested);

    // ⇒ Bob signs the withdrawal through the binding, and alice reads it in through the binding.
    let yielded = bob
        .withdraw_at(
            ALICE.to_string(),
            "chan".to_string(),
            2,
            Some(genesis_id.clone()),
        )
        .unwrap();
    alice.accept_withdrawal(yielded.clone()).unwrap();
    for e in [&alice, &bob] {
        let head = contested(e);
        assert!(!head.contested);
        assert_eq!(head.branch_id, a2_id);
        assert_eq!(head.withdrawn, vec![b2_id.clone()]);
    }

    // ⚡ And a vote crosses the same way. ⓘ Nothing is contested any more, so what this proves is the
    // marshalling and the standing check — alice is in genesis's `mayMint`, so the statement is one
    // she may make; the arithmetic it feeds has its own tests.
    let carried = alice
        .vote_for(ALICE.to_string(), "chan".to_string(), a2_id.clone())
        .unwrap();
    bob.accept_vote(carried).unwrap();
    assert_eq!(contested(&bob).branch_id, a2_id);

    // ⚠ A statement about a record this engine never accepted is *not yet*, across the bridge too.
    let stranger =
        Engine::from_identity_seed("did:plc:carol".to_string(), identity_seed(9)).unwrap();
    assert!(stranger.accept_withdrawal(yielded).is_err());
}
