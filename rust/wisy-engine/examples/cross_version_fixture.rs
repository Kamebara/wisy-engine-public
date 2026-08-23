//! Emit a two-epoch chain whose second epoch carries a signed exclusion, as JSON on stdout.
//!
//! ⚡⚡ **This exists so a *different build* can be asked what it makes of our bytes.** Every other
//! test in this repo asks the current engine about the current engine's output, which can establish
//! that we are self-consistent and can never establish what an already-published verifier does. The
//! only instrument for that is the published artefact itself, and the only thing it can be fed is a
//! fixture — so the fixture is minted here, by the real `provision_epoch`, and handed over intact.
//!
//! ⚠ Deterministic on purpose: fixed seeds, a fixed instant, fixed DIDs. A fixture that differed per
//! run would make a cross-version verdict unreproducible, and *unreproducible* is the one property a
//! compatibility claim may not have.
//!
//! ⓘ It is an example rather than a test because its output is an input to something outside cargo.
//! `tests/cross-version/rc6-verdict.mjs` runs it and feeds the result to the published wasm.
//!
//! Run:  cargo run -p wisy-engine --example cross_version_fixture

use wisy_engine::types::{
    EngineDeviceList, EngineMember, EngineProvisionParams, EngineResolvedIdentity,
};
use wisy_engine::{verified_record_id, Engine, EngineBundle, EngineChannelIdentity, EnginePolicy};

/// The instant every epoch here is minted at. Inside every window, and past no expiry.
const NOW: u64 = 1_721_800_000_000;

const ALICE: &str = "did:plc:alice";
const MALLORY: &str = "did:plc:mallory";

fn seed(n: u8) -> [u8; 32] {
    core::array::from_fn(|i| (i as u8).wrapping_add(n))
}

fn engine_for(did: &str, n: u8) -> Engine {
    Engine::from_identity_seed(did, &seed(n)).expect("a fixed seed builds an engine")
}

/// A member with one device key, and the identity record a reader would have resolved for them.
fn member(e: &mut Engine) -> (EngineMember, EngineResolvedIdentity) {
    let mint = e.mint_device_key("dev", NOW).expect("mint a device key");
    let record = e
        .sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            EngineDeviceList {
                identity_seq: 1,
                keys: vec![mint.key.clone()],
                key_version: None,
            },
        )
        .expect("an account engine signs its own record");
    let member = EngineMember {
        did: e.did().to_string(),
        is_operator: false,
        identity_record_id: verified_record_id(&record).expect("a record it just signed"),
        identity_seq: 1,
        device_keys: vec![mint.key.clone()],
    };
    (
        member,
        EngineResolvedIdentity {
            record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
    )
}

fn channel() -> EngineChannelIdentity {
    EngineChannelIdentity {
        founded_by: ALICE.into(),
        channel_id: "chan".into(),
    }
}

fn mint(
    minter: &mut Engine,
    number: u64,
    previous: Option<&EngineBundle>,
    members: Vec<EngineMember>,
    policy: EnginePolicy,
) -> EngineBundle {
    minter
        .provision_epoch(EngineProvisionParams {
            channel: channel(),
            epoch_id: format!("chan_epoch_{number}"),
            epoch_number: number,
            previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
            previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
            previous_branch_id: previous.map(|p| {
                wisy_engine::branch_id(p).expect("a bundle this build just signed has a branch id")
            }),
            previous_protocol_version: previous.map(|p| p.protocol_version),
            created_at: NOW,
            policy,
            members,
            admissions: vec![],
            renewals: vec![],
        })
        .expect("a coherent policy over its own members")
}

fn main() {
    let mut alice = engine_for(ALICE, 1);
    let mut mallory = engine_for(MALLORY, 2);

    let (alice_member, alice_reading) = member(&mut alice);
    let (mallory_member, mallory_reading) = member(&mut mallory);

    // ⓘ The door open, so nothing here is about admission. The only thing under test is the version.
    let open = EnginePolicy {
        join: "open".into(),
        ..wisy_engine::default_policy()
    };

    // ⚡⚡ **Height 1 is minted at the rules version that existed *before* this change, stated
    // outright.** Taking the default here would have hidden the whole question: the default follows
    // the ceiling, the ceiling moved, so a "control" built from it is not old history at all — it is
    // new history wearing the word *genesis*. This one is the real control.
    let old_rules = EnginePolicy {
        rules_version: wisy_protocol::policy::RULES_VERSION_ROTATING_GATE,
        ..open.clone()
    };
    let genesis = mint(
        &mut alice,
        1,
        None,
        vec![alice_member.clone(), mallory_member.clone()],
        old_rules,
    );

    // Height 2 — an **ordinary** rekey at whatever this build's default is, excluding nobody. Nothing
    // about it is a kick, which is exactly why it is here: if the default carries the new shape, then
    // every new channel is affected and not merely the ones that refuse somebody.
    let ordinary = mint(
        &mut alice,
        2,
        Some(&genesis),
        vec![alice_member.clone(), mallory_member.clone()],
        open.clone(),
    );

    // Height 3 — the kick. One signed successor states the refusal, drops the member and rekeys.
    // ⓘ No version is stated: the engine derives protocol 6 from the fact that this list is not empty.
    let excluding = EnginePolicy {
        excluded: vec![MALLORY.to_string()],
        ..open
    };
    let successor = mint(
        &mut alice,
        3,
        Some(&ordinary),
        vec![alice_member.clone()],
        excluding,
    );

    // ⚠ Guards, not decoration. If the default ever again carries something protocol 5 cannot hold,
    // the ordinary arm stops being a control and this fixture stops measuring anything — and if the
    // kick stopped crossing, the cross-version test would pass by testing nothing.
    assert_eq!(ordinary.protocol_version, 5, "an ordinary rekey stays on 5");
    assert_eq!(successor.protocol_version, 6, "a kick crosses to 6");

    let fixture = serde_json::json!({
        "note": "Minted by the current engine. Fed to a published verifier by tests/cross-version.",
        "foundedBy": ALICE,
        "channel": channel(),
        "genesis": genesis,
        "ordinary": ordinary,
        "successor": successor,
        "resolved": [alice_reading, mallory_reading],
        "reader": { "did": MALLORY, "identitySeedHex": hex(&seed(2)) },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&fixture).expect("a fixture of plain values serialises")
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
