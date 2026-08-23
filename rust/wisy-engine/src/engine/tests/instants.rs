//! Every instant this engine writes onto a record, measured against the one bound.
//!
//! ⚡⚡ **The rule was a capability's window and the objection never was.** It is that a timestamp goes
//! onto a signed record, crosses to a client as a **number**, and above 2⁵³ comes back a different
//! number — so it belongs to every field with that shape. `wisy_protocol::instant` holds the bound; the
//! tests here are that this engine refuses to *write* one past it, and that the refusal costs nothing.
//!
//! ⓘ The reading side of the same rule is the protocol's — `wisy_protocol::transition` and
//! `wisy_protocol::device` refuse a record somebody else published, by name.

use super::*;
use wisy_protocol::device::DEVICE_KEY_LIFETIME_MS;
use wisy_protocol::instant::MAX_INSTANT;

const UNREPRESENTABLE: Option<EngineError> = Some(EngineError::Invalid(
    "an epoch is dated at an instant this protocol can carry",
));

fn minting(
    alice: &mut Engine,
    members: Vec<EngineMember>,
    created_at: u64,
) -> Result<EngineBundle> {
    alice.provision_epoch(EngineProvisionParams {
        channel: chan(),
        epoch_id: "chan_epoch_1".into(),
        epoch_number: 1,
        previous_epoch_id: None,
        previous_member_set_hash: None,
        previous_branch_id: None,
        previous_protocol_version: None,
        created_at,
        policy: open_policy(),
        members,
        admissions: vec![],
        renewals: vec![],
    })
}

#[test]
fn an_epoch_is_not_dated_at_an_instant_this_protocol_cannot_carry() {
    // ⛔⛔ **`createdAt` is the field a clock writes, and it was the one field of this shape nothing
    // bounded.** It is signed, it is the instant every device-liveness verdict is judged at, and it
    // crosses to a client as a number — so past 2⁵³ the bundle a reader holds is dated differently from
    // the bundle its minter signed, and `pending` / `expired` are decided at an instant nobody chose.
    let mut alice = engine("did:plc:alice", 1);
    let am = member_of(&mut alice, true);

    for claimed in [MAX_INSTANT + 1, u64::MAX] {
        assert_eq!(
            minting(&mut alice, vec![am.clone()], claimed).err(),
            UNREPRESENTABLE
        );
    }

    // ⚡⚡ **And the refusal cost the channel nothing** — which is not decoration here. Provisioning
    // draws a fresh root and an epoch has exactly one, so an engine that had got as far as storing one
    // before answering would have spent height 1 on a bundle nobody will ever see. ⇒ the same height,
    // from the same engine, still mints.
    let honest = minting(&mut alice, vec![am.clone()], NOW).unwrap();
    assert_eq!(honest.created_at, NOW);

    // ⓘ The positive control is the bound itself, so what was refused above is being **past** it and
    // not being large. From a second engine, because the first has now spent height 1.
    let mut alice_again = engine("did:plc:alice", 1);
    let am2 = member_of(&mut alice_again, true);
    assert!(minting(&mut alice_again, vec![am2], MAX_INSTANT).is_ok());
}

#[test]
fn a_device_key_is_not_minted_at_an_instant_this_protocol_cannot_carry() {
    // ⚠⚠ **A device key names four instants and the caller chooses one of them.** `notBefore` and
    // `notAfter` are computed from `createdAt` — the window is the protocol's — so bounding what the
    // caller passes is what keeps all three inside the range a client can read back.
    let mut alice = engine("did:plc:alice", 1);
    let held = alice.device_keys.len();

    for claimed in [MAX_INSTANT + 1, u64::MAX] {
        assert_eq!(
            alice.mint_device_key("dev", claimed).err(),
            Some(EngineError::Invalid(
                "a device key is minted at an instant this protocol can carry"
            ))
        );
    }
    // ⓘ And nothing was installed. Minting *inserts* the pair into this engine, so a refusal arriving
    // after the insert would leave a device holding the private half of a package no reader accepts.
    assert_eq!(alice.device_keys.len(), held);

    // ⚡⚡ **The last instant a device key can be minted at is the bound minus its own lifetime**, and
    // that is the interesting half of this rule rather than an off-by-one: `notAfter` is derived, so a
    // `createdAt` that is itself representable can still push the end of the window past the bound.
    let last = MAX_INSTANT - DEVICE_KEY_LIFETIME_MS;
    assert!(alice.mint_device_key("dev", last).is_ok());
    assert_eq!(
        alice.mint_device_key("dev", last + 1).err(),
        Some(EngineError::Invalid(
            "a device key is minted at an instant this protocol can carry"
        ))
    );
}
