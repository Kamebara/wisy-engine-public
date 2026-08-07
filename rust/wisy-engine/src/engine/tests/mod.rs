//! The engine's tests, and the fixtures every one of them is built from.
//!
//! ⚠ **The helpers live here and the assertions live in the topic modules.** A fixture copied into the
//! module that needed it is a second answer to *what does an ordinary channel look like*, and the
//! copies only ever drift in the direction that makes a test pass.

use super::*;
use crate::types::{EngineLocatedBundle, EngineMember};
use wisy_crypto::sign::Ed25519KeyPair;
use zeroize::Zeroize;

mod acceptance;
mod attribution;
mod bundle;
mod dna;
mod epoch_keys;
mod evidence;
mod fork;
mod gates;
mod identity;
mod messages;
mod recovery;
mod restart;
mod self_index;
mod transition;

fn identity_seed(seed: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(seed);
    }
    s
}

fn engine(did: &str, seed: u8) -> Engine {
    Engine::from_identity_seed(did, &identity_seed(seed)).unwrap()
}

fn devices(identity_seq: u64, keys: Vec<EngineDeviceKey>) -> EngineDeviceList {
    EngineDeviceList { identity_seq, keys }
}

const NOW: u64 = 1_721_800_000_000;

/// The channel these tests are about: Alice's, at rkey `chan`.
fn chan() -> EngineChannelIdentity {
    founded("did:plc:alice", "chan")
}

fn founded(founder: &str, id: &str) -> EngineChannelIdentity {
    EngineChannelIdentity {
        founded_by: founder.into(),
        channel_id: id.into(),
    }
}

/// A member with one live device key, as a minter would have read them.
///
/// ⓘ `&mut` because minting installs: the engine that owns the key is the engine that can open a
/// wrap addressed to it, and a test that had to hand the seed back would be testing the host.
fn member_of(e: &mut Engine, operator: bool) -> EngineMember {
    let mint = e.mint_device_key("dev", NOW).unwrap();
    let mut m = EngineMember {
        did: e.did().to_string(),
        is_operator: operator,
        // ⚡ Filled in below from the record itself. D64 made a member's identity reference a value
        // derived from what they signed, so a test can no longer invent a plausible-looking string:
        // the minter's claim and the reader's derivation have to be the same function of one record.
        identity_record_id: String::new(),
        identity_seq: 1,
        device_keys: vec![mint.key.clone()],
    };
    m.identity_record_id = verified_record_id(&reading_of(e, &m).record).unwrap();
    m
}

fn provision(alice: &mut Engine, members: Vec<EngineMember>) -> EngineBundle {
    provision_at(alice, 1, None, members)
}

/// ⓘ The predecessor is passed whole rather than as a number, because protocol 5 binds *which* of
/// two rivals at that height this epoch was built on — a test that could only name the height
/// would be one that cannot express the contested case at all.
fn provision_at(
    minter: &mut Engine,
    number: u64,
    previous: Option<&EngineBundle>,
    members: Vec<EngineMember>,
) -> EngineBundle {
    provision_naming(
        minter,
        chan(),
        number,
        previous,
        previous.map(|p| branch_id_of(p).unwrap()),
        members,
    )
}

/// The general form: the channel named outright and the predecessor's CID stated separately, so a
/// test can mint in somebody else's channel, or an epoch built on the *rival* record of the same
/// height.
fn provision_naming(
    minter: &mut Engine,
    channel: EngineChannelIdentity,
    number: u64,
    previous: Option<&EngineBundle>,
    previous_branch_id: Option<String>,
    members: Vec<EngineMember>,
) -> EngineBundle {
    minter
        .provision_epoch(EngineProvisionParams {
            channel,
            epoch_id: format!("chan_epoch_{number}"),
            epoch_number: number,
            previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
            previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
            previous_branch_id,
            created_at: NOW,
            policy: default_policy(),
            members,
        })
        .unwrap()
}

/// A bundle as a reader holds it: the bundle, and where this reader happened to fetch it.
///
/// ⚡⚡ **Neither address decides anything since D64**, so this helper takes one — every test that
/// wants a *second* place the same record was served from passes a different string and expects the
/// same branch. What names the record is derived from the bundle.
fn located_at(bundle: &EngineBundle, where_from: &str) -> EngineLocatedBundle {
    EngineLocatedBundle {
        bundle: bundle.clone(),
        rkey: format!("3k{where_from}"),
        cid: format!("bafy-{where_from}"),
    }
}

fn located(bundle: &EngineBundle) -> EngineLocatedBundle {
    located_at(bundle, &bundle.epoch_id)
}

/// A bundle's branch id — what every test that used to write a `"bafy-…"` literal now asks for.
fn bid(bundle: &EngineBundle) -> String {
    branch_id_of(bundle).unwrap()
}

/// The record id of the identity record this member's engine would sign for them.
///
/// ⚡ What a minter *cites* about a member is now a value derived from that member's record, so a
/// test citing one thing and resolving another is expressing a real disagreement rather than a
/// bookkeeping slip — which is exactly what several tests below are for.
fn record_id_of(e: &Engine, m: &EngineMember) -> String {
    verified_record_id(&reading_of(e, m).record).unwrap()
}

/// A member whose cited record id matches the record they would actually publish.
///
/// ⓘ Needed wherever a test overrides a field of `member_of`'s result — a different sequence or a
/// different device list is a different record, so it is a different id. Under the old `bafy-…`
/// convention every revision of a person shared one string, which is precisely the collapse D64
/// removed.
fn cited(e: &Engine, m: EngineMember) -> EngineMember {
    EngineMember {
        identity_record_id: record_id_of(e, &m),
        ..m
    }
}

/// This member's identity record as a reader would have fetched it: signed by the member's own
/// engine, listing the same device keys the minter read, at the CID the snapshot cites.
///
/// ⓘ The record replaces what used to be a five-field summary — the engine now derives the
/// signing key, the sequence and the live key ids from the record itself, so a test (like a
/// caller) can no longer just assert them.
fn reading_of(e: &Engine, m: &EngineMember) -> EngineLocatedIdentity {
    EngineLocatedIdentity {
        record: e.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            EngineDeviceList {
                identity_seq: m.identity_seq,
                keys: m.device_keys.clone(),
            },
        ),
        // ⓘ A locator, and nothing compares it any more (D64). It is still handed in because a reader
        // that fetched a record knows where it fetched it, and the shape says so.
        cid: format!("bafy-{}", e.did()),
        chain: Vec::new(),
    }
}

fn accept(
    reader: &mut Engine,
    next: &EngineBundle,
    resolved: Vec<EngineLocatedIdentity>,
) -> Result<EngineAcceptedEpoch> {
    reader.accept_epoch(EngineAcceptParams {
        next: located(next),
        founded_by: "did:plc:alice".into(),
        resolved,
    })
}

/// The key id one member sends from, read off the epoch's own device snapshot.
///
/// ⚠⚠ **A key id is a hash of the published package, never the human string the device was minted
/// under** — so a test naming its own `"devA"` was naming a device no epoch ever listed. Rule 0 is
/// what turned that from harmless into a refusal: a sender is admissible on the key ids the branch
/// says are live for them, and on no others.
fn device_of(bundle: &EngineBundle, did: &str) -> String {
    bundle
        .device_snapshot
        .iter()
        .find(|s| s.did == did)
        .expect("a member of this epoch")
        .key_ids[0]
        .clone()
}

/// A rewritten message, re-signed by the device it names.
///
/// ⚠⚠ **Not a shortcut past the rule — it *is* the attack the rule leaves standing.** Since Q24 a
/// message can only be rewritten by somebody able to sign as the device it names, which is that
/// device. So every test using this is about a member attacking their own channel; everybody else
/// is refused before a single derivation runs, and the tests that assert *that* do not use it.
fn re_signed(sender: &Engine, mut msg: EngineSealedMessage) -> EngineSealedMessage {
    let device = sender
        .device_keys
        .get(&msg.sender_key_id)
        .expect("a device this engine holds");
    msg.signature = message::sign_message(device, &signed_view(&msg, PROTOCOL_VERSION)).to_vec();
    msg
}

/// Put a minter in a position to send: accept the record their own epoch was published at.
///
/// ⚡ **Not ceremony — the branch a message is sealed on is that record's address**, and an
/// address is assigned by the repository that stored it. A minter able to seal beforehand would
/// be sealing under a name they chose, which is the one input D57 refuses.
fn sending(minter: &mut Engine, bundle: &EngineBundle, readings: &[EngineLocatedIdentity]) {
    accept(minter, bundle, readings.to_vec()).unwrap();
}

/// The ordinary two-member genesis, with everything a reader would have resolved about it.
fn genesis() -> (Engine, Engine, EngineBundle, Vec<EngineLocatedIdentity>) {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am, bm]);
    (alice, bob, bundle, readings)
}
