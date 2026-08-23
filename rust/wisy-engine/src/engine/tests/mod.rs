//! The engine's tests, and the fixtures every one of them is built from.
//!
//! ⚠ **The helpers live here and the assertions live in the topic modules.** A fixture copied into the
//! module that needed it is a second answer to *what does an ordinary channel look like*, and the
//! copies only ever drift in the direction that makes a test pass.

use super::*;
use crate::types::EngineMember;
use wisy_crypto::sign::Ed25519KeyPair;
use zeroize::Zeroize;

mod acceptance;
mod admission;
mod attribution;
mod bundle;
mod convergence;
mod device;
mod dna;
mod enrollment;
mod epoch_keys;
mod evidence;
mod exclusion;
mod fork;
mod identity;
mod instants;
mod issuing;
mod messages;
mod quotes;
mod recovery;
mod restart;
mod self_index;
mod spaces;
mod transition;

/// The ordinary channel these tests run in: [`default_policy`] with the door open.
///
/// ⚡⚡ **The default is `invite` now, and almost none of this suite is about the door.** A test of the
/// ratchet, the fork rules, coverage or recovery that had to carry an admission exhibit for every
/// member it adds would be a test of two things, failing for the wrong one. ⇒ one helper says *open*,
/// once, and a test about admission builds its own policy and says which door it means.
///
/// ⚠ It is `default_policy()` with one field replaced rather than six fields written out, so a
/// default that changes elsewhere still reaches every test that is not about that field.
fn open_policy() -> EnginePolicy {
    EnginePolicy {
        join: Join::Open.as_wire().to_string(),
        ..default_policy()
    }
}

fn identity_seed(seed: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_add(seed);
    }
    s
}

fn engine(did: &str, seed: u8) -> Account {
    Account(Engine::from_identity_seed(did, &identity_seed(seed)).unwrap())
}

/// An [`Engine`] that is known to hold the account, with the account-only surfaces unwrapped.
///
/// ⚡⚡ **Test-only sugar over one real refusal, and it exists so the suite reads about what it is
/// about.** [`Engine::sign_identity_record`] and the four calls beside it can fail for exactly one
/// reason — this session is a device rather than the account
/// ([`crate::engine::authority`]) — and every engine this helper builds is built *from an identity
/// seed*, so that reason cannot arise. ⇒ an `.unwrap()` on each of two hundred call sites would be
/// two hundred restatements of one fact.
///
/// ⓘ [`Deref`] rather than a wrapper with two hundred forwarding methods: everything else on the
/// engine is reached unchanged, and `&Account` coerces to `&Engine` wherever a test hands one on.
/// ⚠ The device-refusal itself is asserted directly, on a real device session — see the enrollment
/// tests.
struct Account(Engine);

impl core::ops::Deref for Account {
    type Target = Engine;

    fn deref(&self) -> &Engine {
        &self.0
    }
}

impl core::ops::DerefMut for Account {
    fn deref_mut(&mut self) -> &mut Engine {
        &mut self.0
    }
}

impl Account {
    fn sign_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        self.0
            .sign_identity_record(created_at, handle, devices)
            .expect("a test engine holds the account")
    }

    fn sign_rotated_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        rotated_at: &str,
        rotation: EngineRotationProof,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        self.0
            .sign_rotated_identity_record(created_at, handle, rotated_at, rotation, devices)
            .expect("a test engine holds the account")
    }

    fn attest_successor(&self, new_identity_fp: &str, rotated_at: &str) -> EngineRotationProof {
        self.0
            .attest_successor(new_identity_fp, rotated_at)
            .expect("a test engine holds the account")
    }

    fn sign_space_profile(
        &self,
        draft: &crate::types::EngineSpaceProfileDraft,
    ) -> crate::types::EngineSpaceProfile {
        self.0
            .sign_space_profile(draft)
            .expect("a test engine holds the account")
    }
}

fn devices(identity_seq: u64, keys: Vec<EngineDeviceKey>) -> EngineDeviceList {
    EngineDeviceList {
        identity_seq,
        keys,
        key_version: None,
    }
}

const NOW: u64 = 1_721_800_000_000;

/// The `notAfter` of a capability a test does not want to think about.
///
/// ⚠⚠ **This was `u64::MAX` everywhere, which is a capability no client could have produced.** *Never
/// expires*, written the obvious way — and above 2⁵³ a JavaScript number stops being exact, so the
/// document dies while it is being serialised rather than at any rule. ⓘ The year 2100: far enough
/// past [`NOW`] that no test is about the window, and an instant this protocol carries.
const FAR_FUTURE: u64 = 4_102_444_800_000;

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
fn member_of(e: &mut Account, operator: bool) -> EngineMember {
    member_and_seed(e, operator).0
}

/// The same, and the device seed with it.
///
/// ⚠⚠ **Only a test that restarts needs this.** A device key is deliberately unreachable from the
/// identity seed, so a second session of the same identity is a *different device* until it loads the
/// one secret a real host stored — and a restart test that skipped that would be asserting about an
/// engine which could no longer open any wrap addressed to it.
fn member_and_seed(e: &mut Account, operator: bool) -> (EngineMember, Vec<u8>) {
    let mint = e.mint_device_key("dev", NOW).unwrap();
    let seed = mint.seed.clone();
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
    (m, seed)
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

/// Mint at a height under a **stated policy** — which is what a rules change is, there being no other
/// way to express one. ⓘ Fallible, because a policy incoherent with its own membership is refused at
/// the minter (Q32/D3.1) and a test needs to be able to say so.
fn try_provision_under(
    minter: &mut Engine,
    number: u64,
    previous: Option<&EngineBundle>,
    members: Vec<EngineMember>,
    policy: EnginePolicy,
) -> Result<EngineBundle> {
    minter.provision_epoch(EngineProvisionParams {
        channel: chan(),
        epoch_id: format!("chan_epoch_{number}"),
        epoch_number: number,
        previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
        previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
        previous_branch_id: previous.map(|p| branch_id_of(p).unwrap()),
        previous_protocol_version: previous.map(|p| p.protocol_version),
        created_at: NOW,
        policy,
        members,
        admissions: vec![],
        renewals: vec![],
    })
}

fn provision_under(
    minter: &mut Engine,
    number: u64,
    previous: Option<&EngineBundle>,
    members: Vec<EngineMember>,
    policy: EnginePolicy,
) -> EngineBundle {
    try_provision_under(minter, number, previous, members, policy).unwrap()
}

/// The open door, plus the excluded set as this epoch signs it (Q32/D3.1).
///
/// ⓘ No version is stated, because none is chosen: a non-empty list *is* what makes the epoch
/// protocol 6 ([`wisy_protocol::protocol_version_for`]), and a test that had to name the version
/// alongside the list could name the wrong one.
fn refusing(dids: &[&str]) -> EnginePolicy {
    EnginePolicy {
        excluded: dids.iter().map(|s| (*s).to_string()).collect(),
        ..open_policy()
    }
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
            previous_protocol_version: previous.map(|p| p.protocol_version),
            created_at: NOW,
            policy: open_policy(),
            members,
            admissions: vec![],
            renewals: vec![],
        })
        .unwrap()
}

/// A mint that states its own door and carries its own proofs, for the tests that are about those.
///
/// ⓘ Fallible where [`provision_naming`] unwraps: an exhibit the minter cannot read is refused at the
/// source, and that refusal is one of the things worth asserting.
fn provision_admitting(
    minter: &mut Engine,
    number: u64,
    previous: Option<&EngineBundle>,
    policy: EnginePolicy,
    members: Vec<EngineMember>,
    admissions: Vec<EngineAdmission>,
) -> Result<EngineBundle> {
    minter.provision_epoch(EngineProvisionParams {
        channel: chan(),
        epoch_id: format!("chan_epoch_{number}"),
        epoch_number: number,
        previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
        previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
        previous_branch_id: previous.map(|p| branch_id_of(p).unwrap()),
        previous_protocol_version: previous.map(|p| p.protocol_version),
        created_at: NOW,
        policy,
        members,
        admissions,
        renewals: vec![],
    })
}

/// The member-set hash a transition over these members will result in — the value a redemption has to
/// name before the epoch it names exists.
///
/// ⚡ Computed with the protocol's own function rather than read off a bundle minted twice: a minter
/// holds one root per epoch, so provisioning once to learn the hash and again to carry the proof is a
/// second key for one height.
fn resulting_hash(members: &[EngineMember]) -> String {
    compute_member_set(
        &members
            .iter()
            .map(|m| MemberSetEntry {
                did: m.did.clone(),
                role: if m.is_operator {
                    Role::Operator
                } else {
                    Role::Member
                },
            })
            .collect::<Vec<_>>(),
    )
    .1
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
fn record_id_of(e: &Account, m: &EngineMember) -> String {
    verified_record_id(&reading_of(e, m).record).unwrap()
}

/// A member whose cited record id matches the record they would actually publish.
///
/// ⓘ Needed wherever a test overrides a field of `member_of`'s result — a different sequence or a
/// different device list is a different record, so it is a different id. Under the old `bafy-…`
/// convention every revision of a person shared one string, which is precisely the collapse D64
/// removed.
fn cited(e: &Account, m: EngineMember) -> EngineMember {
    EngineMember {
        identity_record_id: record_id_of(e, &m),
        ..m
    }
}

/// This member's identity record as a reader would have fetched it: signed by the member's own
/// engine, listing the same device keys the minter read.
///
/// ⓘ The record replaces what used to be a five-field summary — the engine now derives the
/// signing key, the sequence and the live key ids from the record itself, so a test (like a
/// caller) can no longer just assert them.
fn reading_of(e: &Account, m: &EngineMember) -> EngineResolvedIdentity {
    EngineResolvedIdentity {
        record: e.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(m.identity_seq, m.device_keys.clone()),
        ),
        chain: Vec::new(),
        renewals: Vec::new(),
    }
}

fn accept(
    reader: &mut Engine,
    next: &EngineBundle,
    resolved: Vec<EngineResolvedIdentity>,
) -> Result<EngineAcceptedEpoch> {
    reader.accept_epoch(EngineAcceptParams {
        next: next.clone(),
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
/// ⚠⚠ **Under the epoch's own version, not this build's newest.** A message is signed at the protocol
/// version of the branch it sits on, and an ordinary channel stays on 5 — so re-signing at
/// `PROTOCOL_VERSION` would produce bytes the reader never checks against, and every one of these
/// attack tests would pass by failing for the wrong reason.
fn re_signed(
    sender: &Engine,
    on: &EngineBundle,
    mut msg: EngineSealedMessage,
) -> EngineSealedMessage {
    let device = sender
        .device_keys
        .get(&msg.sender_key_id)
        .expect("a device this engine holds");
    msg.signature = message::sign_message(device, &signed_view(&msg, on.protocol_version)).to_vec();
    msg
}

/// Put a minter in a position to send: accept the record their own epoch was published at.
///
/// ⚡ **Not ceremony — the branch a message is sealed on is that record's own name**, and a name is a
/// hash of a *signed* record. Before the signature there is nothing to hash, so a minter able to seal
/// beforehand would be sealing under the `epochId` it chose itself, which is the one input D57
/// refuses.
fn sending(minter: &mut Engine, bundle: &EngineBundle, readings: &[EngineResolvedIdentity]) {
    accept(minter, bundle, readings.to_vec()).unwrap();
}

/// The ordinary two-member genesis, with everything a reader would have resolved about it.
fn genesis() -> (Account, Account, EngineBundle, Vec<EngineResolvedIdentity>) {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am, bm]);
    (alice, bob, bundle, readings)
}
