//! Who wrote a message, and what still has to be true for a reader to be able to check that.
//!
//! ⚡⚡ **The ratchet authenticates the ROOM** ([[D60]]) — everything here is about the half a shared
//! key cannot give: the per-device signature, the catalog that outlives the record a verify key was
//! published in, and the evidence that lands late.

// ⓘ Borrowed rather than copied: a rotation and an ordinary talking pair each have one correct
// shape, and a second fixture for either is one that can drift into passing.
use super::evidence::rotate;
use super::messages::talking;
use super::*;

#[test]
fn only_the_sender_a_message_names_can_have_sealed_it() {
    // ⚠⚠ **Every member holds the epoch root, and the chain is derived from the root alone.** So a
    // member can derive the chain of a coordinate that names somebody *else* and seal a message
    // that opens correctly and is attributed to them. The AAD does not help: it binds the very
    // coordinates the forger chose. ⇒ what a ratchet alone gives is group authentication, and
    // nothing about which member wrote a message (Q24).
    let (mut alice, bob, bundle, dev) = talking();
    let branch = bid(&bundle);
    // Everything below is derived from what **Bob**, an ordinary member, already holds — and the
    // forgery is signed, with Bob's own real device key, so nothing about it is malformed. It is
    // simply not Alice's.
    let root = bob.epoch_key(&chan(), "chan_epoch_1").unwrap().clone();
    let key =
        wisy_protocol::message::message_key_at(root.as_slice(), &branch, "did:plc:alice", &dev, 0)
            .unwrap();
    let coord = wisy_protocol::message::RatchetPos {
        branch_id: &branch,
        sender_did: "did:plc:alice",
        key_id: &dev,
        pos: 0,
    };
    let iv = [7u8; NONCE_LEN];
    let branch_tag = derive_branch_tag(root.as_slice(), &channel_of(&chan()), &branch);
    let ciphertext = wisy_protocol::message::seal_v2(&key, &coord, &iv, b"alice never said this");
    let mallory = bob.device_keys.values().next().expect("Bob's own device");
    let forged = EngineSealedMessage {
        branch_tag: branch_tag.clone(),
        sender_did: "did:plc:alice".into(),
        sender_key_id: dev.clone(),
        pos: 0,
        iv: iv.to_vec(),
        ciphertext: ciphertext.clone(),
        signature: message::sign_message(
            mallory,
            &SealedMessage {
                // ⚠ The epoch's own version, not this build's newest — a forgery signed under a
                // transcript this branch never uses would be refused for the wrong reason, and the
                // test would pass while proving nothing about attribution.
                protocol_version: bundle.protocol_version,
                branch_tag: &branch_tag,
                sender_did: "did:plc:alice",
                sender_key_id: &dev,
                pos: 0,
                iv: &iv,
                ciphertext: &ciphertext,
            },
        )
        .to_vec(),
    };

    // ⇒ Alice's own engine refuses a message attributed to Alice that Alice never sent, and the
    // refusal names the reason rather than falling through to *it did not decrypt*.
    assert_eq!(
        alice.open_message(&chan(), &forged).unwrap_err(),
        EngineError::Invalid("this message is not signed by the device it says wrote it")
    );
    // ⛔ And nothing was spent: the check runs before a single derivation, so a forgery inside the
    // gap now costs one Ed25519 verification rather than up to `MAX_FORWARD_GAP` HKDF steps —
    // which is the residual D58 left standing.
    assert_eq!(alice.chain_cost(&chan()), (0, 0));
}

#[test]
fn a_tampered_signature_leaves_the_chain_exactly_where_it_was() {
    let (mut alice, mut bob, _bundle, dev) = talking();
    let real = alice.seal_message(&chan(), &dev, b"hello").unwrap();

    let mut tampered = real.clone();
    tampered.signature[0] ^= 1;
    assert_eq!(
        bob.open_message(&chan(), &tampered).unwrap_err(),
        EngineError::Invalid("this message is not signed by the device it says wrote it")
    );
    assert_eq!(bob.chain_cost(&chan()), (0, 0));
    // The positive control, and the proof that the refusal cost the honest message nothing.
    assert_eq!(bob.open_message(&chan(), &real).unwrap(), b"hello");
}

#[test]
fn a_signature_does_not_carry_to_another_branch() {
    // ⚠⚠ The replay this would be without `branchTag` in the transcript: one message, relabelled
    // onto a branch it was never written for, arriving with a signature that still verifies. What
    // stops it is that the signature covers the label — so the refusal is *not signed for here*
    // rather than *it did not decrypt*, and only one of those two is a rule.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
    let dev = device_of(&first, "did:plc:alice");
    // ⓘ Each message is written while its own epoch is the head — see the note in
    // `two_branches_that_share_a_root_do_not_share_a_key_schedule`.
    for reader in [&mut alice, &mut bob] {
        accept(reader, &first, readings.clone()).unwrap();
    }
    let on_first = alice.seal_message(&chan(), &dev, b"older").unwrap();
    for reader in [&mut alice, &mut bob] {
        accept(reader, &second, readings.clone()).unwrap();
    }
    let on_second = alice.seal_message(&chan(), &dev, b"newer").unwrap();

    // Everything the forger controls is kept: the same author, device, position, nonce and
    // ciphertext. Only the branch it claims to belong to is rewritten.
    let mut moved = on_first.clone();
    moved.branch_tag = on_second.branch_tag.clone();
    assert_eq!(
        bob.open_message(&chan(), &moved).unwrap_err(),
        EngineError::Invalid("this message is not signed by the device it says wrote it")
    );
    assert_eq!(bob.chain_cost(&chan()), (0, 0));

    // Each on its own branch opens, which is what makes the refusal above about the branch.
    assert_eq!(bob.open_message(&chan(), &on_first).unwrap(), b"older");
    assert_eq!(bob.open_message(&chan(), &on_second).unwrap(), b"newer");
}

/// Alice's channel with Bob reading it, both members' records resolved, and Alice able to send.
///
/// ⓘ Returns the pieces a rotation test needs: the member descriptors and the readings, so a
/// second epoch can be minted under a *new* identity for Alice.
#[allow(clippy::type_complexity)]
fn talking_with_records() -> (
    Account,
    Account,
    EngineBundle,
    (EngineMember, EngineMember),
    Vec<EngineResolvedIdentity>,
    String,
) {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am.clone(), bm.clone()]);
    accept(&mut bob, &bundle, readings.clone()).unwrap();
    sending(&mut alice, &bundle, &readings);
    let dev = device_of(&bundle, "did:plc:alice");
    (alice, bob, bundle, (am, bm), readings, dev)
}

#[test]
fn a_message_still_opens_after_its_sender_rotates_their_whole_identity() {
    // ⚠⚠ **A verify key used to live on the identity's *head* link, and a rotation replaces the
    // head.** So the moment Alice re-keyed, every message she had already written became
    // unreadable — not refused as a forgery, refused as *no record names that device key*, which is
    // the same sentence a real impostor gets. ⇒ what a signature was written under is history, and
    // history is not a field the present overwrites.
    let (mut alice, mut bob, first, (_am, bm), readings, dev) = talking_with_records();
    let early = alice
        .seal_message(&chan(), &dev, b"before the rotation")
        .unwrap();
    let delayed = alice
        .seal_message(&chan(), &dev, b"delayed in the network")
        .unwrap();
    assert_eq!(
        bob.open_message(&chan(), &early).unwrap(),
        b"before the rotation"
    );

    // Alice re-keys, and the epoch after it carries her new identity and her new device — so what
    // Bob knows about *who Alice is* is now the new record, and the old package is behind him.
    let mut alice2 = engine("did:plc:alice", 9);
    let (am2, alices) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
    let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm]);
    accept(&mut bob, &second, vec![alices, readings[1].clone()]).unwrap();

    // ⇒ The message that was still in flight when she re-keyed is still hers, and still opens.
    assert_eq!(
        bob.open_message(&chan(), &delayed).unwrap(),
        b"delayed in the network"
    );
}

#[test]
fn a_message_still_opens_after_its_package_leaves_the_current_record() {
    // ⚡ A package may be pruned from a later identity record once it is past `notAfter`
    // (`device.rs`'s `MAX_DEVICE_KEYS` note), and that is legitimate. What must not follow is that
    // the messages it signed stop being checkable — so the catalog keeps what the record drops.
    let (mut alice, mut bob, _first, _members, _readings, dev) = talking_with_records();
    let mine = alice
        .seal_message(&chan(), &dev, b"signed by a package since pruned")
        .unwrap();
    assert!(bob.open_message(&chan(), &mine).is_ok());

    // Alice publishes a record that no longer lists that package at all.
    let pruned =
        alice.sign_identity_record("2026-08-26T00:00:00.000Z", None, devices(7, Vec::new()));
    bob.identities
        .get_mut("did:plc:alice")
        .expect("Alice is established")
        .admit(
            &pruned,
            &verify_identity_record(&pruned).unwrap(),
            &verified_record_id(&pruned).unwrap(),
        )
        .unwrap();

    // ⇒ The key id is gone from who she is now, and the catalog still says what it was.
    assert!(bob
        .devices
        .contains_key(&("did:plc:alice".to_string(), dev.clone())));
    let again = alice
        .seal_message(&chan(), &dev, b"and this one too")
        .unwrap();
    assert!(bob.open_message(&chan(), &again).is_ok());
}

#[test]
fn the_head_signing_key_cannot_stand_in_for_a_branchs_historical_one() {
    // ⚠⚠ **The catalog answers *what is this key*, and the branch answers *may this key speak*.**
    // Collapse the two — look the verify key up by *person* rather than by key id — and a device
    // Alice minted today verifies a message claiming a key id from a month ago, which is exactly
    // the substitution a signature is supposed to make impossible.
    let (mut alice, mut bob, bundle, _members, _readings, dev) = talking_with_records();
    let real = alice.seal_message(&chan(), &dev, b"hello").unwrap();

    // Alice's *newer* device, established for her but named by no branch of this epoch.
    let newer = alice.mint_device_key("laptop", NOW + 1).unwrap();
    let rows = bob
        .stage_devices(vec![(
            ("did:plc:alice".to_string(), newer.key.key_id.clone()),
            to_array::<SIGN_KEY_LEN>(&newer.key.signing_public, "32").unwrap(),
        )])
        .unwrap();
    bob.install_devices(rows);

    // The forgery keeps the historical key id — the one the branch admits — and signs with the
    // newer key. It is refused because the key id names the key, not the person.
    let mut moved = real.clone();
    moved.signature = message::sign_message(
        alice
            .device_keys
            .get(&newer.key.key_id)
            .expect("just minted"),
        &signed_view(&moved, bundle.protocol_version),
    )
    .to_vec();
    assert_eq!(
        bob.open_message(&chan(), &moved).unwrap_err(),
        EngineError::Invalid("this message is not signed by the device it says wrote it")
    );
    assert_eq!(bob.chain_cost(&chan()), (0, 0));
    assert_eq!(bob.open_message(&chan(), &real).unwrap(), b"hello");
}

#[test]
fn a_sender_whose_identity_was_never_established_cannot_be_attributed() {
    // ⚡⚡ **The verify key comes from the member's own signed record, never from the epoch's
    // snapshot of it.** A minter writes the snapshot, and a minter is exactly the party a signature
    // has to be safe against — so a reader that never resolved Bob has no key to judge Bob's
    // messages under, and says so instead of guessing. ⚠ The honest cost: a member accepted
    // `unverified` is unreadable until their record is resolved.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 3);
    let am = member_of(&mut alice, true);
    let bm = member_of(&mut bob, false);
    let cm = member_of(&mut carol, false);
    let everyone = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];
    let bundle = provision(&mut alice, vec![am.clone(), bm, cm]);
    accept(&mut bob, &bundle, everyone.clone()).unwrap();
    accept(&mut alice, &bundle, everyone.clone()).unwrap();

    let bob_dev = device_of(&bundle, "did:plc:bob");
    let real = bob.seal_message(&chan(), &bob_dev, b"hello").unwrap();
    assert_eq!(alice.open_message(&chan(), &real).unwrap(), b"hello");

    // ⇒ Carol accepted the same epoch and holds the same root, having resolved only its minter.
    // The root opens the ciphertext; nothing here can say it was Bob who wrote it.
    accept(&mut carol, &bundle, vec![reading_of(&alice, &am)]).unwrap();
    assert!(carol.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert_eq!(
            carol.open_message(&chan(), &real).unwrap_err(),
            EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims"
            )
        );
}

#[test]
fn evidence_that_arrives_late_makes_a_sender_readable_without_a_new_epoch() {
    // ⚡⚡ **An outage on one member's PDS used to be permanent for the life of the epoch.** Bob
    // accepts a genesis he could not resolve Alice for — legitimate, and recorded as `unverified`.
    // Since [[D60]] her messages then have no verify key, so they are refused by name. Handing the
    // record in afterwards did nothing at all: re-presenting the head returned early, before the
    // evidence beside it was looked at. ⇒ the only ways back were a new epoch or a fresh engine.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 3);
    let (am, bm, cm) = (
        member_of(&mut alice, true),
        member_of(&mut bob, false),
        member_of(&mut carol, false),
    );
    let readings = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];
    let bundle = provision(&mut alice, vec![am, bm, cm]);
    sending(&mut alice, &bundle, &readings);

    // Carol accepts having resolved only the minter's own record — which is all acceptance
    // requires — because Bob's PDS was down when the epoch arrived.
    let accepted = accept(&mut carol, &bundle, vec![readings[0].clone()]).unwrap();
    assert_eq!(
        accepted.unverified,
        vec!["did:plc:bob".to_string(), "did:plc:carol".to_string()]
    );

    accept(&mut bob, &bundle, readings.clone()).unwrap();
    let bobs_dev = device_of(&bundle, "did:plc:bob");
    let his = bob
        .seal_message(&chan(), &bobs_dev, b"hello from bob")
        .unwrap();
    // Bob's message is unattributable while his record is missing — refused by name, and before a
    // single derivation runs.
    assert_eq!(
            carol.open_message(&chan(), &his).unwrap_err(),
            EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims"
            )
        );
    assert_eq!(carol.chain_cost(&chan()), (0, 0));

    // ⇒ His PDS answers, the caller re-presents **the same record** with the evidence beside it,
    // and that is the whole of the recovery: no new epoch, no restart, no re-walk.
    let before = carol.channel_head(&chan()).unwrap();
    let enriched = accept(&mut carol, &bundle, readings.clone()).unwrap();
    assert!(enriched.unverified.is_empty());
    assert_eq!(
        enriched
            .confirmed
            .iter()
            .map(|c| c.did.as_str())
            .collect::<Vec<_>>(),
        vec!["did:plc:alice", "did:plc:bob", "did:plc:carol"]
    );
    assert_eq!(
        carol.open_message(&chan(), &his).unwrap(),
        b"hello from bob"
    );

    // ⚠⚠ And the chain it accepted did not move: evidence answers *who*, and *which record this
    // channel continued from* was settled by the acceptance.
    let after = carol.channel_head(&chan()).unwrap();
    assert_eq!(
        (after.branch_id, after.epoch_number),
        (before.branch_id, before.epoch_number)
    );
    // ⓘ Nor did it forget what it had already heard — a position consumed stays consumed.
    assert_eq!(
        carol.open_message(&chan(), &his).unwrap_err(),
        EngineError::Invalid("this position has already been consumed")
    );
}

#[test]
fn late_evidence_about_somebody_this_epoch_does_not_cite_establishes_nothing() {
    // ⚠ The enrichment path runs the same coverage rule as an acceptance, and for the same reason:
    // a record resolved at some other address than the one the epoch cites answers a different
    // question. ⇒ it is `unverified` there and it is nothing here.
    let (_alice, bob, bundle, (_am, bm), readings, _dev) = talking_with_records();
    let mut carol = engine("did:plc:carol", 3);
    accept(&mut carol, &bundle, vec![readings[0].clone()]).unwrap();

    // ⓘ A genuinely different record of the same person — a later revision. Under D64 a *different
    // address* is no longer a different record, so expressing this needs different contents.
    let elsewhere = reading_of(
        &bob,
        &EngineMember {
            identity_seq: 4,
            ..bm.clone()
        },
    );
    let answered = accept(&mut carol, &bundle, vec![elsewhere]).unwrap();
    assert_eq!(answered.unverified, vec!["did:plc:bob".to_string()]);
    assert!(!carol.identities.contains_key("did:plc:bob"));
}

#[test]
fn a_device_this_branch_never_named_cannot_send_and_the_counter_does_not_move() {
    // ⚡⚡ **Holding a device key and being admitted on it are two facts, and only one of them was
    // checked.** A key minted after the epoch was cut — or revoked, or expired — is loaded here and
    // named by nothing the branch signed, so every recipient refuses the message by rule 0. Sending
    // it anyway spends a position on the chain that nobody will ever be able to fill.
    let (mut alice, mut bob, _bundle, _members, _readings, dev) = talking_with_records();
    let unlisted = alice.mint_device_key("laptop", NOW + 1).unwrap();

    assert_eq!(
        alice
            .seal_message(&chan(), &unlisted.key.key_id, b"from a stranger")
            .unwrap_err(),
        EngineError::Invalid(
            "this branch's member set does not name this identity on that device key"
        )
    );
    // ⇒ And the position the honest device would have used is untouched: the next message is 0.
    let real = alice
        .seal_message(&chan(), &dev, b"from the device it names")
        .unwrap();
    assert_eq!(real.pos, 0);
    assert_eq!(
        bob.open_message(&chan(), &real).unwrap(),
        b"from the device it names"
    );
}

#[test]
fn a_branch_the_chain_has_left_is_not_one_to_send_on() {
    // ⚠⚠ **A chain that restarts writes a second message at a coordinate one key has already
    // used.** Which is exactly what an old branch does once its chain state has been erased — or
    // once its root has come back out of the History Vault, where no chain state comes with it.
    //
    // ⇒ **The rule is no longer enforced, it is unexpressible.** `seal_message` used to take an
    // epoch, so *send on the one the chain has left* was a sentence a caller could say and the
    // engine had to refuse. Since [[D57]] reached the sending side the engine reads its own
    // canonicalization and there is no argument to get wrong: what a caller can still do is forget
    // the tip's root, and then there is nothing to send with.
    let (mut alice, _bob, first, (am, bm), readings, dev) = talking_with_records();
    let one = alice
        .seal_message(&chan(), &dev, b"while it is the head")
        .unwrap();

    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
    accept(&mut alice, &second, readings).unwrap();
    let two = alice
        .seal_message(&chan(), &dev, b"after moving on")
        .unwrap();
    // ⇒ A different branch, so a different tag and a chain of its own starting at zero — which is
    // the correct answer, where reusing the old chain's counter under a new root would not be.
    assert_ne!(one.branch_tag, two.branch_tag);
    assert_eq!(two.pos, 0);

    // ⚠ And forgetting the root the channel is working on stops the sending rather than silently
    // falling back to a branch whose chain state is gone.
    alice.forget_epoch(&chan(), "chan_epoch_2").unwrap();
    assert_eq!(
        alice
            .seal_message(&chan(), &dev, b"with nothing to send under")
            .unwrap_err(),
        EngineError::Invalid(
            "this engine does not hold the key of the record this channel is working on"
        )
    );
}

#[test]
fn forgetting_an_epoch_takes_every_key_derived_from_it() {
    // ⚡⚡ **`forget_epoch` reached the root and stopped there.** A receive chain key opens every
    // position from where it stands onwards and the skipped map is a pile of message keys held on
    // purpose — so the erasure left behind precisely the secrets the root was erased to destroy,
    // and sealed them into every checkpoint written afterwards.
    let (mut alice, mut bob, bundle, _members, _readings, dev) = talking_with_records();
    let branch_id = bid(&bundle);
    for text in [b"one".as_slice(), b"two".as_slice()] {
        let msg = alice.seal_message(&chan(), &dev, text).unwrap();
        bob.open_message(&chan(), &msg).unwrap();
    }
    assert!(bob.channels[&chan()]
        .chains
        .branches()
        .contains(branch_id.as_str()));

    bob.forget_epoch(&chan(), "chan_epoch_1").unwrap();
    assert!(!bob.holds_epoch(&chan(), "chan_epoch_1").unwrap());
    assert!(bob.channels[&chan()].chains.branches().is_empty());

    // ⚠⚠ And the checkpoint written after it carries nothing of that branch either — asserted on
    // the sealed bytes, because *the field is gone from the struct* is a claim about a struct.
    let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
    let iv = b64_decode(&sealed.iv).unwrap();
    let ciphertext = b64_decode(&sealed.ciphertext).unwrap();
    let bytes = checkpoint::open_checkpoint(
        &bob.checkpoint_key(),
        &sealing::SealedField {
            iv: to_array::<12>(&iv, "iv").unwrap(),
            ciphertext,
        },
    )
    .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    // ⓘ Once, and it is the accepted record: format 9 dropped the compacted floor that used to carry
    // a second copy of the same name. A chain would be another.
    assert_eq!(
        text.matches(branch_id.as_str()).count(),
        1,
        "the accepted record and nothing else; no chain names it"
    );
    assert!(!text.contains("\"skipped\""));
}

#[test]
fn a_message_is_checked_under_the_version_its_branch_was_written_at() {
    // ⚠⚠ **A signature covers the protocol version, and the constant is the version this build
    // *reads* at.** They agree today and will not after the next break — at which point every
    // message of every earlier epoch, including the ones a History Vault restore exists to give
    // back, would fail to verify. ⇒ the number travels with the branch, where it was signed.
    let (mut alice, mut bob, bundle, _members, _readings, dev) = talking_with_records();
    // Both parties pin this branch at a version that is not the one it was minted under. Nothing
    // else changes: the same root, the same record, the same device.
    let older = bundle.protocol_version - 1;
    for e in [&mut alice, &mut bob] {
        let slot = e.slot_of(&chan(), "chan_epoch_1").expect("one such record");
        e.epoch_keys
            .get_mut(&(chan(), slot))
            .and_then(|h| h.branch.as_mut())
            .expect("a branch")
            .protocol_version = older;
    }
    let msg = alice
        .seal_message(&chan(), &dev, b"written under an older rule")
        .unwrap();
    // The signature really is over the older transcript, and not the compile-time one.
    let key = bob.devices[&("did:plc:alice".to_string(), dev.clone())];
    assert!(message::verify_message(
        &key,
        &signed_view(&msg, older),
        &to_array::<64>(&msg.signature, "sig").unwrap()
    )
    .is_ok());
    assert!(message::verify_message(
        &key,
        &signed_view(&msg, bundle.protocol_version),
        &to_array::<64>(&msg.signature, "sig").unwrap()
    )
    .is_err());
    // ⇒ And the engine reads it under the branch's number, so it opens.
    assert_eq!(
        bob.open_message(&chan(), &msg).unwrap(),
        b"written under an older rule"
    );
}

#[test]
fn chains_and_skipped_keys_grow_with_every_admitted_device_and_nothing_caps_them() {
    // ⚠⚠ **This test asserts a FAULT, not a guarantee, and it inverts the day a total bound
    // lands.** Rule 0 bounds the chain map *per branch* by the signed member set — which is a real
    // bound and the right one, because it takes an admission to move it. What it is not is a bound
    // on **memory**: on an `open` channel an adversary admits themselves as many times as they
    // like, and each admitted DID may publish up to `MAX_DEVICE_KEYS` packages. ⇒ chains ×
    // (32 KiB of retained holes each) is a product of two numbers this engine does not choose.
    //
    // ⓘ **Counted, never timed.** An allocator's clock measures the machine; a length measures the
    // claim. See the analysis in `DESIGN_REVIEW` — the honest minimal boundary is a ceiling that
    // **refuses a new chain** rather than an eviction policy, because any eviction an attacker can
    // steer drops an honest chain, and the member limit that keeps the ceiling out of reach is a
    // product decision rather than the engine's.
    const SYBILS: usize = 3;
    const DEVICES_PER_SYBIL: usize = 2;
    const GAP: u64 = 20;

    let mut alice = engine("did:plc:alice", 1);
    let mut sybils: Vec<Account> = (0..SYBILS)
        .map(|i| engine(&format!("did:plc:sybil{i}"), 40 + i as u8))
        .collect();
    let mut members = vec![member_of(&mut alice, true)];
    for (i, s) in sybils.iter_mut().enumerate() {
        let keys: Vec<EngineDeviceKey> = (0..DEVICES_PER_SYBIL)
            .map(|d| {
                s.mint_device_key(&format!("dev{d}"), NOW)
                    .unwrap()
                    .key
                    .clone()
            })
            .collect();
        let m = EngineMember {
            did: format!("did:plc:sybil{i}"),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: keys,
        };
        members.push(cited(s, m));
    }
    let readings: Vec<EngineResolvedIdentity> = core::iter::once(reading_of(&alice, &members[0]))
        .chain(
            sybils
                .iter()
                .zip(&members[1..])
                .map(|(s, m)| reading_of(s, m)),
        )
        .collect();
    let bundle = provision(&mut alice, members.clone());
    sending(&mut alice, &bundle, &readings);
    for s in sybils.iter_mut() {
        accept(s, &bundle, readings.clone()).unwrap();
    }

    // Every sybil device speaks once, at a position `GAP` ahead of its chain — which is ordinary
    // behaviour for a device catching up, and leaves `GAP` retained keys behind it.
    for (i, s) in sybils.iter_mut().enumerate() {
        for key_id in &members[i + 1].device_keys {
            let mut last = None;
            for _ in 0..=GAP {
                last = Some(s.seal_message(&chan(), &key_id.key_id, b"x").unwrap());
            }
            alice
                .open_message(&chan(), &last.expect("one message"))
                .unwrap();
        }
    }

    let chains = alice.channels[&chan()].chains.recv_chains();
    let skipped = alice.channels[&chan()].chains.skipped_keys();
    assert_eq!(chains, SYBILS * DEVICES_PER_SYBIL);
    assert_eq!(skipped as u64, chains as u64 * GAP);
    // ✅ **The bound has landed, and this is what it changed and what it did not.** Both numbers are
    // still a linear function of how many identities a channel admitted — that part was never a bug,
    // it is what a channel *is* — but they are no longer unbounded: `MAX_RECV_CHAINS` and
    // `MAX_RETAINED_KEYS` refuse a new allocation with a name, and never evict one already held. ⓘ An
    // honest channel is nowhere near them, which is the point: the ceiling exists to make an
    // unbounded fault bounded and visible, not to be met.
    assert!(chains < crate::chains::MAX_RECV_CHAINS && skipped < crate::chains::MAX_RETAINED_KEYS);
    // ⇒ The refusal itself is asserted where it can be reached without a Sybil fleet — see
    // `chains::tests`. ⚠⚠ And it remains **not a member limit**: it bounds this device's memory, so
    // the same channel on a larger device is the same channel.
}

#[test]
fn a_platform_with_no_randomness_refuses_rather_than_ending_the_process() {
    // ⚠⚠ **`expect("OS randomness is available")` is the assumption, not the fact.** A sandbox with
    // no `getrandom(2)`, a browser with no `crypto` on the global, a container out of descriptors —
    // and in a release build with `panic = "abort"` the answer was the process, gone, mid-mint.
    let mut alice = engine("did:plc:alice", 1);
    wisy_crypto::random::fault::fail_after(0);
    let minted = alice.mint_device_key("phone", NOW);
    let drawn = create_dna("did:plc:alice");
    wisy_crypto::random::fault::restore();
    assert_eq!(minted.err(), Some(EngineError::RandomnessUnavailable));
    assert_eq!(drawn.err(), Some(EngineError::RandomnessUnavailable));
    // ⓘ And nothing was installed by the mint that failed.
    assert!(alice.device_keys.is_empty());
}

#[test]
fn a_nonce_that_could_not_be_drawn_leaves_the_send_counter_where_it_was() {
    // ⚡⚡ **The order inside `seal_message` is the whole assertion.** Drawing the nonce *after*
    // `send_at` would burn a position on a message that was never written — every reader keeps that
    // position as a hole for the life of the epoch, and the sender can never fill it, because the
    // counter only goes forward.
    let (mut alice, mut bob, _bundle, _members, _readings, dev) = talking_with_records();
    wisy_crypto::random::fault::fail_after(0);
    let refused = alice.seal_message(&chan(), &dev, b"never written");
    wisy_crypto::random::fault::restore();
    assert_eq!(refused.err(), Some(EngineError::RandomnessUnavailable));

    let real = alice
        .seal_message(&chan(), &dev, b"the first thing said here")
        .unwrap();
    assert_eq!(real.pos, 0);
    assert_eq!(
        bob.open_message(&chan(), &real).unwrap(),
        b"the first thing said here"
    );
}
