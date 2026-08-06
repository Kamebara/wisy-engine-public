//! The v2 ratchet itself: what a position costs, what a forgery cannot spend, and what survives a
//! restart.
//!
//! ⚡⚡ **Derive against a copy, authenticate, then keep** ([[D58]]) — most of what is asserted here is
//! that a refused message left the chain, its retained holes and every consumed position untouched.

use super::*;

/// Genesis, with both sides ready to talk: Bob has accepted, Alice has accepted her own record.
pub(super) fn talking() -> (Engine, Engine, EngineBundle, String) {
    let (mut alice, mut bob, bundle, readings) = genesis();
    accept(&mut bob, &bundle, readings.clone()).unwrap();
    sending(&mut alice, &bundle, &readings);
    let dev = device_of(&bundle, "did:plc:alice");
    (alice, bob, bundle, dev)
}

#[test]
fn a_hostile_position_is_refused_before_a_single_derivation() {
    // ⚡⚡ The live denial of service, and the assertion is the work rather than the answer.
    // `message_key_at` walked the chain from position 0 on **every** open, up to
    // `MAX_CHAIN_POSITION`, and the sender chooses `pos` — so one message could ask for a hundred
    // thousand HKDF invocations, repeatedly, and stored chain state alone did not close it: a
    // hostile position arriving FIRST leaves `next = 0` and every later message pays the walk
    // again. ⇒ the bound is checked before the work, and costs one comparison.
    let (mut alice, mut bob, _bundle, dev) = talking();
    assert_eq!(bob.chain_cost(&chan()), (0, 0));

    let mut hostile = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"unreachable")
        .unwrap();
    hostile.pos = wisy_protocol::message::MAX_CHAIN_POSITION;
    // ⓘ Re-signed, because since Q24 a rewritten position is refused for the signature before the
    // gap is ever consulted — so the bound is now only reachable by the member whose own device is
    // named, which is exactly who it has to hold against.
    let hostile = re_signed(&alice, hostile);
    assert_eq!(
        bob.open_message(&chan(), &hostile).unwrap_err(),
        EngineError::Invalid(
            "this position is further ahead of the chain than a chain is allowed to jump"
        )
    );
    // ⛔ Nothing derived, nothing allocated — the two halves of what a bounded refusal has to
    // prove, counted rather than timed.
    assert_eq!(bob.chain_cost(&chan()), (0, 0));

    // ⇒ And a refusal is not a queue: offering it again cannot grow the engine either.
    assert!(bob.open_message(&chan(), &hostile).is_err());
    assert_eq!(bob.chain_cost(&chan()), (0, 0));

    // The positive control: the honest message at the same moment is opened, for one chain and a
    // bounded handful of derivations. ⓘ Four rather than two, and the reason is the test's own
    // doing — the refused message was a real seal at position 0 whose `pos` was then rewritten, so
    // this one is at 1 and the chain keeps the hole under it. Which is the rule working: a
    // retained key is forward secrecy traded on purpose, and it is bounded by the gap.
    let honest = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
        .unwrap();
    assert_eq!(honest.pos, 1);
    assert_eq!(bob.open_message(&chan(), &honest).unwrap(), b"hello");
    assert_eq!(bob.chain_cost(&chan()), (1, 4));
}

#[test]
fn a_sender_this_branch_never_named_creates_no_chain() {
    // ⛔ Rule 0. Keyed on two strings off the wire, the chain map is an allocation primitive: a
    // stranger asks for a fresh 32 KiB of skipped-key budget per invented device id, and the
    // per-chain cap becomes the attack's multiplier instead of its bound. ⇒ a chain exists only
    // for a sender the branch's own signed member set names, on a key id it lists as live.
    let (mut alice, mut bob, bundle, dev) = talking();
    let real = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
        .unwrap();

    let mut forged_sender = real.clone();
    forged_sender.sender_did = "did:plc:mallory".into();
    assert_eq!(
        bob.open_message(&chan(), &forged_sender).unwrap_err(),
        EngineError::Invalid("this branch's member set does not name that sender on that device")
    );

    // ⓘ And a real member on a device this epoch never listed is the same refusal — coverage is
    // per key id, so a member with one live key does not vouch for a second.
    let mut forged_device = real.clone();
    forged_device.sender_key_id = "a-key-nobody-published".into();
    assert!(bob.open_message(&chan(), &forged_device).is_err());
    assert_eq!(bob.chain_cost(&chan()), (0, 0));

    // The positive control, and it is what makes the length meaningful: the same message from the
    // sender the branch does name allocates exactly one chain.
    assert!(bob.open_message(&chan(), &real).is_ok());
    assert_eq!(bob.chain_cost(&chan()).0, 1);
    assert_eq!(device_of(&bundle, "did:plc:alice"), dev);
}

#[test]
fn a_position_inside_the_gap_is_kept_once_and_a_replay_is_refused() {
    // The other two rules. A message that arrives before the ones under it leaves holes, and the
    // keys for those holes are kept — forward secrecy traded on purpose, bounded by the gap and by
    // the epoch. ⚠ Consuming one is final: a replay and an evicted hole get the SAME refusal,
    // deliberately, because the engine must not tell a sender which of the two it just did.
    let (mut alice, mut bob, _bundle, dev) = talking();
    let msgs: Vec<_> = (0..3)
        .map(|i| {
            alice
                .seal_message(&chan(), "chan_epoch_1", &dev, format!("m{i}").as_bytes())
                .unwrap()
        })
        .collect();

    // The last one first: the chain jumps to 3 and keeps the two keys it stepped over.
    assert_eq!(bob.open_message(&chan(), &msgs[2]).unwrap(), b"m2");
    assert_eq!(bob.open_message(&chan(), &msgs[0]).unwrap(), b"m0");
    assert_eq!(
        bob.open_message(&chan(), &msgs[0]).unwrap_err(),
        EngineError::Invalid("this position has already been consumed")
    );
    assert_eq!(bob.open_message(&chan(), &msgs[1]).unwrap(), b"m1");
    assert_eq!(
        bob.open_message(&chan(), &msgs[2]).unwrap_err(),
        EngineError::Invalid("this position has already been consumed")
    );
}

#[test]
fn the_branch_is_chosen_from_the_key_store_and_a_label_cannot_steer_it() {
    // ⚡⚡ D57. The branch feeds a KDF and an AAD, so a caller who names it does not get a wrong
    // answer — they choose the key schedule the message is judged under. ⇒ the engine derives it:
    // `channelTag` is `HKDF(epochRootKey, …)`, so producing one is proof of holding the root, and
    // a message is answered by matching its tag against the tags of the roots this engine HOLDS.
    let (mut alice, mut bob, _bundle, dev) = talking();
    let msg = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
        .unwrap();
    // ⓘ And it is the *branch* tag, not the channel tag the epoch record itself is filed under —
    // two derivations, because a record cannot be filed under a name containing its own address.
    assert_ne!(
        msg.branch_tag,
        bob.channel_tag(&chan(), "chan_epoch_1").unwrap()
    );

    let mut mislabelled = msg.clone();
    mislabelled.branch_tag = "a-tag-nobody-holds-the-root-for".into();
    assert_eq!(
            bob.open_message(&chan(), &mislabelled).unwrap_err(),
            EngineError::Invalid(
                "no epoch key this engine holds for that channel answers the tag this message was filed under"
            )
        );
    assert_eq!(bob.chain_cost(&chan()), (0, 0));
    assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"hello");
}

#[test]
fn a_restart_keeps_the_send_counter_and_every_position_already_consumed() {
    // ⚠⚠ Corrections 3 and 4 are both undone by a restart that forgets them: the send counter
    // would restart at 0 and spend one key's coordinates twice, and every receive chain would come
    // back at `next = 0` and treat a position it had already consumed as a fresh one. ⇒ the chains
    // are in the sealed checkpoint (format 4).
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    // ⓘ Both device seeds are kept, because a restart without one restores the acceptance and not
    // the access (D48.2) — and this test is about what the restart carries, not about that rule.
    let a_mint = alice.mint_device_key("dev", NOW).unwrap();
    let am = EngineMember {
        did: alice.did().to_string(),
        is_operator: true,
        identity_cid: format!("bafy-{}", alice.did()),
        identity_seq: 1,
        device_keys: vec![a_mint.key.clone()],
    };
    let mint = bob.mint_device_key("dev", NOW).unwrap();
    let bm = EngineMember {
        did: bob.did().to_string(),
        is_operator: false,
        identity_cid: format!("bafy-{}", bob.did()),
        identity_seq: 1,
        device_keys: vec![mint.key.clone()],
    };
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let bundle = provision(&mut alice, vec![am, bm]);
    accept(&mut bob, &bundle, readings.clone()).unwrap();
    sending(&mut alice, &bundle, &readings);
    let dev = device_of(&bundle, "did:plc:alice");

    let first = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"one")
        .unwrap();
    assert_eq!(bob.open_message(&chan(), &first).unwrap(), b"one");

    // Alice's own counter survives her restart: the next position is 1, not 0 again.
    let alice_state = alice.export_channel_checkpoint(&chan()).unwrap();
    let mut alice_back = engine("did:plc:alice", 1);
    alice_back
        .load_device_key(&a_mint.key.key_id, &a_mint.seed)
        .unwrap();
    alice_back.import_channel_checkpoint(&alice_state).unwrap();
    assert_eq!(
        alice_back
            .seal_message(&chan(), "chan_epoch_1", &dev, b"two")
            .unwrap()
            .pos,
        1
    );

    // And Bob's consumed position stays consumed across his.
    let bob_state = bob.export_channel_checkpoint(&chan()).unwrap();
    let mut bob_back = engine("did:plc:bob", 2);
    bob_back
        .load_device_key(&mint.key.key_id, &mint.seed)
        .unwrap();
    bob_back.import_channel_checkpoint(&bob_state).unwrap();
    assert_eq!(
        bob_back.open_message(&chan(), &first).unwrap_err(),
        EngineError::Invalid("this position has already been consumed")
    );
}

#[test]
fn a_forged_ciphertext_cannot_burn_the_position_of_a_real_one() {
    // ⚡⚡ **State moved before anything was authenticated.** The chain was advanced and the
    // position consumed to *produce* the key, and only then did AES-GCM say whether the message was
    // a message at all — so anything that could put bytes on the wire could spend every position in
    // advance and the real message behind it arrived as *already consumed*. ⓘ It needs no key: the
    // coordinates are public, and rule 0 only asks that the sender NAMED is a member.
    let (mut alice, mut bob, _bundle, dev) = talking();
    let real = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
        .unwrap();

    let mut forged = real.clone();
    *forged.ciphertext.last_mut().expect("a ciphertext") ^= 1;
    // ⓘ Signed by Alice's own device, because since Q24 that is the only ciphertext that reaches
    // AES-GCM at all. The rule is unchanged and still load-bearing: a device can send bytes that do
    // not open — through a bug, or on purpose — and a position must not be spent on them.
    let forged = re_signed(&alice, forged);
    assert!(bob.open_message(&chan(), &forged).is_err());
    // ⛔ The work was done and **nothing was kept**: no chain exists, so no position was consumed
    // and no skipped key was retained. ⓘ The derivation count rises because the derivation really
    // ran — a counter that pretended otherwise would be measuring the fix rather than the cost.
    assert_eq!(bob.chain_cost(&chan()), (0, 2));
    assert_eq!(bob.open_message(&chan(), &real).unwrap(), b"hello");
    assert_eq!(bob.chain_cost(&chan()), (1, 4));

    // ⇒ And the same holds inside an established chain, where a forgery could otherwise consume a
    // position the chain has already reached and leave the honest message with no key at all.
    let second = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"again")
        .unwrap();
    let mut forged_ahead = second.clone();
    forged_ahead.iv[0] ^= 1;
    let forged_ahead = re_signed(&alice, forged_ahead);
    assert!(bob.open_message(&chan(), &forged_ahead).is_err());
    assert_eq!(bob.open_message(&chan(), &second).unwrap(), b"again");
}

#[test]
fn two_branches_that_share_a_root_do_not_share_a_key_schedule() {
    // ⚠⚠ **`channelTag` is `HKDF(root, channel)` and the branch is not in it**, so two records
    // whose minter reused one root answer the same tag — and the engine picked whichever of them a
    // hash map happened to yield first. The message sealed on the other branch is then judged under
    // a key schedule it was never sealed under, and *which* one is not even deterministic.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
    let dev = device_of(&first, "did:plc:alice");

    // ⓘ Alice writes on each branch **while it is her head**, which is the only time she may —
    // a chain she has moved on from is not one to send on ([`Engine::seal_message`]).
    for reader in [&mut alice, &mut bob] {
        accept(reader, &first, readings.clone()).unwrap();
    }
    let on_first = alice
        .seal_message(&chan(), "chan_epoch_1", &dev, b"older")
        .unwrap();
    for reader in [&mut alice, &mut bob] {
        accept(reader, &second, readings.clone()).unwrap();
        reader.force_shared_root(&chan(), "chan_epoch_1", "chan_epoch_2");
    }
    let on_second = alice
        .seal_message(&chan(), "chan_epoch_2", &dev, b"newer")
        .unwrap();

    // ⇒ Each opens on its own branch's schedule, and neither arrival order changes which.
    assert_eq!(bob.open_message(&chan(), &on_second).unwrap(), b"newer");
    assert_eq!(bob.open_message(&chan(), &on_first).unwrap(), b"older");
    assert_ne!(on_first.branch_tag, on_second.branch_tag);
    // Two chains, because two branches — the coordinate is unique across a channel's whole life
    // rather than inside one honest epoch of it.
    assert_eq!(bob.chain_cost(&chan()).0, 2);
}
