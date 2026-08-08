//! The **writing** half of admission, exercised end to end — and the tests the reading half could not
//! write.
//!
//! ⚠⚠ **Every exhibit in `tests/admission.rs` is assembled by a helper in that file.** That was the
//! only way to test the rules while the engine could not produce a proof — and it means the suite was
//! agreeing with a second implementation of the transcript rather than with the one clients would use.
//! Here the engine issues and spends its own proofs, so a disagreement between the writing and reading
//! halves is a failure rather than a fixture nobody compared.
//!
//! ⛔⛔ **No epoch key appears in any call below.** That is the whole of D32.1a, asserted rather than
//! documented: passing a gate ends in a *signature*, and the newcomer's own mint at the next height
//! draws a fresh root.
//!
//! ⓘ What is deliberately **not** here: a forged capability, a wrong issuer fingerprint, a replayed
//! redemption. Those are `tests/admission.rs`'s, and they need documents no engine will ever produce —
//! which is why that file's hand-built helpers stay exactly where they are.

use super::*;
use crate::{create_gate, issue_gate_capability};

const SECRET: &str = "the answer is a password and is described as one";

fn gated_by(gate: EngineGate) -> EnginePolicy {
    EnginePolicy {
        join: Join::Gated.as_wire().to_string(),
        gate: Some(gate),
        ..default_policy()
    }
}

/// Alice's channel at height 1, under the policy given, with Bob outside it.
struct Outside {
    alice: Engine,
    bob: Engine,
    genesis: EngineBundle,
    am: EngineMember,
    bm: EngineMember,
    with_bob: Vec<EngineMember>,
}

fn outside(policy: EnginePolicy) -> Outside {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let genesis =
        provision_admitting(&mut alice, 1, None, policy, vec![am.clone()], vec![]).unwrap();
    Outside {
        with_bob: vec![am.clone(), bm.clone()],
        alice,
        bob,
        genesis,
        am,
        bm,
    }
}

/// Bob mints his own arrival at height 2 and a stranger walks the chain to it.
fn bob_arrives(w: &mut Outside, policy: EnginePolicy, proof: EngineAdmission) -> EngineBundle {
    let second = provision_admitting(
        &mut w.bob,
        2,
        Some(&w.genesis),
        policy,
        w.with_bob.clone(),
        vec![proof],
    )
    .unwrap();
    let readings = vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)];
    let mut carol = engine("did:plc:carol", 4);
    accept(&mut carol, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let delta = accept(&mut carol, &second, readings).unwrap().delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
    second
}

#[test]
fn an_invitation_is_issued_spent_and_accepted_with_the_inviter_offline() {
    // ⚡⚡ **D31's liveness claim, and it is the reason both halves take two signatures.** Alice signs
    // one capability and is then irrelevant: Bob spends it, mints height 2 with a fresh root, and a
    // stranger accepts the result. Nobody had to be online at the moment of joining, and no key of
    // Alice's was needed to make one.
    let mut w = outside(default_policy());
    let cap = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, u64::MAX)
        .unwrap();
    let proof = w
        .bob
        .redeem_capability(&cap, &w.genesis, &w.with_bob)
        .unwrap();

    // ⓘ The two derived fields, asserted where a client would otherwise be tempted to fill them in.
    assert_eq!(proof.redemption.previous_branch_id, bid(&w.genesis));
    assert_eq!(proof.redemption.epoch_number, 2);
    assert_eq!(
        proof.redemption.next_member_set_hash,
        resulting_hash(&w.with_bob)
    );

    let second = bob_arrives(&mut w, default_policy(), proof);
    assert_eq!(
        second.member_set_hash,
        proof_hash(&second),
        "the mint produced the membership the redemption named"
    );
}

/// The member-set hash a bundle's own carried redemption named.
fn proof_hash(bundle: &EngineBundle) -> String {
    bundle.admissions[0].redemption.next_member_set_hash.clone()
}

#[test]
fn a_gate_is_created_signed_and_spent_and_no_call_touches_an_epoch_key() {
    // ⚡ The whole gate lifecycle through the public API: mint a seed, publish the verify key in a
    // signed policy, seal the seed under the secret, and later open it only long enough to sign.
    let created = create_gate("epoch-code", SECRET).unwrap();
    let policy = gated_by(created.gate.clone());
    let mut w = outside(policy.clone());

    // ⛔ Whoever holds the code issues — no `Engine`, no membership, no identity. That *is* what a gate
    // is, and it is why rotation is its only revocation.
    let cap = issue_gate_capability(
        &chan(),
        &w.genesis,
        &created.sealed_seed,
        SECRET,
        w.bob.did(),
        0,
        u64::MAX,
    )
    .unwrap();
    assert_eq!(cap.capability.mode, "gate");
    // ⓘ A gate **is** a key, so it names itself — and `issuerSigningFp` is empty, which the reading
    // side checks rather than skips: a field a verifier ignores for one mode is a field a forger fills.
    assert_eq!(cap.capability.issuer, created.gate.verify_key);
    assert!(cap.capability.issuer_signing_fp.is_empty());

    let proof = w
        .bob
        .redeem_capability(&cap, &w.genesis, &w.with_bob)
        .unwrap();
    bob_arrives(&mut w, policy, proof);
}

#[test]
fn the_wrong_secret_and_the_wrong_gate_are_both_refused_before_a_signature_exists() {
    let created = create_gate("question", SECRET).unwrap();
    let w = outside(gated_by(created.gate.clone()));

    // ⓘ Fail-closed on the AEAD tag: a wrong answer yields no partial bytes and no capability.
    assert!(issue_gate_capability(
        &chan(),
        &w.genesis,
        &created.sealed_seed,
        "not the answer",
        w.bob.did(),
        0,
        u64::MAX,
    )
    .is_err());

    // ⛔ A well-formed envelope for a **different** gate opens perfectly and signs nothing. Without
    // this the person who typed the secret finds out at the far end of somebody else's join, in a
    // refusal that names their capability rather than their seed.
    let other = create_gate("question", SECRET).unwrap();
    assert_eq!(
        issue_gate_capability(
            &chan(),
            &w.genesis,
            &other.sealed_seed,
            SECRET,
            w.bob.did(),
            0,
            u64::MAX,
        )
        .err(),
        Some(EngineError::Invalid(
            "this seed is not the gate this channel publishes"
        ))
    );

    // ⚠ And a channel with no gate has nothing to issue under, whatever envelope is offered.
    let open = outside(open_policy());
    assert_eq!(
        issue_gate_capability(
            &chan(),
            &open.genesis,
            &created.sealed_seed,
            SECRET,
            open.bob.did(),
            0,
            u64::MAX,
        )
        .err(),
        Some(EngineError::Invalid("this channel has no gate"))
    );
}

#[test]
fn the_grinder_admits_themselves_and_gets_not_one_message_of_the_history() {
    // ⛔⛔ **The test the whole ruling is for.** Under v4, grinding the answer unsealed a key: the epoch
    // key itself for a code gate, or the ECDH private half every epoch was wrapped for. Both bought
    // the channel's history — permanently, invisibly, months later. Here the grind is *free* — Mallory
    // is handed the secret — and it buys a visible membership starting at the next height.
    let created = create_gate("question", SECRET).unwrap();
    let policy = gated_by(created.gate.clone());

    let mut alice = engine("did:plc:alice", 1);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, mm) = (member_of(&mut alice, true), member_of(&mut mallory, false));
    let genesis = provision_admitting(
        &mut alice,
        1,
        None,
        policy.clone(),
        vec![am.clone()],
        vec![],
    )
    .unwrap();

    // Alice says something under epoch 1, before anybody has passed the gate.
    let alice_reading = reading_of(&alice, &am);
    accept(&mut alice, &genesis, vec![alice_reading.clone()]).unwrap();
    let dev = device_of(&genesis, "did:plc:alice");
    let past = alice
        .seal_message(&chan(), &dev, b"said before the gate was passed")
        .unwrap();

    // Mallory grinds the answer, admits themselves at height 2, and mints it.
    let cap = issue_gate_capability(
        &chan(),
        &genesis,
        &created.sealed_seed,
        SECRET,
        mallory.did(),
        0,
        u64::MAX,
    )
    .unwrap();
    let both = vec![am.clone(), mm.clone()];
    let proof = mallory.redeem_capability(&cap, &genesis, &both).unwrap();
    accept(&mut mallory, &genesis, vec![alice_reading.clone()]).unwrap();
    let second = provision_admitting(
        &mut mallory,
        2,
        Some(&genesis),
        policy,
        both.clone(),
        vec![proof],
    )
    .unwrap();
    let readings = vec![alice_reading.clone(), reading_of(&mallory, &mm)];
    accept(&mut mallory, &second, readings.clone()).unwrap();

    // ⇒ ⚡⚡ **And epoch 1 stays shut.** The gate was never a recipient, so no wrap of epoch 1's root
    // was ever addressed to it and walking the chain to height 2 hands over nothing of height 1.
    assert_eq!(
        mallory.open_message(&chan(), &past).err(),
        Some(EngineError::Invalid(
            "no epoch key this engine holds for that channel answers the tag this message was filed under"
        )),
        "the gate delivered no key, so the history is not readable"
    );

    // ⚡ The positive control, and it is what makes the refusal above mean something: the membership is
    // real from here on. ⓘ Mallory minted height 2, so Mallory holds its root and Alice reads it.
    accept(&mut alice, &second, readings).unwrap();
    let dev = device_of(&second, "did:plc:mallory");
    let now = mallory
        .seal_message(&chan(), &dev, b"and everything after")
        .unwrap();
    assert_eq!(
        alice.open_message(&chan(), &now).unwrap(),
        b"and everything after"
    );
}

#[test]
fn a_capability_for_somebody_else_cannot_be_spent_here() {
    // ⚡⚡ **The joiner signs their own arrival, and this call cannot do otherwise** — it signs with the
    // identity it *is*. ⓘ Refused where the mistake is made, rather than by every reader afterwards.
    let w = outside(default_policy());
    let cap = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, "did:plc:carol", 0, u64::MAX)
        .unwrap();
    assert_eq!(
        w.bob.redeem_capability(&cap, &w.genesis, &w.with_bob).err(),
        Some(EngineError::Invalid(
            "a redemption is signed by the joiner the capability names"
        ))
    );
}

#[test]
fn a_redemption_names_the_membership_the_mint_produces_and_cannot_name_another() {
    // ⛔⛔ **The bundled-removal rule, from the writing side.** `nextMemberSetHash` is what stops a
    // valid redemption from riding inside a mint that *also* removes somebody — a removal is reported
    // and never refused, so without this field the record is otherwise flawless. ⇒ the hash is
    // computed from the very list that goes to `provision_epoch`, and is not a second copy beside it.
    //
    // ⚠ Three members on purpose. With two, Bob minting his own arrival and dropping Alice is caught
    // first by *a newcomer's own admission changed something besides admitting them* — a real rule,
    // and the wrong one for this claim. Here a **member** mints, so that rule is out of the way and
    // the only thing wrong with the record is the membership the redemption named.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 4);
    let (am, bm, cm) = (
        member_of(&mut alice, true),
        member_of(&mut bob, false),
        member_of(&mut carol, false),
    );
    let genesis = provision_admitting(
        &mut alice,
        1,
        None,
        default_policy(),
        vec![am.clone(), cm.clone()],
        vec![],
    )
    .unwrap();

    let cap = alice
        .issue_invite_capability(&chan(), &genesis, bob.did(), 0, u64::MAX)
        .unwrap();
    // Bob signs for the honest outcome: everybody who was here, plus himself.
    let honest = vec![am.clone(), cm.clone(), bm.clone()];
    let proof = bob.redeem_capability(&cap, &genesis, &honest).unwrap();

    // Alice mints that proof into a record that admits Bob **and throws Carol out**.
    let hostile = provision_admitting(
        &mut alice,
        2,
        Some(&genesis),
        default_policy(),
        vec![am.clone(), bm.clone()],
        vec![proof.clone()],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    let start = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];
    accept(&mut reader, &genesis, start.clone()).unwrap();
    let head = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &hostile,
            vec![reading_of(&alice, &am), reading_of(&bob, &bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission proof was not spent on this transition"
        )),
        "a redemption is good for one membership and this is not it"
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), head);

    // ⚡ The positive control: the same proof, in the mint it was signed for, is accepted.
    //
    // ⓘ From a second engine of Alice's, because the first one now holds a root for height 2 and an
    // epoch has one key — the rule that made the rival-branch work necessary, doing its job.
    let mut alice_again = engine("did:plc:alice", 1);
    let honest_mint = provision_admitting(
        &mut alice_again,
        2,
        Some(&genesis),
        default_policy(),
        honest,
        vec![proof],
    )
    .unwrap();
    let delta = accept(
        &mut reader,
        &honest_mint,
        vec![
            reading_of(&alice, &am),
            reading_of(&bob, &bm),
            reading_of(&carol, &cm),
        ],
    )
    .unwrap()
    .delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
}

#[test]
fn a_gate_of_a_kind_nobody_defined_is_not_created() {
    // ⓘ Refused at creation rather than at the first mint, so a gate never exists whose policy no
    // reader can parse. ⚠ The kind is product copy — how long the secret was meant to live — and this
    // is the only rule about it anywhere.
    assert_eq!(
        create_gate("magic-word", SECRET).err(),
        Some(EngineError::Invalid("unknown gate kind"))
    );
}

#[test]
fn two_gates_are_two_gates() {
    // ⚡ The seed is **random and not derived from the secret**, so the same answer twice is two
    // different authorities. ⓘ Which is the property that makes changing an answer a re-seal of one
    // gate rather than a rotation invalidating every capability already issued.
    let one = create_gate("question", SECRET).unwrap();
    let two = create_gate("question", SECRET).unwrap();
    assert_ne!(one.gate.verify_key, two.gate.verify_key);
    assert_ne!(one.sealed_seed.ciphertext, two.sealed_seed.ciphertext);
}
