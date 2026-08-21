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
use crate::types::{EngineAdmitCapability, EngineSignedCapability, EngineWrappedKey};
use crate::{capability_refusal, create_gate, issue_gate_capability};
use wisy_protocol::instant::MAX_INSTANT;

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
    alice: Account,
    bob: Account,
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
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, FAR_FUTURE)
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
fn a_member_who_founded_nothing_invites_and_is_then_irrelevant() {
    // ⚡⚡ **`mayAdmit` says *any member*, so it has to mean any member.** The chain here is two
    // delegations deep and the founder appears in neither of the second one's halves: Bob, who was
    // himself let in at height 2 and who owns no channel, signs a capability for Carol — and Carol
    // spends it, mints height 3 with a root she drew herself, and a stranger walks the whole chain
    // and sees her added. Alice signed nothing after height 1 and Bob signed nothing after the
    // capability.
    //
    // ⓘ The client-side counterpart is the locator: an invitation lives in the repository of
    // whoever wrote it, so a reader that only asked the founder's could never find this one. The rule
    // was enforced here and unreachable there, which is the worst arrangement of the two.
    let mut w = outside(default_policy());
    let cap = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, FAR_FUTURE)
        .unwrap();
    let proof = w
        .bob
        .redeem_capability(&cap, &w.genesis, &w.with_bob)
        .unwrap();
    let second = bob_arrives(&mut w, default_policy(), proof);

    let mut carol = engine("did:plc:carol", 5);
    let cm = member_of(&mut carol, false);
    let with_carol = vec![w.am.clone(), w.bm.clone(), cm.clone()];

    // ⛔ Bob's key, not Alice's — and he is neither the founder nor an operator.
    let from_bob = w
        .bob
        .issue_invite_capability(&chan(), &second, carol.did(), 0, FAR_FUTURE)
        .unwrap();
    assert_eq!(from_bob.capability.issuer, "did:plc:bob");
    let hers = carol
        .redeem_capability(&from_bob, &second, &with_carol)
        .unwrap();

    let third = provision_admitting(
        &mut carol,
        3,
        Some(&second),
        default_policy(),
        with_carol.clone(),
        vec![hers],
    )
    .unwrap();

    let readings = vec![
        reading_of(&w.alice, &w.am),
        reading_of(&w.bob, &w.bm),
        reading_of(&carol, &cm),
    ];
    let mut stranger = engine("did:plc:dave", 6);
    accept(&mut stranger, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    accept(
        &mut stranger,
        &second,
        vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)],
    )
    .unwrap();
    let delta = accept(&mut stranger, &third, readings).unwrap().delta;
    assert_eq!(delta.added, vec!["did:plc:carol".to_string()]);
}

#[test]
fn the_capability_worth_spending_is_the_one_the_predecessor_would_accept() {
    // ⚡⚡ **A joiner can be holding two invitations and only one of them works.** Both are genuine
    // signatures over the same sentence, written by two members into two repositories; what tells
    // them apart is a rule the joiner cannot see by looking at either — `mayAdmit` in the
    // predecessor's *signed* policy. ⇒ picking the first one found is picking at random, and the
    // person who picks wrong is told they were invited, mints an epoch every reader refuses, and
    // learns nothing about why.
    //
    // ⓘ Issuing is deliberately not where this is caught: a member with no `mayAdmit` can sign
    // whatever they like, because a signature is a claim and not an authority. The rule lives in the
    // channel's rules, and this is that rule asked before anything is minted rather than after.
    let admits_only_the_creator = EnginePolicy {
        may_admit: Authority::Creator.as_wire().to_string(),
        ..default_policy()
    };
    let mut w = outside(admits_only_the_creator.clone());
    let cap = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, FAR_FUTURE)
        .unwrap();
    let proof = w
        .bob
        .redeem_capability(&cap, &w.genesis, &w.with_bob)
        .unwrap();
    let second = bob_arrives(&mut w, admits_only_the_creator.clone(), proof);

    let mut carol = engine("did:plc:carol", 5);
    let cm = member_of(&mut carol, false);
    let with_carol = vec![w.am.clone(), w.bm.clone(), cm.clone()];

    // Two invitations for Carol, both real, both signed by a member of this channel.
    let from_bob = w
        .bob
        .issue_invite_capability(&chan(), &second, carol.did(), 0, FAR_FUTURE)
        .unwrap();
    let from_alice = w
        .alice
        .issue_invite_capability(&chan(), &second, carol.did(), 0, FAR_FUTURE)
        .unwrap();
    let bob_record = reading_of(&w.bob, &w.bm).record;
    let alice_record = reading_of(&w.alice, &w.am).record;

    // ⛔ Bob's is refused, by name and before anything exists to refuse it in.
    assert_eq!(
        capability_refusal(&chan(), &second, &from_bob, Some(&bob_record), 1_000).unwrap(),
        Some(
            "an admission proof names an issuer this channel's rules do not authorise".to_string()
        )
    );
    // ⇒ and Alice's is the one to spend.
    assert_eq!(
        capability_refusal(&chan(), &second, &from_alice, Some(&alice_record), 1_000).unwrap(),
        None
    );

    // ⚡⚡ **And the answer is the channel's, not this function's.** Carol spends the one she was told
    // to and a stranger walking the chain admits her — which is what makes the refusal above a
    // prediction that came true rather than an opinion.
    let hers = carol
        .redeem_capability(&from_alice, &second, &with_carol)
        .unwrap();
    let third = provision_admitting(
        &mut carol,
        3,
        Some(&second),
        admits_only_the_creator.clone(),
        with_carol.clone(),
        vec![hers],
    )
    .unwrap();
    let readings = vec![
        reading_of(&w.alice, &w.am),
        reading_of(&w.bob, &w.bm),
        reading_of(&carol, &cm),
    ];
    let mut stranger = engine("did:plc:dave", 6);
    accept(&mut stranger, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    accept(
        &mut stranger,
        &second,
        vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)],
    )
    .unwrap();
    let head = stranger.channel_head(&chan()).unwrap();
    let delta = accept(&mut stranger, &third, readings.clone())
        .unwrap()
        .delta;
    assert_eq!(delta.added, vec!["did:plc:carol".to_string()]);

    // ⛔ The negative control, and it is the whole reason the choice matters: had Carol spent Bob's,
    // the mint would have been refused and the channel would have moved nowhere.
    let mut carol_again = engine("did:plc:carol", 5);
    let cm2 = member_of(&mut carol_again, false);
    let with_carol2 = vec![w.am.clone(), w.bm.clone(), cm2.clone()];
    let wasted = carol_again
        .redeem_capability(&from_bob, &second, &with_carol2)
        .unwrap();
    let doomed = provision_admitting(
        &mut carol_again,
        3,
        Some(&second),
        admits_only_the_creator,
        with_carol2,
        vec![wasted],
    )
    .unwrap();
    let mut reader = engine("did:plc:erin", 8);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    accept(
        &mut reader,
        &second,
        vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)],
    )
    .unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &doomed,
            vec![
                reading_of(&w.alice, &w.am),
                reading_of(&w.bob, &w.bm),
                reading_of(&carol_again, &cm2)
            ]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission proof names an issuer this channel's rules do not authorise"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
    assert_ne!(head, stranger.channel_head(&chan()).unwrap());
}

#[test]
fn what_a_capability_cannot_answer_for_is_named_before_anything_is_minted() {
    // ⚡ Every way one of two invitations can be the wrong one to reach for, asked of the same
    // predecessor so that exactly one thing differs each time.
    //
    // ⛔⛔ **And none of these is an acceptance verdict.** What is being answered is *which document
    // in hand is worth spending*; the epoch minted on the survivor is judged in full, by every
    // reader, afterwards — which is what the test above asserts and this one relies on.
    let w = outside(default_policy());
    let good = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 1_000, 2_000)
        .unwrap();
    let record = reading_of(&w.alice, &w.am).record;
    let asked = |cap: &EngineSignedCapability, issuer, at| {
        capability_refusal(&chan(), &w.genesis, cap, issuer, at).unwrap()
    };

    // ⚡ The positive control first, and every case below moves one thing away from it.
    assert_eq!(asked(&good, Some(&record), 1_500), None);

    // 1 · The window, judged against the instant the mint would carry — the only clock in the rule.
    assert_eq!(
        asked(&good, Some(&record), 2_001),
        Some("an admission proof has expired or is not yet valid".to_string())
    );
    assert!(asked(&good, Some(&record), 999).is_some());

    // 2 · ⚠⚠ **The issuer's keys could not be read, which is *not knowing* and must not read as
    // fine.** A caller with no identity record in hand has established nothing about which key signed
    // this, and a pass here would be a client admitting itself on a document it never checked.
    assert_eq!(
        asked(&good, None, 1_500),
        Some(
            "the issuer of an admission proof has no identity this reader could resolve"
                .to_string()
        )
    );
    // ⓘ And somebody else's record is the same absence, not a different rule: it establishes the
    // wrong person's key, so this issuer's is still unknown.
    let bobs = reading_of(&w.bob, &w.bm).record;
    assert!(asked(&good, Some(&bobs), 1_500).is_some());

    // 3 · ⛔ The bytes. A capability whose fields were moved after signing is refused for the
    // signature and not for the field, because the field is what somebody chose to write.
    let tampered = EngineSignedCapability {
        capability: EngineAdmitCapability {
            joiner_did: "did:plc:mallory".into(),
            ..good.capability.clone()
        },
        ..good.clone()
    };
    assert_eq!(
        asked(&tampered, Some(&record), 1_500),
        Some("this permission is not signed by the authority it names".to_string())
    );

    // 4 · ⚡⚡ **A different channel, by the founder half.** An rkey is unique inside one repository,
    // so a capability for somebody else's channel of the same name is a real signature about a real
    // channel — and spending it here would be the confusion D10 exists to end.
    let elsewhere = EngineChannelIdentity {
        founded_by: "did:plc:mallory".into(),
        ..chan()
    };
    assert_eq!(
        capability_refusal(&elsewhere, &w.genesis, &good, Some(&record), 1_500).unwrap(),
        Some("an admission proof is about a different channel".to_string()),
        "the founder half is compared to the anchor, never to the other half of the same document"
    );

    // 5 · ⓘ A door that admits nobody. The capability is untouched and the rules changed under it.
    let closed = provision_admitting(
        &mut engine("did:plc:alice", 1),
        1,
        None,
        EnginePolicy {
            join: Join::Closed.as_wire().to_string(),
            ..default_policy()
        },
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();
    assert_eq!(
        capability_refusal(&chan(), &closed, &good, Some(&record), 1_500).unwrap(),
        Some("the channel is closed and this epoch adds someone".to_string())
    );
}

/// A channel that asks for a code gate. ⓘ The verify key is empty and is *meant* to be: since D32.1j
/// the caller states the **kind** and the engine draws the door, because a gate a caller could name is
/// a gate a caller could choose.
fn wants_a_code_gate() -> EnginePolicy {
    gated_by(EngineGate {
        kind: "epoch-code".into(),
        verify_key: String::new(),
        secrets: None,
    })
}

/// The code one accepted record publishes for its own members, read back the way a client does:
/// publish, accept, then open with the root that acceptance installed.
fn code_of(
    reader: &mut Engine,
    bundle: &EngineBundle,
    readings: Vec<EngineResolvedIdentity>,
) -> String {
    accept(reader, bundle, readings).unwrap();
    let route = reader
        .readable_branch_routes(&chan())
        .into_iter()
        .find(|r| r.epoch_id == bundle.epoch_id)
        .expect("the record this engine just accepted is readable");
    reader
        .read_gate_code(&chan(), &route.branch_id)
        .unwrap()
        .expect("a code gate publishes a code")
}

#[test]
fn a_code_gate_admits_one_arrival_and_the_arrival_hangs_the_next_door() {
    // ⚡⚡ **The whole of D32.1j through the public API.** Alice founds a code-gated channel and never
    // touches it again. Bob is given the code, walks in, and the epoch *he* mints carries a door
    // **he** could not choose and a code every member of that epoch — including Bob — can read. The
    // creator is not in the loop for the second arrival, or the tenth.
    let policy = wants_a_code_gate();
    let mut w = outside(policy.clone());

    // ⚡ The caller asked for a kind; the engine drew a key and published both envelopes with it.
    let first = w.genesis.policy.gate.clone().unwrap();
    assert_eq!(first.kind, "epoch-code");
    assert!(!first.verify_key.is_empty());
    let published = first.secrets.clone().unwrap();

    // ⛔⛔ **The window is the epoch's own instant plus the fixed span**, so nobody who holds the code
    // can write themselves a longer one.
    assert_eq!(
        published.not_after,
        w.genesis.created_at + wisy_protocol::policy::GATE_WINDOW_MS
    );

    // ⚡ Alice reads the code off her own record — the root is the membership test, and she has it.
    let genesis = w.genesis.clone();
    let alices_reading = reading_of(&w.alice, &w.am);
    let code = code_of(&mut w.alice, &genesis, vec![alices_reading.clone()]);

    // ⛔ Whoever holds the code issues — no `Engine`, no membership, no identity, and no envelope
    // passed in: the seed is on the record where a keyless joiner can reach it.
    let cap = issue_gate_capability(&chan(), &w.genesis, None, &code, w.bob.did(), 0, FAR_FUTURE)
        .unwrap();
    assert_eq!(cap.capability.mode, "gate");
    // ⓘ A gate **is** a key, so it names itself — and `issuerSigningFp` is empty, which the reading
    // side checks rather than skips: a field a verifier ignores for one mode is a field a forger fills.
    assert_eq!(cap.capability.issuer, first.verify_key);
    assert!(cap.capability.issuer_signing_fp.is_empty());
    // ⛔⛔ **`FAR_FUTURE` was asked for and the gate's window is what came back.** On this door the
    // issuer *is* the holder, so a window the issuer picks bounds nothing.
    assert_eq!(cap.capability.not_after, published.not_after);

    let proof = w
        .bob
        .redeem_capability(&cap, &w.genesis, &w.with_bob)
        .unwrap();
    let second = bob_arrives(&mut w, policy.clone(), proof);

    // ⛔⛔ **One code, one entry — and the epoch says so itself.** Bob's client passed the channel's
    // own rules in, exactly as a carry-forward client would, and the door that came out is not the one
    // he walked through.
    let next = second.policy.gate.clone().unwrap();
    assert_eq!(second.policy.join, "gated");
    assert_eq!(next.kind, "epoch-code");
    assert_ne!(next.verify_key, first.verify_key);
    assert!(next.secrets.is_some());
    // ⚡ And nothing else moved with it: redrawing a door is not a licence to restate the governance.
    assert_eq!(second.policy.may_mint, policy.may_mint);
    assert_eq!(second.policy.may_admit, policy.may_admit);
    assert_eq!(second.policy.may_change_policy, policy.may_change_policy);
    assert_eq!(second.policy.rules_version, policy.rules_version);

    // ⛔ The same code, offered against the epoch it opened, buys nothing: the seed it unseals is not
    // the key those rules name.
    assert!(issue_gate_capability(
        &chan(),
        &second,
        None,
        &code,
        "did:plc:carol",
        0,
        FAR_FUTURE
    )
    .is_err());

    // ⚡⚡ **And Bob, who arrived a moment ago, can hand the next person in.** That is the creator
    // leaving the loop: a member reads the code from the epoch they were wrapped into.
    let mut carol = engine("did:plc:carol", 9);
    // ⓘ Bob accepts the predecessor first: he minted height 2 but has never read height 1 back, and a
    // record that names a predecessor this engine has not accepted is a missing dependency, not a
    // fault. That is the ordinary shape of a joiner's first sweep.
    let readings = vec![alices_reading.clone(), reading_of(&w.bob, &w.bm)];
    accept(&mut w.bob, &genesis, vec![alices_reading.clone()]).unwrap();
    let next_code = code_of(&mut w.bob, &second, readings);
    assert_ne!(next_code, code);
    assert!(issue_gate_capability(
        &chan(),
        &second,
        None,
        &next_code,
        carol.did(),
        0,
        FAR_FUTURE
    )
    .is_ok());

    // ⛔ A stranger holding no root of this channel reads nothing, and the refusal is the absence of a
    // key rather than a permission check somebody could be granted.
    accept(&mut carol, &genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let route = carol.readable_branch_routes(&chan()).into_iter().next();
    assert!(
        route.is_none(),
        "a non-member holds no branch of this channel"
    );
}

#[test]
fn a_code_gate_is_redrawn_even_by_a_mint_that_admits_nobody() {
    // ⚡⚡ **The half that makes the rule a rule.** If a door only moved when somebody arrived, a code
    // would survive every ordinary re-key — a window nobody chose and no reader can see.
    let policy = wants_a_code_gate();
    let mut w = outside(policy.clone());

    let again = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        policy.clone(),
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();

    assert_eq!(again.policy.join, "gated");
    assert_ne!(
        again.policy.gate.as_ref().unwrap().verify_key,
        w.genesis.policy.gate.as_ref().unwrap().verify_key
    );
}

#[test]
fn a_question_gate_keeps_the_key_its_owner_chose() {
    // ⛔ **The door that is deliberately outside this rule.** An answer is meant to persist and its
    // lifecycle belongs to whoever chose it; redrawing it at every height would mean re-telling
    // everybody the question. ⓘ Asserted, because *unchanged* is the kind of claim that stops being
    // true without anybody noticing.
    let created = create_gate("question", SECRET).unwrap();
    let policy = gated_by(created.gate.clone());
    let mut w = outside(policy.clone());

    assert_eq!(w.genesis.policy.gate, policy.gate);
    let again = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        policy.clone(),
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();
    assert_eq!(again.policy.gate, policy.gate);
}

#[test]
fn the_wrong_secret_and_the_wrong_gate_are_both_refused_before_a_signature_exists() {
    let created = create_gate("question", SECRET).unwrap();
    let w = outside(gated_by(created.gate.clone()));

    // ⓘ Fail-closed on the AEAD tag: a wrong answer yields no partial bytes and no capability.
    assert!(issue_gate_capability(
        &chan(),
        &w.genesis,
        Some(&created.sealed_seed),
        "not the answer",
        w.bob.did(),
        0,
        FAR_FUTURE,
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
            Some(&other.sealed_seed),
            SECRET,
            w.bob.did(),
            0,
            FAR_FUTURE,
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
            Some(&created.sealed_seed),
            SECRET,
            open.bob.did(),
            0,
            FAR_FUTURE,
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
        Some(&created.sealed_seed),
        SECRET,
        mallory.did(),
        0,
        FAR_FUTURE,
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
        .issue_invite_capability(&chan(), &w.genesis, "did:plc:carol", 0, FAR_FUTURE)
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
        .issue_invite_capability(&chan(), &genesis, bob.did(), 0, FAR_FUTURE)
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
fn the_same_admission_intent_is_rebased_onto_the_settled_head_and_still_admits_only_forward() {
    // ⛔⛔ **The positive half of the replay rule, and the one claim phase 5.2 left unwritten.** A
    // redemption names the transition it is spent on — predecessor, height, resulting membership — so a
    // proof signed for height 2 is refused at height 3. That is the rule; the question it leaves open is
    // whether an honest joiner whose height was taken by somebody else can still get in.
    //
    // ⚡⚡ **They can, and the capability is never reissued.** The *intent* — who may enter, through
    // which door, inside which window — is one signed document with a life of its own; only the
    // **spending** of it is bound to a transition. ⇒ a rebase is the joiner re-signing a redemption
    // against the head that settled, and the inviter is still offline. Without this the replay rule
    // would mean *lose a race, ask for a new invitation*, and a channel where two people join at once
    // would be one where somebody is quietly told to go away.
    let mut w = outside(default_policy());
    let ar = reading_of(&w.alice, &w.am);
    let br = reading_of(&w.bob, &w.bm);

    // Alice signs one capability, and does not sign another for the rest of this test.
    let cap = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, FAR_FUTURE)
        .unwrap();
    let stale = w
        .bob
        .redeem_capability(&cap, &w.genesis, &w.with_bob)
        .unwrap();

    // Something is said under epoch 1, before Bob has any claim at all.
    sending(&mut w.alice, &w.genesis, std::slice::from_ref(&ar));
    let dev = device_of(&w.genesis, "did:plc:alice");
    let under_one = w
        .alice
        .seal_message(&chan(), &dev, b"said under epoch one")
        .unwrap();

    // ⚡⚡ **The race, in its real shape: two rivals at height 2.** Both add nobody, both are honest, and
    // both name genesis — so they carry the *same* epoch id and the same member set, and differ only in
    // the root each minter drew. One of them settles. ⓘ Which is why a rebase is onto **this** head and
    // not merely onto one at the right height.
    let settled = provision_admitting(
        &mut engine("did:plc:alice", 1),
        2,
        Some(&w.genesis),
        default_policy(),
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();
    let rival = provision_admitting(
        &mut engine("did:plc:alice", 1),
        2,
        Some(&w.genesis),
        default_policy(),
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();
    assert_eq!(settled.epoch_id, rival.epoch_id);
    assert_eq!(settled.member_set_hash, rival.member_set_hash);
    assert_ne!(bid(&settled), bid(&rival));

    sending(&mut w.alice, &settled, std::slice::from_ref(&ar));
    let dev = device_of(&settled, "did:plc:alice");
    let under_two = w
        .alice
        .seal_message(&chan(), &dev, b"said under epoch two")
        .unwrap();

    // Bob spends the same capability against each — the rival he happened to fetch, and the head that
    // settled. ⓘ Same capability object both times: the *intent* is one signed document with a life of
    // its own, and only the **spending** of it is bound to a transition.
    let on_rival = w.bob.redeem_capability(&cap, &rival, &w.with_bob).unwrap();
    let rebased = w
        .bob
        .redeem_capability(&cap, &settled, &w.with_bob)
        .unwrap();
    assert_eq!(
        rebased.capability, stale.capability,
        "the intent is unchanged and Alice signed nothing new"
    );
    assert_eq!(rebased.redemption.previous_branch_id, bid(&settled));
    assert_eq!(rebased.redemption.epoch_number, 3);

    // ⚡⚡ **And these two differ in exactly one field.** Same height, same resulting membership, same
    // capability — so the refusal below is the predecessor binding on its own, with no other rule able
    // to answer for it.
    assert_eq!(
        rebased.redemption.epoch_number,
        on_rival.redemption.epoch_number
    );
    assert_eq!(
        rebased.redemption.next_member_set_hash,
        on_rival.redemption.next_member_set_hash
    );
    assert_ne!(
        rebased.redemption.previous_branch_id,
        on_rival.redemption.previous_branch_id
    );

    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![ar.clone()]).unwrap();
    accept(&mut reader, &settled, vec![ar.clone()]).unwrap();
    let head = reader.channel_head(&chan()).unwrap();

    // ⚡ Two negative controls, and they are the rule this test is the other side of. First the stale
    // one: signed for height 2, carried at height 3.
    let mut refused = |proof| {
        let mint = provision_admitting(
            &mut engine("did:plc:alice", 1),
            3,
            Some(&settled),
            default_policy(),
            w.with_bob.clone(),
            vec![proof],
        )
        .unwrap();
        accept(&mut reader, &mint, vec![ar.clone(), br.clone()]).err()
    };
    let not_here = Some(EngineError::Invalid(
        "an admission proof was not spent on this transition",
    ));
    assert_eq!(refused(stale), not_here);
    // ⛔⛔ **And the one nothing in this suite asserted: right height, wrong predecessor.** An epoch id
    // is the channel and the height, so without the branch binding these two rivals are indistinguishable
    // to a redemption — and a proof spent on a branch that lost would be spendable again on the one that
    // won, which is a replay wearing the right number.
    assert_eq!(refused(on_rival), not_here);
    assert_eq!(reader.channel_head(&chan()).unwrap(), head);

    // ⇒ And the rebased one is accepted. ⓘ Minted by Alice this time, so what Bob receives arrives as a
    // wrap addressed to his device rather than as a root he drew himself — which is what makes the two
    // refusals below statements about **delivery** and not about who happened to hold a key.
    let third = provision_admitting(
        &mut engine("did:plc:alice", 1),
        3,
        Some(&settled),
        default_policy(),
        w.with_bob.clone(),
        vec![rebased],
    )
    .unwrap();
    let delta = accept(&mut reader, &third, vec![ar.clone(), br.clone()])
        .unwrap()
        .delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
    assert!(delta.removed.is_empty());

    // ⛔⛔ **And the whole of forward secrecy, on the joiner who got in the second time.** Bob walks the
    // chain from genesis, which is what any new member does, and every epoch he passes hands him
    // exactly what it was addressed to him — nothing, until the one that admits him.
    accept(&mut w.bob, &w.genesis, vec![ar.clone()]).unwrap();
    accept(&mut w.bob, &settled, vec![ar.clone()]).unwrap();
    accept(&mut w.bob, &third, vec![ar.clone(), br.clone()]).unwrap();
    let shut = Some(EngineError::Invalid(
        "no epoch key this engine holds for that channel answers the tag this message was filed under",
    ));
    assert_eq!(
        w.bob.open_message(&chan(), &under_one).err(),
        shut,
        "the epoch Bob's capability was issued under stays shut"
    );
    assert_eq!(
        w.bob.open_message(&chan(), &under_two).err(),
        shut,
        "and so does the epoch that took the height he was joining at"
    );

    // ⚡ The positive control for the pair above: from epoch 3 on, he reads everything.
    sending(&mut w.alice, &third, &[ar.clone(), br]);
    let dev = device_of(&third, "did:plc:alice");
    let after = w
        .alice
        .seal_message(&chan(), &dev, b"and everything from here")
        .unwrap();
    assert_eq!(
        w.bob.open_message(&chan(), &after).unwrap(),
        b"and everything from here"
    );
}

#[test]
fn a_window_this_protocol_cannot_carry_is_refused_before_a_seed_is_opened() {
    // ⛔⛔ **`notAfter: u64::MAX` — *never expires*, written the obvious way, and a capability no
    // browser can receive.** Above 2⁵³ a JavaScript number stops being exact, so the document fails
    // while it is being **serialised**: not at a rule, not with a reason, and at the far end of
    // somebody's join. ⇒ the engine will not mint one, and the reading side refuses one by name.
    //
    // ⚡ The bound rather than a wider wire: carrying every `u64` as a `BigInt` would change how the
    // whole protocol crosses, for a value nothing wants — a window is meant to be short, and 2⁵³ ms is
    // the year 287396.
    // ⓘ A **question** gate, so the key stays the one this test named. Since D32.1j a code gate's key
    // is drawn by the engine at every height, and what is under test here is a gate as an authority.
    let created = create_gate("question", SECRET).unwrap();
    let policy = gated_by(created.gate.clone());
    let w = outside(policy);
    let unrepresentable = Some(EngineError::Invalid(
        "an admission window must name instants this protocol can carry",
    ));

    // ⚡ The positive control, and it is the bound itself: the largest instant this protocol carries is
    // issued, so what is refused below is being **past** it and not being large.
    assert!(w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, MAX_INSTANT)
        .is_ok());

    for claimed in [MAX_INSTANT + 1, u64::MAX] {
        assert_eq!(
            w.alice
                .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, claimed)
                .err(),
            unrepresentable
        );
        // ⛔ And under a gate, where the refusal has to arrive **before the envelope is opened** — a
        // window a caller got wrong must not be answered by first putting the gate's signing seed on
        // the heap to sign nothing.
        assert_eq!(
            issue_gate_capability(
                &chan(),
                &w.genesis,
                Some(&created.sealed_seed),
                SECRET,
                w.bob.did(),
                0,
                claimed,
            )
            .err(),
            unrepresentable
        );
    }

    // ⚠⚠ **Both ends, and the ruling named only `notAfter`.** The objection is that an *instant* is
    // unrepresentable rather than that a window ends late, so a `notBefore` past the bound is the same
    // document that cannot be read back.
    assert_eq!(
        w.alice
            .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), u64::MAX, FAR_FUTURE)
            .err(),
        unrepresentable
    );
}

#[test]
fn a_hostile_window_is_refused_on_the_way_in_and_moves_nothing() {
    // ⛔⛔ **The reading half of the same rule, and the state test the ruling asked for.** An engine
    // that will not *mint* one says nothing about a record somebody else published: a hostile minter
    // writes the sentinel by hand, and what a reader owes is a refusal that costs the channel nothing.
    // ⇒ the head is read before and after, and it is the same head.
    let mut w = outside(default_policy());
    let cap = w
        .alice
        .issue_invite_capability(&chan(), &w.genesis, w.bob.did(), 0, FAR_FUTURE)
        .unwrap();

    // The capability is real — Alice signed it — and one field of it is then moved past the bound.
    // ⓘ Which breaks its signature too, and that is the point of asserting the *named* refusal: the
    // representability rule runs first, so a reader is told what is actually wrong with the document.
    let hostile = EngineSignedCapability {
        capability: EngineAdmitCapability {
            not_after: u64::MAX,
            ..cap.capability.clone()
        },
        ..cap.clone()
    };
    let proof = w
        .bob
        .redeem_capability(&hostile, &w.genesis, &w.with_bob)
        .unwrap();
    let second = provision_admitting(
        &mut w.bob,
        2,
        Some(&w.genesis),
        default_policy(),
        w.with_bob.clone(),
        vec![proof],
    )
    .unwrap();

    let mut reader = engine("did:plc:carol", 4);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let head = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &second,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission proof names an instant this protocol cannot carry"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), head);
}

#[test]
fn no_epoch_root_is_ever_wrapped_for_the_gate() {
    // ⛔⛔ **Attack test, phase 5.2 · the v4 arrangement tried as a wrap.** Under v4 the gate *was* a
    // recipient — the epoch key was wrapped for its public key — and that fusion is exactly what made
    // grinding an answer buy the channel's whole history. D32.5 deleted the machinery; this is what
    // makes the deletion a rule rather than an absence.
    //
    // ⚡⚡ **Two statements, and the first is the stronger one.** There is no way to *ask* for it: a
    // mint's recipients are derived from `members`, and a gate has no DID and no device key, so the
    // wrap list of a gated channel names exactly the people in its member set. The second is for the
    // minter who builds one anyway.
    // ⓘ A **question** gate, so the key stays the one this test named. Since D32.1j a code gate's key
    // is drawn by the engine at every height, and what is under test here is a gate as an authority.
    let created = create_gate("question", SECRET).unwrap();
    let policy = gated_by(created.gate.clone());
    let w = outside(policy);

    // 1 · The gate is in the signed policy for the whole of this channel's life, and in no wrap.
    assert!(w.genesis.policy.gate.is_some());
    for wrap in &w.genesis.device_wraps {
        assert!(
            w.genesis
                .member_set
                .iter()
                .any(|m| m.did == wrap.member_did),
            "every wrap is addressed to a member this epoch names"
        );
        assert_ne!(wrap.member_did, created.gate.verify_key);
    }

    // 2 · ⛔ And a minter who addresses one to the gate by hand is refused by the coverage rule, which
    // is where a wrap and the member set are compared. ⓘ The refusal names the gate as a stranger,
    // because by this rule's reckoning that is exactly what it is — the exception that used to excuse
    // it went with the v4 machinery, and an exception is indistinguishable from the passenger it
    // covers.
    let mut smuggled = w.genesis.clone();
    let honest = smuggled.device_wraps[0].clone();
    smuggled.device_wraps.push(EngineWrappedKey {
        member_did: created.gate.verify_key.clone(),
        ..honest
    });
    let entries = entries_of(&smuggled);
    assert!(check_coverage(
        &smuggled,
        &entries,
        &Default::default(),
        &Default::default()
    )
    .is_err());

    // 3 · And through the front door it does not even reach that rule: the header committed to the
    // wrap list, so the extra one is a bundle that no longer hashes to what its minter signed.
    assert_eq!(
        verify_epoch_bundle(&smuggled).err(),
        Some(EngineError::Invalid(
            "device wraps do not hash to the signed deviceWrapsDigest"
        ))
    );
}

#[test]
fn a_newcomer_carrying_a_real_gate_proof_still_admits_only_themselves() {
    // ⛔⛔ **Attack test, phase 5.2 · the removal that rides in on a genuine admission.** The proof is
    // everything the policy asks for — the channel's own gate signed it, the joiner signed the
    // redemption, and it names this predecessor and this height. The only thing wrong with the record
    // is that admitting one person is not all it does.
    //
    // ⚡⚡ A removal is *reported and never validated*, because no verifier can tell a departure from an
    // outage — which is why a stranger may not carry one. The rule that lets honest removals through is
    // the same rule that would have let this through beside them.
    // ⓘ A **question** gate, so the key stays the one this test named. Since D32.1j a code gate's key
    // is drawn by the engine at every height, and what is under test here is a gate as an authority.
    let created = create_gate("question", SECRET).unwrap();
    let policy = gated_by(created.gate.clone());

    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let mut mallory = engine("did:plc:mallory", 9);
    let (am, cm, mm) = (
        member_of(&mut alice, true),
        member_of(&mut carol, false),
        member_of(&mut mallory, false),
    );
    let genesis = provision_admitting(
        &mut alice,
        1,
        None,
        policy.clone(),
        vec![am.clone(), cm.clone()],
        vec![],
    )
    .unwrap();

    // Mallory holds the code and a perfectly good capability, and mints an arrival that drops Carol.
    let cap = issue_gate_capability(
        &chan(),
        &genesis,
        Some(&created.sealed_seed),
        SECRET,
        mallory.did(),
        0,
        FAR_FUTURE,
    )
    .unwrap();
    let without_carol = vec![am.clone(), mm.clone()];
    let proof = mallory
        .redeem_capability(&cap, &genesis, &without_carol)
        .unwrap();
    accept(&mut mallory, &genesis, vec![reading_of(&alice, &am)]).unwrap();
    let hostile = provision_admitting(
        &mut mallory,
        2,
        Some(&genesis),
        policy.clone(),
        without_carol,
        vec![proof],
    )
    .unwrap();

    let mut reader = engine("did:plc:dora", 6);
    accept(
        &mut reader,
        &genesis,
        vec![reading_of(&alice, &am), reading_of(&carol, &cm)],
    )
    .unwrap();
    let head = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &hostile,
            vec![reading_of(&alice, &am), reading_of(&mallory, &mm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "a newcomer's own admission changed something besides admitting them"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), head);

    // ⚡ The positive control, and it is the same capability: arriving is what it authorises, so what
    // was refused above is what the mint did *besides* arriving.
    let mut mallory_again = engine("did:plc:mallory", 9);
    let mm2 = member_of(&mut mallory_again, false);
    let everyone = vec![am.clone(), cm.clone(), mm2.clone()];
    let cap = issue_gate_capability(
        &chan(),
        &genesis,
        Some(&created.sealed_seed),
        SECRET,
        mallory_again.did(),
        0,
        FAR_FUTURE,
    )
    .unwrap();
    let proof = mallory_again
        .redeem_capability(&cap, &genesis, &everyone)
        .unwrap();
    accept(&mut mallory_again, &genesis, vec![reading_of(&alice, &am)]).unwrap();
    let honest = provision_admitting(
        &mut mallory_again,
        2,
        Some(&genesis),
        policy,
        everyone,
        vec![proof],
    )
    .unwrap();
    let delta = accept(
        &mut reader,
        &honest,
        vec![
            reading_of(&alice, &am),
            reading_of(&carol, &cm),
            reading_of(&mallory_again, &mm2),
        ],
    )
    .unwrap()
    .delta;
    assert_eq!(delta.added, vec!["did:plc:mallory".to_string()]);
    assert!(delta.removed.is_empty());
}

#[test]
fn minting_and_admitting_are_two_grants_and_a_real_capability_buys_neither() {
    // ⛔⛔ **Attack test, phase 5.2 · both directions, with a capability the channel's own gate signed.**
    // `mayMint` and `mayAdmit` are separate authorities: a channel may grant either without the other,
    // and a verifier must refuse for the one that is missing, under its **own** name.
    //
    // ⚠⚠ **A gate, on purpose.** Under `invite` the issuer is a member and is itself measured against
    // `mayAdmit`, so a refusal would have two possible sources and an `A | B` assertion over them would
    // survive one of the rules being deleted. A gate satisfies the door outright, which leaves exactly
    // one question, about the minter.
    // ⓘ A **question** gate, so the key stays the one this test named. Since D32.1j a code gate's key
    // is drawn by the engine at every height, and what is under test here is a gate as an authority.
    let created = create_gate("question", SECRET).unwrap();
    let gated = gated_by(created.gate.clone());

    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut zoe = engine("did:plc:zoe", 7);
    let (am, bm, zm) = (
        member_of(&mut alice, true),
        member_of(&mut bob, false),
        member_of(&mut zoe, false),
    );

    // ⓘ Alice is the creator and an operator; Bob is an ordinary member and the minter under test.
    let carry = |policy: EnginePolicy, minter: &mut Engine, from: &EngineBundle, proof| {
        provision_admitting(
            minter,
            2,
            Some(from),
            policy,
            vec![am.clone(), bm.clone(), zm.clone()],
            vec![proof],
        )
    };
    let start = |policy: EnginePolicy, alice: &mut Engine| {
        provision_admitting(alice, 1, None, policy, vec![am.clone(), bm.clone()], vec![]).unwrap()
    };

    // 1 · May mint, may not admit. ⇒ a member holding a perfect capability still may not be the one who
    // carries somebody in.
    let mints_only = EnginePolicy {
        may_admit: Authority::Creator.as_wire().to_string(),
        ..gated.clone()
    };
    let genesis = start(mints_only.clone(), &mut alice);
    let cap = issue_gate_capability(
        &chan(),
        &genesis,
        Some(&created.sealed_seed),
        SECRET,
        zoe.did(),
        0,
        FAR_FUTURE,
    )
    .unwrap();
    let proof = zoe
        .redeem_capability(&cap, &genesis, &[am.clone(), bm.clone(), zm.clone()])
        .unwrap();
    accept(&mut bob, &genesis, vec![reading_of(&alice, &am)]).unwrap();
    let by_bob = carry(mints_only, &mut bob, &genesis, proof).unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(
        &mut reader,
        &genesis,
        vec![reading_of(&alice, &am), reading_of(&bob, &bm)],
    )
    .unwrap();
    let head = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &by_bob,
            vec![
                reading_of(&alice, &am),
                reading_of(&bob, &bm),
                reading_of(&zoe, &zm)
            ]
        )
        .err(),
        Some(EngineError::Invalid(
            "its minter is not allowed to admit anybody here"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), head);

    // 2 · **The mirror**, and it is the direction nothing asserted. May admit, may not mint: the grant
    // on carrying somebody in is not a grant on minting, and the refusal arrives before the door is
    // consulted at all.
    let admits_only = EnginePolicy {
        may_mint: Authority::Creator.as_wire().to_string(),
        ..gated.clone()
    };
    let mut alice2 = engine("did:plc:alice", 1);
    let genesis2 = start(admits_only.clone(), &mut alice2);
    let cap2 = issue_gate_capability(
        &chan(),
        &genesis2,
        Some(&created.sealed_seed),
        SECRET,
        zoe.did(),
        0,
        FAR_FUTURE,
    )
    .unwrap();
    let mut zoe2 = engine("did:plc:zoe", 7);
    let zm2 = member_of(&mut zoe2, false);
    let proof2 = zoe2
        .redeem_capability(&cap2, &genesis2, &[am.clone(), bm.clone(), zm2.clone()])
        .unwrap();
    let mut bob2 = engine("did:plc:bob", 2);
    accept(&mut bob2, &genesis2, vec![reading_of(&alice, &am)]).unwrap();
    let by_bob2 = provision_admitting(
        &mut bob2,
        2,
        Some(&genesis2),
        admits_only,
        vec![am.clone(), bm.clone(), zm2.clone()],
        vec![proof2],
    )
    .unwrap();
    let mut reader2 = engine("did:plc:dora", 6);
    accept(
        &mut reader2,
        &genesis2,
        vec![reading_of(&alice, &am), reading_of(&bob, &bm)],
    )
    .unwrap();
    let head2 = reader2.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader2,
            &by_bob2,
            vec![
                reading_of(&alice, &am),
                reading_of(&bob, &bm),
                reading_of(&zoe2, &zm2)
            ]
        )
        .err(),
        Some(EngineError::Invalid(
            "its minter is not allowed to mint in this channel"
        ))
    );
    assert_eq!(reader2.channel_head(&chan()).unwrap(), head2);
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
