//! The door, end to end: a bundle that carries its proofs, and an engine that reads them.
//!
//! ⚡⚡ **These are the tests the previous two rounds could not write.** The rules landed first —
//! [[D32.1d]]'s channel binding, [[D32.1e]]'s issuer key, [[D32.1f]]'s derivation of it, [[D32.1g]]'s
//! removal case — and every one of them was asserted against `verify_epoch_transition` with the
//! documents handed straight in, because `admissions` was hard-coded empty and **no proof could reach
//! the rule to be refused by it**. The bundle carries them now, so each rule is asserted where a
//! forger would actually meet it.

use super::*;
use crate::types::{EngineAdmitCapability, EngineGate, EngineRedemption};
use wisy_crypto::encoding::b64;
use wisy_protocol::capability::{capability_id, sign_capability, sign_redemption};

/// The channel these tests run in. ⓘ `default_policy()` outright: the default **is** `invite` now, and
/// stating it as anything else here would test a door this suite is specifically about.
fn invite_policy() -> EnginePolicy {
    default_policy()
}

/// The gate's key, held by nobody in this file. ⓘ A gate is a key and not a person, which is why it is
/// a keypair here rather than an [`Engine`].
fn gate_key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[7u8; 32])
}

/// A gated channel whose door is a **question**, so the key above stays the channel's.
///
/// ⚡⚡ **The kind is what makes this file's fixtures possible, and it is not a dodge.** Every test here
/// is about a gate as an *admission authority* — who may carry a proof, whose signature counts, what a
/// malformed key does — and none of them is about a code's lifecycle. Since D32.1j a code gate's key is
/// drawn by the engine at every height, so a test that named one would be testing a value the engine
/// overwrites. ⓘ The lifecycle itself is asserted in `issuing.rs`, against the gate the engine minted.
fn gated_policy() -> EnginePolicy {
    EnginePolicy {
        join: Join::Gated.as_wire().to_string(),
        gate: Some(EngineGate {
            kind: "question".into(),
            verify_key: b64(&gate_key().public_bytes()),
            secrets: None,
        }),
        ..default_policy()
    }
}

/// An exhibit built the way the engine will read it: the documents go through `to_admissions` first,
/// and what gets signed is exactly the bytes that come back.
///
/// ⚡ Not a second construction of the transcript. A test that assembled its own signing input would
/// pass while the engine hashed something else — which is the one failure a signature test cannot be
/// allowed to have.
fn invite(
    issuer: &Engine,
    joiner: &Engine,
    previous: &EngineBundle,
    number: u64,
    next_member_set_hash: &str,
) -> EngineAdmission {
    let capability = EngineAdmitCapability {
        v: 1,
        founded_by: chan().founded_by,
        channel_id: chan().channel_id,
        joiner_did: joiner.did().to_string(),
        mode: "invite".into(),
        issuer: issuer.did().to_string(),
        issuer_signing_fp: signing_fp_of(issuer),
        // ⓘ The version a new channel is founded under, which is what `default_policy` states. A
        // capability is redeemed under the rules it was issued under, so a literal here would drift
        // from the fixture the moment the ceiling moved.
        rules_version: wisy_protocol::policy::RULES_VERSION_CEILING,
        not_before: 0,
        not_after: FAR_FUTURE,
        authority_version: None,
    };
    let redemption = EngineRedemption {
        v: 1,
        founded_by: chan().founded_by,
        channel_id: chan().channel_id,
        joiner_did: joiner.did().to_string(),
        capability_id: String::new(),
        previous_branch_id: bid(previous),
        epoch_number: number,
        next_member_set_hash: next_member_set_hash.to_string(),
        authority_version: None,
    };
    signed(issuer, joiner, capability, redemption)
}

/// A capability from the channel's gate, spent by the joiner.
///
/// ⓘ `issuerSigningFp` is empty and the issuer **is** the verify key: a gate publishes no identity
/// record, so there is no second key to name.
fn gate_admission(
    gate: &Ed25519KeyPair,
    joiner: &Engine,
    previous: &EngineBundle,
    number: u64,
    next_member_set_hash: &str,
) -> EngineAdmission {
    let capability = EngineAdmitCapability {
        v: 1,
        founded_by: chan().founded_by,
        channel_id: chan().channel_id,
        joiner_did: joiner.did().to_string(),
        mode: "gate".into(),
        issuer: b64(&gate_key().public_bytes()),
        issuer_signing_fp: String::new(),
        // ⓘ The version a new channel is founded under, which is what `default_policy` states. A
        // capability is redeemed under the rules it was issued under, so a literal here would drift
        // from the fixture the moment the ceiling moved.
        rules_version: wisy_protocol::policy::RULES_VERSION_CEILING,
        not_before: 0,
        not_after: FAR_FUTURE,
        authority_version: None,
    };
    let redemption = EngineRedemption {
        v: 1,
        founded_by: chan().founded_by,
        channel_id: chan().channel_id,
        joiner_did: joiner.did().to_string(),
        capability_id: String::new(),
        previous_branch_id: bid(previous),
        epoch_number: number,
        next_member_set_hash: next_member_set_hash.to_string(),
        authority_version: None,
    };
    signed_by(gate, joiner.identity_signing_key(), capability, redemption)
}

/// Sign an exhibit's two documents with the two keys the engine will check them against.
fn signed(
    issuer: &Engine,
    joiner: &Engine,
    capability: EngineAdmitCapability,
    redemption: EngineRedemption,
) -> EngineAdmission {
    signed_by(
        issuer.identity_signing_key(),
        joiner.identity_signing_key(),
        capability,
        redemption,
    )
}

/// The same, by key rather than by member — a gate has no DID to be named by.
fn signed_by(
    capability_key: &Ed25519KeyPair,
    redemption_key: &Ed25519KeyPair,
    capability: EngineAdmitCapability,
    mut redemption: EngineRedemption,
) -> EngineAdmission {
    // ⓘ The id is derived, so it is filled in from the capability rather than chosen (D64).
    let unsigned = EngineAdmission {
        capability,
        capability_signature: vec![0u8; 64],
        redemption: redemption.clone(),
        redemption_signature: vec![0u8; 64],
    };
    let view = to_admissions(std::slice::from_ref(&unsigned)).unwrap();
    redemption.capability_id = capability_id(&view[0].capability);

    let with_id = EngineAdmission {
        redemption,
        ..unsigned
    };
    let view = to_admissions(std::slice::from_ref(&with_id)).unwrap();
    EngineAdmission {
        capability_signature: sign_capability(capability_key, &view[0].capability).to_vec(),
        redemption_signature: sign_redemption(redemption_key, &view[0].redemption).to_vec(),
        ..with_id
    }
}

fn signing_fp_of(e: &Engine) -> String {
    signing_fingerprint(&to_array::<32>(&e.signing_public(), "32 bytes").unwrap())
}

/// Alice's channel under `invite`, with Bob waiting outside and everything a mint at height 2 needs.
struct Waiting {
    alice: Account,
    bob: Account,
    genesis: EngineBundle,
    with_bob: Vec<EngineMember>,
    am: EngineMember,
    bm: EngineMember,
}

fn waiting() -> Waiting {
    waiting_under(invite_policy())
}

fn waiting_under(policy: EnginePolicy) -> Waiting {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let genesis =
        provision_admitting(&mut alice, 1, None, policy, vec![am.clone()], vec![]).unwrap();
    Waiting {
        with_bob: vec![am.clone(), bm.clone()],
        alice,
        bob,
        genesis,
        am,
        bm,
    }
}

#[test]
fn an_invited_newcomer_enters_and_a_newcomer_without_a_proof_does_not() {
    // ⚡ The positive control the other three tests are only meaningful against: the whole path —
    // capability, redemption, both signatures, the digest, the chain rule — works.
    let mut w = waiting();
    let hash = resulting_hash(&w.with_bob);
    let proof = invite(&w.alice, &w.bob, &w.genesis, 2, &hash);

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![proof],
    )
    .unwrap();
    assert_eq!(
        second.member_set_hash, hash,
        "the redemption named this set"
    );

    let readings = vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)];
    let mut carol = engine("did:plc:carol", 4);
    accept(&mut carol, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let delta = accept(&mut carol, &second, readings.clone()).unwrap().delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
}

#[test]
fn a_newcomer_who_shows_nothing_is_refused_and_the_channel_does_not_move() {
    // ⛔ **The bypass phase 5.2 exists to close.** Before the bundle carried proofs this was `mayAdmit`
    // alone, and `mayAdmit` is `any-member` by default — so a member could add anybody to an `invite`
    // channel and the `join` mode was documentation.
    let mut w = waiting();
    let bare = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &bare,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "a newcomer arrives with no proof of admission"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn a_correct_fingerprint_does_not_make_a_forged_invitation_an_invitation() {
    // ⛔⛔ **The attack the signature check exists for, and the one a fingerprint alone cannot stop.**
    // Mallory writes a capability naming Alice as the issuer *and naming Alice's real signing key* —
    // which is public, so she can. Every check the chain rule makes passes: Alice is in the
    // predecessor's set, `mayAdmit` permits her, she is still there afterwards, and the fingerprint is
    // exactly the one Alice's confirmed record publishes.
    //
    // ⚡ What refuses it is that the bytes were signed by Mallory. ⓘ Which is why the signature check
    // runs **after** the chain rule and not before: the rule is what established that Alice's key is
    // the key this document had to be signed under.
    let mut w = waiting();
    let mallory = engine("did:plc:mallory", 9);
    let hash = resulting_hash(&w.with_bob);

    let honest = invite(&w.alice, &w.bob, &w.genesis, 2, &hash);
    let forged = signed(
        &mallory,
        &w.bob,
        honest.capability.clone(),
        honest.redemption.clone(),
    );
    assert_eq!(
        forged.capability.issuer_signing_fp, honest.capability.issuer_signing_fp,
        "the forgery names the right key — that is the point of it"
    );

    // ⓘ Minted by Alice, who is entitled to mint and entitled to admit. Everything about the *mint* is
    // in order; the forgery is the exhibit, which is the only thing left to refuse it.
    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![forged],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &second,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission capability's signature does not verify"
        ))
    );

    // ⚠⚠ **And the channel did not move.** A refusal that left the head advanced would be an
    // acceptance with a complaint attached.
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn an_invitation_naming_a_key_its_issuer_does_not_publish_is_refused() {
    // ⚡⚡ **A rotation ends an authority, and nothing else does.** Whether the named key is one Alice
    // retired or one she never held is a distinction this layer cannot make and does not need: the
    // question it answers is *is this the key her confirmed record publishes*, and both answers are
    // no. ⓘ The two directions — a capability written before a rotation, and one written after it by
    // whoever kept the old key — are asserted where they can be told apart, in
    // `wisy_protocol::transition::tests::an_identity_rotation_ends_an_outstanding_invitation`.
    let mut w = waiting();
    let stranger = engine("did:plc:alice", 7);
    let hash = resulting_hash(&w.with_bob);

    let honest = invite(&w.alice, &w.bob, &w.genesis, 2, &hash);
    let elsewhere = signed(
        &w.alice,
        &w.bob,
        EngineAdmitCapability {
            issuer_signing_fp: signing_fp_of(&stranger),
            ..honest.capability.clone()
        },
        honest.redemption.clone(),
    );

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![elsewhere],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &second,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission proof was signed under a key its issuer no longer publishes"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn the_public_transition_check_is_structural_and_says_so() {
    // ⛔⛔ **A verdict that stops one step short of the thing it is named for.** The public check reads
    // two bundles and applies the chain rule to them — heights, minter, roles, the door. Under `gated`
    // every structural field of a forgery can be right: the mode matches the door, the issuer *is* the
    // verify key the predecessor's policy names, the redemption binds this predecessor, this height and
    // this exact membership. What is wrong is the pair of signatures, and this form **authenticates no
    // admission exhibit at all**.
    //
    // ⚠⚠ **And not for want of the gate key.** The predecessor's signed policy hands over the
    // capability's verify key, right here, in the argument this function already has. What it is handed
    // no route to is the **joiner's** identity, and a redemption is signed by the joiner — so the pair
    // can never both be checked here. A half-authenticated exhibit is worse than an unauthenticated
    // one, because it reads as a checked one ⇒ this form claims **no** admission authentication, and
    // the name now says so.
    let mut w = waiting_under(gated_policy());
    let impostor = Ed25519KeyPair::from_seed(&[8u8; 32]);
    let hash = resulting_hash(&w.with_bob);
    let forged = gate_admission(&impostor, &w.bob, &w.genesis, 2, &hash);

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        gated_policy(),
        w.with_bob.clone(),
        vec![forged],
    )
    .unwrap();

    // ⓘ Asserted as `Ok`, deliberately. This is not the function's bug being tolerated — it is the
    // function's **scope**, written down where a reader will meet it: it declares no admission
    // authentication, and pretending otherwise is what the old name did.
    assert!(
        inspect_epoch_transition(&w.genesis, &second, "did:plc:alice").is_ok(),
        "the structural rule authenticates no admission exhibit, gate key in hand or not"
    );

    // ⚡⚡ **And the complete verdict refuses it.** One acceptance boundary, and it is this one.
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &second,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission capability's signature does not verify"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn a_founding_record_may_not_carry_a_proof_of_admission() {
    // ⛔⛔ **The exhibit no rule would have read.** Genesis has no predecessor, so every obligation
    // `check_admissions` imposes is vacuous: nothing to compare a branch id against, no previous policy
    // to name a door, and no newcomer, because the founding membership is the record's own first
    // statement.
    //
    // ⚠⚠ **And the bundle is otherwise flawless.** The digest is recomputed over the forgery, so the
    // minter's own signature covers it and `verify_epoch_bundle` is perfectly happy — which is the
    // point: a signature is a statement about bytes and never about whether anything read them.
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, _) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let impostor = Ed25519KeyPair::from_seed(&[8u8; 32]);

    // ⓘ A capability that names nothing real, which is exactly what is available at genesis: there is
    // no predecessor to name and no membership yet to have resulted.
    let stowaway = signed_by(
        &impostor,
        &impostor,
        EngineAdmitCapability {
            v: 1,
            founded_by: chan().founded_by,
            channel_id: chan().channel_id,
            joiner_did: bob.did().to_string(),
            mode: "gate".into(),
            issuer: b64(&gate_key().public_bytes()),
            issuer_signing_fp: String::new(),
            // ⓘ The version a new channel is founded under, which is what `default_policy` states. A
            // capability is redeemed under the rules it was issued under, so a literal here would drift
            // from the fixture the moment the ceiling moved.
            rules_version: wisy_protocol::policy::RULES_VERSION_CEILING,
            not_before: 0,
            not_after: FAR_FUTURE,
            authority_version: None,
        },
        EngineRedemption {
            v: 1,
            founded_by: chan().founded_by,
            channel_id: chan().channel_id,
            joiner_did: bob.did().to_string(),
            capability_id: String::new(),
            previous_branch_id: String::new(),
            epoch_number: 1,
            next_member_set_hash: String::new(),
            authority_version: None,
        },
    );

    let forged = provision_admitting(
        &mut alice,
        1,
        None,
        gated_policy(),
        vec![am.clone()],
        vec![stowaway],
    )
    .unwrap();
    // ⚡ The premise, asserted rather than assumed: as a *record* it holds together completely.
    verify_epoch_bundle(&forged).unwrap();

    let mut reader = engine("did:plc:dora", 6);
    assert_eq!(
        accept(&mut reader, &forged, vec![reading_of(&alice, &am)]).err(),
        Some(EngineError::Invalid(
            "the first epoch carries proofs of admission, which it cannot have"
        ))
    );
    assert!(reader.channel_head(&chan()).is_none());
}

#[test]
fn adding_a_device_leaves_an_outstanding_invitation_valid() {
    // ⚡⚡ **The over-binding [[D32.1e]] corrected, asserted through the whole engine.** Alice writes
    // Bob's invitation, then adds a phone — a **new identity record**, a new record id, a new
    // `identitySeq`, and the **same signing key**. An invitation that died of that would be answering
    // an authority question with an inventory fact.
    let mut w = waiting();
    let hash_before_the_phone = resulting_hash(&w.with_bob);
    let outstanding = invite(&w.alice, &w.bob, &w.genesis, 2, &hash_before_the_phone);

    let phone = w.alice.mint_device_key("phone", NOW).unwrap();
    let grown = cited(
        &w.alice,
        EngineMember {
            identity_seq: 2,
            device_keys: vec![w.am.device_keys[0].clone(), phone.key.clone()],
            ..w.am.clone()
        },
    );
    assert_ne!(
        grown.identity_record_id, w.am.identity_record_id,
        "a device change mints a new identity record"
    );

    // ⓘ The membership is unchanged, so the hash the redemption named is still the resulting one — a
    // device list is not part of the member set (D33/D43).
    let members = vec![grown.clone(), w.bm.clone()];
    assert_eq!(resulting_hash(&members), hash_before_the_phone);

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        members,
        vec![outstanding],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let delta = accept(
        &mut reader,
        &second,
        vec![reading_of(&w.alice, &grown), reading_of(&w.bob, &w.bm)],
    )
    .unwrap()
    .delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
}

#[test]
fn a_gate_key_this_engine_cannot_operate_is_refused_before_anybody_knocks() {
    // ⛔⛔ **The previous arrangement, offered to this one.** A v4 gate was an ECDH P-256
    // pseudo-member: a 65-byte uncompressed point on the record, and every epoch wrapped for it, so
    // whoever ground the answer read the history — permanently and invisibly. [[D32.1a]] reversed it:
    // a gate signs and holds no key, and the field is a 32-byte Ed25519 verify key.
    //
    // ⚠⚠ **Not a version check** — `protocolVersion: 4` is refused as `UnsupportedVersion(4)` before a
    // policy is read at all. This is a record claiming to be **one of ours** with the old field in it.
    //
    // ⚡⚡ **65 is not a near-miss, it is the other arrangement** ⇒ answered by the length. Left to fall
    // through, this would have surfaced as a signature that would not verify — an objection naming a
    // forged capability where the truth is a gate this build cannot operate.
    let v4 = EnginePolicy {
        gate: Some(EngineGate {
            kind: "question".into(),
            // An uncompressed SEC1 point: the 0x04 tag and 64 bytes of coordinates.
            verify_key: b64(&{
                let mut p = [0x11u8; 65];
                p[0] = 0x04;
                p
            }),
            secrets: None,
        }),
        ..gated_policy()
    };
    let mut w = waiting_under(v4.clone());

    // ⚠ On a rotation that adds nobody, which is the point of checking a gate that is *present*
    // rather than one being *used*: a channel no current client can admit through must not look
    // healthy until its first joiner arrives.
    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        v4,
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();

    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(&mut reader, &second, vec![reading_of(&w.alice, &w.am)]).err(),
        Some(EngineError::Invalid(
            "the channel's gate is not a gate this version can operate"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);

    // ⛔⛔ **And the right length is not a key.** The Ed25519 identity point is 32 bytes, decodes
    // perfectly, and verifies almost any message under it ⇒ a gate published with one is a door that
    // opens for **everybody**, and the forged admission it lets through is the thing nothing downstream
    // could tell from a real one. ⓘ Its own sentence at this boundary, so a caller cannot read it as
    // *this channel was written by an older client*.
    let weak = EnginePolicy {
        gate: Some(EngineGate {
            kind: "question".into(),
            verify_key: b64(&{
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            }),
            secrets: None,
        }),
        ..gated_policy()
    };
    let mut w = waiting_under(weak.clone());
    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        weak,
        vec![w.am.clone()],
        vec![],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    assert_eq!(
        accept(&mut reader, &second, vec![reading_of(&w.alice, &w.am)]).err(),
        Some(EngineError::Invalid(
            "the channel's gate key is not a usable verify key"
        ))
    );

    // ⚡ The positive control: the same shape of transition, with a gate of the right length, is
    // accepted — so the refusal is about the key and not about carrying a gate at all.
    let mut ok = waiting_under(gated_policy());
    let fine = provision_admitting(
        &mut ok.alice,
        2,
        Some(&ok.genesis),
        gated_policy(),
        vec![ok.am.clone()],
        vec![],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(
        &mut reader,
        &ok.genesis,
        vec![reading_of(&ok.alice, &ok.am)],
    )
    .unwrap();
    accept(&mut reader, &fine, vec![reading_of(&ok.alice, &ok.am)]).unwrap();
}
