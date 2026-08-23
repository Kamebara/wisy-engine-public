//! What the policy resolver does with a bag of records that is not all one thing.
//!
//! ⚡⚡ **A resolver reads a *set*, and the first cut of this one read a pair.** It took the highest
//! revision, looked at exactly one rival, and stopped. It also refused the whole question the moment a
//! single record in the bag failed to bind — so a stranger could silence a Space's real policy by
//! publishing rubbish beside it.
//!
//! ⓘ Each test below records the verdict it returned on `88382f7`, before the fix.

use wisy_protocol::authz::AcceptedHead;
use wisy_protocol::authz::{sign_policy, AuthzRefusal, PolicyStatement, Predicate, AUTHZ_VERSION};
use wisy_social::{carried_forward, current_audience_policy, VerifiedAuthority};

mod fixtures;
use fixtures::{person, policy_at, FOUNDER, HOUR, T0};

const MALLORY: &str = "did:plc:mallory";

/// **Old verdict: `Ok(revision 4)`, and the third record was never looked at.**
///
/// ⛔⛔ The scan was `rivals.next()` twice: take the first top-revision candidate as the head, compare
/// it with the second, and return. With `A, A, B` the second is a byte-identical restatement of the
/// first — correctly not a contest — and `B`, a **different** policy at the same revision, was
/// dropped on the floor. ⇒ whichever of two contesting policies a repository listed *first* won,
/// which is the ranking-before-verifying shape one level along.
#[test]
fn a_rival_at_the_top_revision_is_not_missed_because_a_duplicate_came_first() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let signers = [founder.signer()];

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    let a = policy_at(founder.keypair(), FOUNDER, &space, 4, &open);
    let b = policy_at(founder.keypair(), FOUNDER, &space, 4, &shut);

    // ⚠ The duplicate is deliberately in front. Any number of restatements of one policy is not a
    //   contest; one different policy anywhere in the set is.
    assert_eq!(
        current_audience_policy(
            &authority,
            &signers,
            &[a.clone(), a.clone(), b.clone()],
            &[],
            None
        )
        .unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
    // ⇒ and from either end, so this is a property of the set and not of its order.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[b, a.clone(), a.clone()], &[], None)
            .unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
    // ⚡ The control: three restatements of the same policy still resolve.
    assert!(
        current_audience_policy(&authority, &signers, &[a.clone(), a.clone(), a], &[], None)
            .is_ok()
    );
}

/// **Old verdict: `Err(WrongIssuer)` — the Space had no readable policy at all.**
///
/// ⛔⛔ Every held record went through `collect::<Result<_, _>>()?`, so one that failed to bind ended
/// the question rather than leaving the set. A stranger who published a policy with the founder's DID
/// on it could therefore make the founder's own policy unresolvable — **a denial of service by
/// writing somebody else's name down**, which is the exact fault
/// `VerifiedRevocation::authorises` already refuses to have: a stranger's withdrawal is not a weaker
/// withdrawal, it is not one at all.
#[test]
fn a_strangers_record_cannot_silence_the_authoritys_own_policy() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let signers = [founder.signer()];

    let open = Predicate::Anyone;
    let honest = policy_at(founder.keypair(), FOUNDER, &space, 1, &open);

    // Mallory writes the founder's DID into a policy at a revision far above the real head, and signs
    // it with the only key she has.
    let mallory = person(66, MALLORY);
    let statement = PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        resource: &space,
        revision: 99,
        policy: &Predicate::Account(MALLORY.to_string()),
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };
    let signature = sign_policy(mallory.keypair(), &statement);
    let noise = wisy_protocol::authz::check_policy_artefact(
        &statement,
        &signature,
        &mallory.keypair().public_bytes(),
        T0,
    )
    .expect("a signature Mallory really made");

    // ⇒ the noise is ignored — a key this account has never held says nothing in its name — and the
    //   real policy still decides.
    let head = current_audience_policy(
        &authority,
        &signers,
        &[honest.clone(), noise.clone()],
        &[],
        None,
    )
    .expect("a stranger cannot take the question away");
    assert_eq!(head.revision(), 1);

    // ⚠⚠ And the noise never becomes the head, however high a number it writes on itself.
    let alone = current_audience_policy(&authority, &signers, &[noise], &[], None);
    assert_eq!(
        alone.unwrap_err(),
        AuthzRefusal::MissingEvidence("any policy at all for this resource")
    );

    // ⚡ The control that keeps the two cases apart: the **same authority**, the same revision, a
    //   different policy is a real contest and is still refused.
    let rival = policy_at(
        founder.keypair(),
        FOUNDER,
        &space,
        1,
        &Predicate::Account("did:plc:nobody".to_string()),
    );
    assert_eq!(
        current_audience_policy(&authority, &signers, &[honest, rival], &[], None).unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
}

/// **Old verdict: `Err(WrongIssuer)` — a rotated-away key was called a stranger.**
///
/// ⚠⚠ The two cases have to stay apart, and only the account's own proved identity line can tell them
/// apart. A key **that account has held** is not noise: dropping its policy silently would let a
/// rotation walk a Space back to an older revision the new key happens to have signed. ⇒ it is
/// refused, and named [`AuthzRefusal::RecoveryRequired`] — *this account changed its key and nothing
/// carries this collection forward*, which is neither an absence of policy nor a downgrade.
///
/// ⓘ A stranger cannot provoke this: only the account ever held those keys.
#[test]
fn a_policy_under_a_key_this_account_retired_is_refused_and_not_ignored() {
    let founder = person(7, FOUNDER);
    let (genesis, first_proof) = founder.founds();
    let space = first_proof.scope_path().to_vec();

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    // Revision 2 is signed while the first key is in force, and is the real head.
    let head_under_old_key = policy_at(founder.keypair(), FOUNDER, &space, 2, &shut);

    // The account rotates, and hands the Space over — ⓘ an identity rotation alone does not move a
    // Space's authority; the Engine says so in as many words, and this is the record that does.
    let successor = fixtures::rotate(&founder, 77);
    let held = fixtures::hands_over(&founder, &successor, first_proof.space_id());
    let proof = wisy_engine::engine_space_authority(&genesis, &held, &successor.line, None)
        .expect("a founder who handed over still governs their Space");
    let authority = VerifiedAuthority::of(&proof);
    let signers = wisy_engine::verified_signers(&successor.line).expect("the line resolves");

    // ⛔⛔ **The downgrade this refuses.** Revision 1 under the *new* key, revision 2 under the old
    //    one: silently dropping the old key's record hands the Space its own superseded policy back
    //    as the current one, and on a reader's first sight there is no floor to catch it.
    let stale_under_new_key = policy_at(successor.keypair(), FOUNDER, &space, 1, &open);
    assert_eq!(
        current_audience_policy(
            &authority,
            &signers,
            &[stale_under_new_key.clone(), head_under_old_key.clone()],
            &[],
            None,
        )
        .unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );

    // ⚠ Alone, too. *This account signed it and nothing carries it forward* is one sentence whether
    //   or not a newer record sits beside it.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[head_under_old_key], &[], None)
            .unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );

    // ⚡ The control: the successor's own policy resolves, so a rotation does not brick a Space that
    //   re-signs its policy.
    let head = current_audience_policy(&authority, &signers, &[stale_under_new_key], &[], None)
        .expect("the current key still speaks");
    assert_eq!(head.revision(), 1);
}

/// **The price of the rule above, measured rather than assumed: it is a refusal that never lifts.**
///
/// ⛔⛔ The account did everything right — rotated properly, handed the Space over, re-signed its
/// policy at a **higher** revision under the new key — and the resolver still refused, because one
/// superseded record signed by the old key was still lying in the repository. Nothing the account
/// could sign cleared it; only deleting the old record did, and a reader is served whatever a
/// repository chooses to serve.
///
/// ⇒ **the refusal stayed and its sentence changed.** [[Q39]]'s ruling: without a verified rotation
/// checkpoint, the answer is [`AuthzRefusal::RecoveryRequired`] — *this account's authority did not
/// automatically survive the key change* — and **not** a downgrade to what the old key last said, and
/// **not** an empty resource. The test after this one is the same set with the checkpoint present,
/// which reads.
#[test]
fn without_a_checkpoint_a_rotated_account_is_recovery_required_and_never_downgraded() {
    let founder = person(7, FOUNDER);
    let (genesis, first_proof) = founder.founds();
    let space = first_proof.scope_path().to_vec();

    // Revision 1, signed long ago by the key the account has since retired.
    let old = policy_at(founder.keypair(), FOUNDER, &space, 1, &Predicate::Anyone);

    let successor = fixtures::rotate(&founder, 77);
    let held = fixtures::hands_over(&founder, &successor, first_proof.space_id());
    let proof = wisy_engine::engine_space_authority(&genesis, &held, &successor.line, None)
        .expect("a founder who handed over still governs their Space");
    let authority = VerifiedAuthority::of(&proof);
    let signers = wisy_engine::verified_signers(&successor.line).expect("the line resolves");

    // Revision 2, signed **now**, by the key that is current. There is no ambiguity about which is
    // the head: the higher number is under the live key.
    let new = policy_at(
        successor.keypair(),
        FOUNDER,
        &space,
        2,
        &Predicate::Account("did:plc:nobody".to_string()),
    );

    // ⛔⛔ Both orders, so it is a property of the set and not of the listing.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[new.clone(), old.clone()], &[], None)
            .unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );
    assert_eq!(
        current_audience_policy(&authority, &signers, &[old, new.clone()], &[], None).unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );

    // ⚡ The control: with the old record gone from the set, the Space reads again — so the refusal is
    //   caused by the leftover and by nothing else.
    let head = current_audience_policy(&authority, &signers, &[new], &[], None)
        .expect("nothing is wrong with the new policy itself");
    assert_eq!(head.revision(), 2);
}

/// **The same set, with the ceremony [[Q39]] rules on — and it reads.**
///
/// ⚡⚡ The old policy is inside a collection head the retiring key handed forward and the successor
/// signed for. So it is admissible **as a candidate**, loses to the higher revision under the current
/// key, and the Space resolves. ⓘ Nothing was relaxed: the retired key gained no new power, it kept
/// exactly what a signature its successor countersigned covers.
#[test]
fn a_checkpoint_the_successor_signed_lets_a_rotated_space_read_again() {
    let founder = person(7, FOUNDER);
    let (genesis, first_proof) = founder.founds();
    let space = first_proof.scope_path().to_vec();

    let old = policy_at(founder.keypair(), FOUNDER, &space, 1, &Predicate::Anyone);

    let successor = fixtures::rotate(&founder, 77);
    let held = fixtures::hands_over(&founder, &successor, first_proof.space_id());
    let proof = wisy_engine::engine_space_authority(&genesis, &held, &successor.line, None)
        .expect("a founder who handed over still governs their Space");
    let authority = VerifiedAuthority::of(&proof);
    let signers = wisy_engine::verified_signers(&successor.line).expect("the line resolves");

    // The retiring key's policy collection, as it stood at the rotation: one head, committing to the
    // one policy that was in it.
    let ids = vec![old.id().to_string()];
    let head = fixtures::head_of(&founder, &successor.line, 1, &space, 1, None, &ids);
    let checkpoint = fixtures::checkpoint(
        &founder,
        &successor,
        &[AcceptedHead {
            collection: space.clone(),
            revision: head.revision(),
            head_id: head.id().to_string(),
        }],
    );
    let carried = vec![carried_forward(&checkpoint, &head, &ids).expect("the head it handed on")];

    // ⚡ The old policy alone now resolves — it survived the rotation, so it is evidence again.
    let alone = current_audience_policy(
        &authority,
        &signers,
        std::slice::from_ref(&old),
        &carried,
        None,
    )
    .expect("carried forward by a checkpoint the successor signed");
    assert_eq!(alone.revision(), 1);

    // ⇒ and beside the current key's higher revision, the higher one decides. Both orders.
    let new = policy_at(
        successor.keypair(),
        FOUNDER,
        &space,
        2,
        &Predicate::Account("did:plc:nobody".to_string()),
    );
    for set in [
        vec![new.clone(), old.clone()],
        vec![old.clone(), new.clone()],
    ] {
        let resolved = current_audience_policy(&authority, &signers, &set, &carried, None)
            .expect("a rotated Space reads");
        assert_eq!(resolved.revision(), 2);
    }
}

/// **Old verdict: `Ok(revision 1)` — a policy the account's *second* rotation dropped still decided.**
///
/// ⛔⛔ The resolver matched a single carriage by `from_seq` and stopped. So an account at position 3
/// whose policy collection was carried `1 → 2` and then **not** carried at `2 → 3` still had its
/// position-1 policy read as a live candidate: one verified hop, two rotations of distance, and the
/// account's own second ceremony saying nothing about it.
///
/// ⇒ the carriage has to be continuous from the signing position to the current one. A gap is
/// [`AuthzRefusal::RecoveryRequired`], and it is the same sentence at one hop or at ten.
#[test]
fn a_policy_carried_one_hop_of_two_rotations_is_not_current() {
    let first = person(7, FOUNDER);
    let second = fixtures::rotate(&first, 77);
    let third = fixtures::rotate(&second, 91);
    let signers = wisy_engine::verified_signers(&third.line).expect("the whole line resolves");
    assert_eq!(signers.len(), 3);

    // ⓘ The Space is founded by the account as it stands now, so the founder question is settled and
    //   the only thing under test is the carriage.
    let (_, proof) = third.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    // Revision 1, signed at position 1, and carried by the first rotation only.
    let old = policy_at(first.keypair(), FOUNDER, &space, 1, &Predicate::Anyone);
    let ids = vec![old.id().to_string()];
    let head = fixtures::head_of(&first, &third.line, 1, &space, 1, None, &ids);
    let accepted = || {
        vec![AcceptedHead {
            collection: space.clone(),
            revision: 1,
            head_id: head.id().to_string(),
        }]
    };
    let hop_one = carried_forward(
        &fixtures::checkpoint(&first, &second, &accepted()),
        &head,
        &ids,
    )
    .expect("the first rotation handed it on");

    assert_eq!(
        current_audience_policy(
            &authority,
            &signers,
            std::slice::from_ref(&old),
            std::slice::from_ref(&hop_one),
            None
        )
        .unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );

    // ⚡ The control: with the **second** rotation carrying it too, the same policy reads. So the
    //   refusal above is the missing adjacency and nothing else.
    let hop_two = carried_forward(
        &fixtures::checkpoint(&second, &third, &accepted()),
        &head,
        &ids,
    )
    .expect("the second rotation handed it on as well");
    let resolved = current_audience_policy(
        &authority,
        &signers,
        std::slice::from_ref(&old),
        &[hop_one, hop_two],
        None,
    )
    .expect("carried at every adjacency");
    assert_eq!(resolved.revision(), 1);
}

/// **A statement the retired key signs *after* the rotation cannot get inside the checkpoint.**
///
/// ⛔⛔ This is where backdating dies, and it is worth being precise about why. The forged policy's
/// bytes are as good as the honest one's — the retired key really did sign them, and no reader can
/// date a signature. What it cannot do is get its **derived id** into a head the successor had
/// already countersigned.
#[test]
fn a_policy_the_retired_key_signs_after_the_rotation_is_not_carried_forward() {
    let founder = person(7, FOUNDER);
    let (genesis, first_proof) = founder.founds();
    let space = first_proof.scope_path().to_vec();

    let honest = policy_at(founder.keypair(), FOUNDER, &space, 1, &Predicate::Anyone);

    let successor = fixtures::rotate(&founder, 77);
    let held = fixtures::hands_over(&founder, &successor, first_proof.space_id());
    let proof = wisy_engine::engine_space_authority(&genesis, &held, &successor.line, None)
        .expect("a founder who handed over still governs their Space");
    let authority = VerifiedAuthority::of(&proof);
    let signers = wisy_engine::verified_signers(&successor.line).expect("the line resolves");

    let ids = vec![honest.id().to_string()];
    let head = fixtures::head_of(&founder, &successor.line, 1, &space, 1, None, &ids);
    let checkpoint = fixtures::checkpoint(
        &founder,
        &successor,
        &[AcceptedHead {
            collection: space.clone(),
            revision: head.revision(),
            head_id: head.id().to_string(),
        }],
    );
    let carried = vec![carried_forward(&checkpoint, &head, &ids).expect("the head it handed on")];

    // The retired key signs revision 9 **now**, long after it stopped being the account's key.
    let backdated = policy_at(founder.keypair(), FOUNDER, &space, 9, &Predicate::Anyone);
    assert!(!carried[0].holds(backdated.id()));

    // ⇒ it is dropped, and the honest revision 1 is still what the collection resolves to. ⓘ Dropped
    //   rather than raised: it is superseded *within* the rotation, and the accepted head names what
    //   did survive, so nothing is silently lost.
    let resolved = current_audience_policy(
        &authority,
        &signers,
        &[honest.clone(), backdated],
        &carried,
        None,
    )
    .expect("the carried policy still decides");
    assert_eq!(resolved.revision(), 1);
}
