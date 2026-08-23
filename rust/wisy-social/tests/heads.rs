//! What a signed head can and cannot establish — measured, because a design note claimed too much.
//!
//! ## ⛔⛔ The claim being tested is one of ours, and three of its four parts are wrong
//!
//! [[Q34.2]] recorded that a single per-author, per-collection signed head — collection · monotonic
//! sequence · commitment over the live ids · the `identitySeq` it was signed at · signature — answers
//! [[Q34]], [[Q36]], [[Q38]] and [[Q39]] together. ⚡ The *sharing* is real: all four are one reader
//! failing to establish what the current, complete set is. **The answering is not.** Each test below
//! takes one of the bullets and shows what it leaves standing.
//!
//! ## ⓘ Nothing here builds a head, and nothing here needs to
//!
//! No head type exists and none is written: naming one is [[Q34]] and drafting one was forbidden.
//! [`wisy_protocol::authz::PolicyStatement`] is the head-shaped record this workspace already has —
//! an **issuer**, a **collection** (its `resource`), a **monotonic number** in the signature, and a
//! signature over all of it. ⚡⚡ Every result below is a property of *that shape*, so adding fields to
//! it changes none of them: the proofs are about what a signature over a number can establish, not
//! about which numbers a particular record carries.
//!
//! | | the [[Q34.2]] bullet | what is measured here |
//! |---|---|---|
//! | 1 | a reader holding the head and not the successor **knows** the successor exists | ⛔ it does not. A head is one more artefact whose successor's absence is unprovable — the limit `coverage.rs` and `checkpoint.rs` both already state |
//! | 2 | a statement inside a head signed at position N is **provably** from before N+1 | ⛔ the position is a field the signer chooses; a retired key writes the same bytes after the rotation as before it |
//! | 3 | a reader that fetched everything the commitment names has a **signed** survey ⇒ the definitive negative returns | 🟡 only per **issuer**, and today's coverage unit is per *kind* — which earns a negative about an issuer nobody looked at |
//! | 4 | a head is a second write, so an operation becomes two things that can **half-happen** | ⛔ false where both live in one repository, which is every *per-author* head — and there is no Rust test for it, because the fact is in the client: `com.atproto.repo.applyWrites` posts one `repo` and takes all the writes or none |
//!
//! ⚠ Row 4 is a **read**, not a measurement, and is marked as one: `wisy-web/src/services/repo.ts`,
//! with the pattern already in use twice (`features/channels/join.ts`, `features/identity/publish.ts`).
//! ⓘ The two cases that genuinely cannot be atomic are a **blob**, uploaded before the commit that
//! references it, and a head over a set **other accounts write into** — no commit spans two
//! repositories.
//!
//! ## ⇒ What survives
//!
//! A head is worth building for one thing and it is not freshness: it makes a **complete set** a
//! signed statement rather than a reader's word, and that is Q36's half. Q38 still needs the reader's
//! own monotonic floor, and Q39 still needs something the retired key cannot author afterwards.

use wisy_protocol::authz::{
    evaluate, sign_policy, AuthzRefusal, CoverageObservation, Evidence, Outcome, PolicyStatement,
    Predicate, Scope, AUTHZ_VERSION,
};
use wisy_social::{current_audience_policy, VerifiedAuthority};

mod fixtures;
use fixtures::{checked_claim, person, policy_at, FOUNDER, HOUR, T0};

/// **First sight: a valid signature over `revision: 1` is exactly as convincing when 2 exists.**
///
/// ⛔⛔ The head names its own revision, which is what [[Q38]] asked for, and it still cannot show
/// that a successor exists — because *this is the current one* and *this was the current one* are the
/// same bytes. ⓘ The same limit `crate::coverage` states for identity snapshots and `crate::
/// checkpoint` states for sealed state, arriving a third time: **no artefact proves the absence of a
/// later artefact.**
///
/// ⇒ the reader's own monotonic floor stays load-bearing, and a first sight has no floor by
/// definition. Trust-on-first-observation is not removed by a head; it is moved onto the head.
#[test]
fn a_signed_head_cannot_show_that_its_own_successor_exists() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let signers = [founder.signer()];

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    let head_1 = policy_at(founder.keypair(), FOUNDER, &space, 1, &open);
    let head_2 = policy_at(founder.keypair(), FOUNDER, &space, 2, &shut);

    // A reader arriving for the first time is served revision 1 and nothing else. Everything about it
    // checks out: the authority's own current key signed it, and it is the top revision of the set.
    let first_sight =
        current_audience_policy(&authority, &signers, std::slice::from_ref(&head_1), None)
            .expect("a properly signed head resolves");
    assert_eq!(first_sight.revision(), 1);

    // ⛔⛔ **The measurement.** The *same record*, in a reader that also holds the successor, gives a
    //    different answer — so the answer came from the reader's set and never from the signature.
    let informed = current_audience_policy(
        &authority,
        &signers,
        &[head_1.clone(), head_2.clone()],
        None,
    )
    .expect("two revisions resolve to the higher");
    assert_eq!(informed.revision(), 2);
    assert_ne!(first_sight.revision(), informed.revision());

    // ⚡ And the only thing that catches the stale head is a floor the reader carried in from a
    //   previous sight of this resource.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[head_1], Some(&informed.floor()))
            .unwrap_err(),
        AuthzRefusal::Superseded {
            by: "2".to_string()
        }
    );

    // ⇒ which is exactly what a first sight does not have: `None`, and it admitted revision 1 above.
    assert_eq!(first_sight.floor().revision(), 1);
}

/// **Backdating: the bytes do not know when they were signed, and a position field is bytes.**
///
/// ⛔⛔ [[Q34.2]] said a statement inside a head signed at position N is provably from before N+1.
/// A record's transcript is a function of its **fields alone**, so a key that has been retired signs
/// the same head, naming the same position, and produces a byte-identical artefact. ⓘ There is no
/// `identitySeq` field on `PolicyStatement` and adding one is forbidden here — and it would change
/// nothing, which is the point: **every field in the record is chosen by whoever signs it.** The
/// fields that already exist stand in for it exactly.
///
/// ⇒ Q39's binding cannot live *inside* the statement. It has to come from something the retired key
/// cannot author afterwards — the successor's own rotation record committing to the heads it accepts.
#[test]
fn a_retired_key_signs_the_same_head_after_the_rotation_as_before_it() {
    let founder = person(7, FOUNDER);
    let space = vec!["space".to_string(), "s".to_string()];
    let policy = Predicate::Anyone;

    let statement = |revision: u64| PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        resource: &space,
        revision,
        policy: &policy,
        // ⓘ The record's own word about when it happened — the field a backdating attack writes.
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };

    // Signed while this key is the account's, at what the account then calls position 1.
    let honest = sign_policy(founder.keypair(), &statement(1));

    // The account rotates properly: the live key attests the successor, the successor signs its own
    // record at the next position of the line.
    let successor = fixtures::rotate(&founder, 77);
    assert_eq!(successor.line.len(), 2);
    assert_ne!(
        successor.keypair().public_bytes(),
        founder.keypair().public_bytes()
    );

    // ⛔⛔ **The measurement.** The retired key signs the very same head afterwards, still naming the
    //    position it no longer holds. The rotation is a fact about the *line*; it takes nothing away
    //    from the key's ability to produce these bytes.
    let forged = sign_policy(founder.keypair(), &statement(1));
    assert_eq!(honest.as_ref(), forged.as_ref());

    // ⇒ and a higher position is no harder to write than the true one: the number is the signer's.
    let overclaimed = sign_policy(founder.keypair(), &statement(9));
    assert_ne!(honest.as_ref(), overclaimed.as_ref());
    assert!(wisy_protocol::authz::check_policy_artefact(
        &statement(9),
        &overclaimed,
        &founder.keypair().public_bytes(),
        T0,
    )
    .is_ok());

    // ⚠⚠ Both artefacts verify against the same key and are indistinguishable to every reader, which
    //    is the whole of the result: **no field a signer writes can date its own signature.**
    for signature in [&honest, &forged] {
        assert!(wisy_protocol::authz::check_policy_artefact(
            &statement(1),
            signature,
            &founder.keypair().public_bytes(),
            T0,
        )
        .is_ok());
    }
}

/// **Coverage: a complete survey of one issuer is a definitive negative about *that* issuer.**
///
/// ⛔⛔ Today's coverage unit is the **kind**, and a policy leaf names a `(kind, issuer)` pair. So a
/// reader that enumerated one issuer's collection to the end and marked the kind observed earns
/// `NotSatisfied` on a branch naming an issuer **it never looked at** — a definitive negative about a
/// party outside the survey. ⓘ Not reachable as a product `no` today only because
/// `wisy_social::audience_verdict` collapses `NotSatisfied` into `Undecided` ([[Q36]]) — which is the
/// collapse earning the negative back would undo.
///
/// ⇒ a coverage proof has to be per `(issuer, kind)`, and [[Q34.2]]'s per-collection head gives that
/// only for the issuer whose collection it is.
#[test]
fn one_issuers_complete_survey_is_not_the_audiences_complete_survey() {
    let scope = Scope::new(vec!["space".to_string()], vec!["read".to_string()]);
    let issuer_a = "did:plc:a";
    let issuer_b = "did:plc:b";
    let subject = "did:plc:subject";
    let a = person(11, issuer_a);

    let from_b = Predicate::Claim {
        kind: "role".to_string(),
        issuer: issuer_b.to_string(),
        scope: scope.clone(),
    };

    // The reader enumerated **A's** role collection to the end and holds every role A ever issued
    // about this subject — which is none.
    let surveyed_a = Evidence::about(subject).covering(CoverageObservation::observed("role"));

    // ⛔⛔ The measurement: a definitive negative about B, from a survey of A.
    assert_eq!(evaluate(&from_b, &surveyed_a), Outcome::NotSatisfied);

    // ⚡ The positive control that proves the survey is the thing deciding it: with nothing surveyed,
    //   the same question is honestly unknown.
    assert_eq!(
        evaluate(&from_b, &Evidence::about(subject)),
        Outcome::Undecided(AuthzRefusal::MissingEvidence("claim kind not surveyed"))
    );

    // ⚠ And B really could have issued one — the negative was not merely unearned, it was wrong.
    let real = checked_claim(a.keypair(), "role", issuer_b, subject, &scope);
    assert_eq!(
        evaluate(&from_b, &Evidence::about(subject).with(&real)),
        Outcome::Satisfied
    );
}

/// **How many heads a definitive negative costs, and it is not always all of them.**
///
/// ⚡ The evaluator already short-circuits both ways, so the price differs by connective:
///
/// | | a definitive **no** needs |
/// |---|---|
/// | `AllOf` | **one** branch decided no ⇒ a current head from **one** named issuer |
/// | `AnyOf` | **every** branch decided ⇒ a current head from **every** named issuer |
///
/// ⓘ Which is only finite because a policy leaf names a specific issuer. [[Q35]] already refused the
/// expression that would make it infinite, and this is a second reason that refusal was right: an
/// *any issuer* leaf would make a definitive negative unreachable by construction.
#[test]
fn a_definitive_negative_costs_one_issuer_under_all_of_and_every_issuer_under_any_of() {
    let scope = Scope::new(vec!["space".to_string()], vec!["read".to_string()]);
    let subject = "did:plc:subject";
    let leaf = |issuer: &str| Predicate::Claim {
        kind: format!("k-{issuer}"),
        issuer: issuer.to_string(),
        scope: scope.clone(),
    };
    let a = leaf("a");
    let b = leaf("b");

    // Only A's collection was surveyed to the end.
    let one = Evidence::about(subject).covering(CoverageObservation::observed("k-a"));

    // `AllOf`: A's absence settles the whole expression, whatever B did.
    assert_eq!(
        evaluate(&Predicate::AllOf(vec![a.clone(), b.clone()]), &one),
        Outcome::NotSatisfied
    );

    // `AnyOf`: B is still an open door, so the honest answer is unknown.
    assert_eq!(
        evaluate(&Predicate::AnyOf(vec![a.clone(), b.clone()]), &one),
        Outcome::Undecided(AuthzRefusal::MissingEvidence("claim kind not surveyed"))
    );

    // ⇒ and with both issuers surveyed it becomes a real no.
    let both = one.covering(CoverageObservation::observed("k-b"));
    assert_eq!(
        evaluate(&Predicate::AnyOf(vec![a, b]), &both),
        Outcome::NotSatisfied
    );
}
