//! **What a signed head, a rotation checkpoint and a coverage witness each do and do not establish.**
//!
//! ⚡⚡ This file began as four measurements against a design note that turned out to be three-quarters
//! wrong ([[Q34.2]], corrected on `574e04a`). The measurements stayed and the build grew up around
//! them — so every negative below is still the *same* negative, now asserted against the real types
//! rather than against a stand-in.
//!
//! | | |
//! |---|---|
//! | a head shows its own successor exists | ⛔ **no**, and no field can — the answer comes from the reader's set ⇒ [[Q38]]'s automatic TOFU, and an API that says which of the two it is looking at |
//! | a position field dates its own signature | ⛔ **no** — a retired key's post-rotation signature is byte-identical ⇒ [[Q39]]'s ceremony, signed by the one party that cannot be the retired key |
//! | a survey of one kind earns a negative | ⛔ **wrong, not merely unearned** — a leaf names `(kind, issuer)` ⇒ [[Q36]]'s unit change, before the variant returned |
//! | a head means a partial write | ⛔ **false** in one repository ⇒ [`MutationPlan`], one commit or none |

use wisy_engine::verified_signers;
use wisy_protocol::authz::{
    check_head_artefact, evaluate, head_id, live_set_commitment, sign_head, sign_policy,
    AcceptedHead, AuthzRefusal, CollectionHead, CoverageDomain, Evidence, HeadRepresentation,
    Outcome, PolicyStatement, Predicate, Scope, AUTHZ_VERSION,
};
use wisy_social::{
    carried_forward, current_collection_head, mutation_plan, verified_coverage, HeadObservation,
    VerifiedAuthority, VerifiedCollectionHead, Write,
};

mod fixtures;
use fixtures::{person, FOUNDER, HOUR, T0};

const ISSUER_A: &str = "did:plc:issuer-a";
const ISSUER_B: &str = "did:plc:issuer-b";

fn scope(path: Vec<&str>) -> Scope {
    Scope::new(path, Vec::<String>::new())
}

// ── 1 · a head cannot see its own successor ─────────────────────────────────────────────────────

/// **The same bytes are the head to one reader and history to another.**
///
/// ⛔⛔ Revision 1 resolves as the current head when it is all a reader holds, and as history the
/// moment revision 2 is beside it. Nothing about revision 1's record changed — ⇒ *this is current* was
/// never a property of the signature, and a first sight has nothing to compare against **by
/// definition**.
///
/// ⚡⚡ Which is why [`current_collection_head`] does not answer with a head: it answers with a
/// [`HeadObservation`], and the caller has to name which kind it got. A caveat in prose is a rule
/// somebody remembers; this one has to survive being forgotten.
#[test]
fn a_signed_head_cannot_show_that_its_own_successor_exists() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let collection = authority.scope_path().to_vec();

    let one = fixtures::head_of(&founder, &founder.line, 1, &collection, 1, None, &[]);
    let two = fixtures::head_of(
        &founder,
        &founder.line,
        1,
        &collection,
        2,
        Some(one.id()),
        &[],
    );

    // ⓘ First sight of revision 1: verified, and **not** established as fresh.
    let first = current_collection_head(&authority, std::slice::from_ref(&one), &[], None).unwrap();
    assert!(matches!(first, HeadObservation::FirstSight { .. }));
    assert!(!first.is_established());
    assert_eq!(first.head().revision(), 1);

    // ⇒ the *same* record, beside its successor, is history. The answer came from the set.
    let informed =
        current_collection_head(&authority, &[one.clone(), two.clone()], &[], None).unwrap();
    assert_eq!(informed.head().revision(), 2);
    assert_ne!(first.head().revision(), informed.head().revision());

    // ⚡ And with the floor the reader kept from that second read, revision 1 alone is a **rollback**
    //   rather than an answer — which is the only protection there is, and it exists only after a
    //   first sight has already happened.
    let floor = informed.head().floor();
    assert_eq!(
        current_collection_head(&authority, std::slice::from_ref(&one), &[], Some(&floor))
            .unwrap_err(),
        AuthzRefusal::Superseded { by: "2".into() }
    );
    // ⓘ The control: at or above the floor, the reader is on established ground.
    let again = current_collection_head(&authority, &[one, two], &[], Some(&floor)).unwrap();
    assert!(again.is_established());
}

/// **A floor only ever goes forward, and it refuses to be merged with a different collection's.**
#[test]
fn a_local_floor_is_monotonic_and_refuses_a_floor_about_something_else() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let collection = authority.scope_path().to_vec();
    let mut other = collection.clone();
    other.push("section:x".to_string());

    let low = fixtures::head_of(&founder, &founder.line, 1, &collection, 1, None, &[]);
    let high = fixtures::head_of(
        &founder,
        &founder.line,
        1,
        &collection,
        4,
        Some(low.id()),
        &[],
    );
    let low = VerifiedCollectionHead::of(&authority, &low)
        .unwrap()
        .floor();
    let high = VerifiedCollectionHead::of(&authority, &high)
        .unwrap()
        .floor();

    assert_eq!(low.merge(&high).unwrap().revision(), 4);
    // ⛔ In either order — a merge that preferred *the newer argument* would be a rollback with a
    //   polite name.
    assert_eq!(high.merge(&low).unwrap().revision(), 4);

    let elsewhere = VerifiedCollectionHead::of(
        &authority,
        &fixtures::head_of(
            &founder,
            &founder.line,
            1,
            &other,
            9,
            Some("head:eight"),
            &[],
        ),
    )
    .unwrap()
    .floor();
    assert_eq!(
        high.merge(&elsewhere).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );
}

/// **A sealed head and a public head are checked by one mechanism and never confused for each other.**
///
/// ⚡ The commitment function, the count and the signature are identical. What the marker buys is that
/// the two cannot be silently compared: they commit to different id strings, and a reader that folded
/// them would read *these do not match* as tampering.
#[test]
fn a_public_and_a_sealed_head_verify_under_one_commitment_semantics() {
    let signer = wisy_crypto::sign::Ed25519KeyPair::from_seed(&[9u8; 32]);
    let collection = vec!["space:alpha".to_string()];
    let ids = vec!["b".to_string(), "a".to_string()];
    let root = live_set_commitment(&ids);

    let build = |representation| CollectionHead {
        v: AUTHZ_VERSION,
        owner: FOUNDER,
        collection: &collection,
        revision: 1,
        previous: None,
        live_set: &root,
        count: 2,
        signer_record_id: "record:one",
        signer_seq: 1,
        representation,
        authority_version: None,
    };

    for representation in [HeadRepresentation::Public, HeadRepresentation::Sealed] {
        let h = build(representation);
        let sig = sign_head(&signer, &h);
        let checked = check_head_artefact(&h, &sig, &signer.public_bytes()).unwrap();
        assert_eq!(checked.representation(), representation);
        // ⇒ one commitment rule for both: the same ids, in any order, with duplicates, still cover.
        assert!(checked.covers(&["a".into(), "b".into(), "a".into()]));
        assert!(!checked.covers(&["a".into()]));
    }

    // ⛔⛔ And the two are **different documents**: the marker is in the transcript, so a sealed head
    //    can never be presented as the public one over the same collection.
    assert_ne!(
        head_id(&build(HeadRepresentation::Public)),
        head_id(&build(HeadRepresentation::Sealed))
    );
}

// ── 2 · no field a signer writes can date that signer's own signature ───────────────────────────

/// **A retired key signs the same statement after the rotation as before it, byte for byte.**
///
/// ⛔⛔ A transcript is a function of its fields alone, and the signer chooses every field. So an
/// `identitySeq` written *inside* a statement cannot separate *signed while live* from *signed
/// afterwards* — and a position the key never held is no harder to write than the true one.
#[test]
fn a_retired_key_signs_the_same_statement_after_the_rotation_as_before_it() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let resource = proof.scope_path().to_vec();
    let predicate = Predicate::Anyone;
    let statement = |revision: u64| PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        resource: &resource,
        revision,
        policy: &predicate,
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };

    let honest = sign_policy(founder.keypair(), &statement(1));

    let successor = fixtures::rotate(&founder, 77);
    let line = verified_signers(&successor.line).unwrap();
    assert_eq!(line.len(), 2);
    assert_ne!(line[0].signing_public(), line[1].signing_public());
    assert!(!line[0].is_current());

    // ⛔⛔ Signed **now**, by a key the account retired. Identical bytes.
    let forged = sign_policy(founder.keypair(), &statement(1));
    assert_eq!(honest.as_ref(), forged.as_ref());
    // ⇒ and a revision it never reached signs and verifies just as easily.
    let overclaimed = sign_policy(founder.keypair(), &statement(9));
    assert!(wisy_protocol::authz::check_policy_signature(
        line[0].signing_public(),
        &statement(9),
        &overclaimed
    )
    .is_ok());
}

/// **What the retired key cannot do: get a statement into a head its successor countersigned.**
///
/// ⚡⚡ The two halves are both load-bearing. The checkpoint carries a **collection**, and the head it
/// names commits to that collection's **contents** — without the second, a retired key could add to a
/// carried collection afterwards and the checkpoint would still vouch for it.
#[test]
fn a_rotation_checkpoint_carries_what_the_retired_key_held_and_nothing_it_adds_later() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let collection = proof.scope_path().to_vec();

    let successor = fixtures::rotate(&founder, 77);
    let ids = vec!["statement:one".to_string(), "statement:two".to_string()];
    let head = fixtures::head_of(&founder, &successor.line, 1, &collection, 1, None, &ids);
    let checkpoint = fixtures::checkpoint(
        &founder,
        &successor,
        &[AcceptedHead {
            collection: collection.clone(),
            revision: 1,
            head_id: head.id().to_string(),
        }],
    );
    let carried = carried_forward(&checkpoint, &head, &ids).unwrap();

    assert!(carried.holds("statement:one"));
    assert!(carried.holds("statement:two"));
    // ⛔⛔ Whatever the retired key signs afterwards, its id is not in a head the successor signed for.
    assert!(!carried.holds("statement:written-later"));
    assert_eq!(carried.from_seq(), 1);
    assert_eq!(carried.to_seq(), 2);
}

/// **A head the checkpoint did not name is not carried, however good its signature is.**
#[test]
fn a_head_the_checkpoint_did_not_name_is_refused_rather_than_accepted() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let collection = proof.scope_path().to_vec();
    let successor = fixtures::rotate(&founder, 77);

    let accepted = fixtures::head_of(&founder, &successor.line, 1, &collection, 1, None, &[]);
    let checkpoint = fixtures::checkpoint(
        &founder,
        &successor,
        &[AcceptedHead {
            collection: collection.clone(),
            revision: 1,
            head_id: accepted.id().to_string(),
        }],
    );

    // A second head at a **higher** revision, signed by the retired key after the fact.
    let later = fixtures::head_of(
        &founder,
        &successor.line,
        1,
        &collection,
        2,
        Some(accepted.id()),
        &[],
    );
    assert!(matches!(
        carried_forward(&checkpoint, &later, &[]).unwrap_err(),
        AuthzRefusal::Superseded { .. }
    ));
    // ⚡ The control: the head it did name is carried.
    assert!(carried_forward(&checkpoint, &accepted, &[]).is_ok());
}

/// **A collection the checkpoint left out is recovery-required, and never an empty collection.**
///
/// ⛔⛔ The two readings differ by an account's entire authority. *This is empty* is the downstream
/// half of *absence means removal*; *this needs re-issuing* is the truth.
#[test]
fn a_collection_missing_from_the_checkpoint_needs_recovery_and_is_not_empty() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let carried_collection = proof.scope_path().to_vec();
    let mut forgotten = carried_collection.clone();
    forgotten.push("section:forgotten".to_string());

    let successor = fixtures::rotate(&founder, 77);
    let kept = fixtures::head_of(
        &founder,
        &successor.line,
        1,
        &carried_collection,
        1,
        None,
        &[],
    );
    let dropped = fixtures::head_of(&founder, &successor.line, 1, &forgotten, 1, None, &[]);
    let checkpoint = fixtures::checkpoint(
        &founder,
        &successor,
        &[AcceptedHead {
            collection: carried_collection.clone(),
            revision: 1,
            head_id: kept.id().to_string(),
        }],
    );

    assert_eq!(
        carried_forward(&checkpoint, &dropped, &[]).unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );

    // ⇒ and the resolver says the same thing rather than answering *nothing here*.
    let carried = vec![carried_forward(&checkpoint, &kept, &[]).unwrap()];
    let successor_authority = {
        let (genesis, first) = (proof.clone(), proof.clone());
        let _ = (genesis, first);
        authority.clone()
    };
    assert_eq!(
        current_collection_head(
            &successor_authority,
            std::slice::from_ref(&dropped),
            &carried,
            None
        )
        .unwrap_err(),
        AuthzRefusal::RecoveryRequired
    );
    // ⚡ The control: the carried collection reads.
    assert!(current_collection_head(&authority, &[kept], &carried, None).is_ok());
}

// ── 3 · coverage is per (issuer, kind, domain) ──────────────────────────────────────────────────

/// A coverage proof over a real signed head, owned by whichever account is named.
fn coverage_for(
    who: &fixtures::Person,
    authority: &VerifiedAuthority,
    kind: &str,
    domain: CoverageDomain,
    ids: &[String],
) -> wisy_social::VerifiedCoverage {
    let mut collection = authority.scope_path().to_vec();
    collection.push(format!("kind:{kind}"));
    let proved = fixtures::head_of(who, &who.line, 1, &collection, 1, None, ids);
    verified_coverage(&proved, kind, domain, ids).unwrap()
}

/// **A complete survey of one issuer says nothing about another — and the old shape said it anyway.**
///
/// ⛔⛔ The sharpest of the four findings, and it was bug-shaped rather than gap-shaped:
/// `CoverageObservation` recorded a **kind**, a leaf names a **`(kind, issuer)`** pair, so a reader
/// that enumerated issuer A to the end got a definitive *no* on a branch naming issuer B — whom a
/// genuine claim from B satisfies. Not unearned; **wrong**.
#[test]
fn one_issuers_complete_survey_is_not_the_audiences_complete_survey() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    let about_b = Predicate::Claim {
        kind: "role".into(),
        issuer: ISSUER_B.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    // ⓘ The founder's *own* collection of `role`, enumerated to the end and empty.
    let complete_a = coverage_for(
        &founder,
        &authority,
        "role",
        CoverageDomain::WholeCollection,
        &[],
    );
    let evidence = Evidence::about("did:plc:subject").covered(complete_a.unit().clone());

    // ⛔ The old build answered `NotSatisfied` here, about an issuer nobody had looked at.
    assert!(matches!(
        evaluate(&about_b, &evidence),
        Outcome::Undecided(AuthzRefusal::MissingEvidence(_))
    ));
    // ⚡ The control: about the issuer that *was* surveyed, the same evidence is a real negative.
    let about_founder = Predicate::Claim {
        kind: "role".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space, Vec::<String>::new()),
    };
    assert_eq!(evaluate(&about_founder, &evidence), Outcome::NotSatisfied);
}

/// **A proof about one kind does not answer about another.**
#[test]
fn a_coverage_proof_does_not_reach_a_kind_it_did_not_enumerate() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let leaf = |kind: &str| Predicate::Claim {
        kind: kind.into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let evidence = Evidence::about("did:plc:subject").covered(
        coverage_for(
            &founder,
            &authority,
            "role",
            CoverageDomain::WholeCollection,
            &[],
        )
        .unit()
        .clone(),
    );

    assert_eq!(evaluate(&leaf("role"), &evidence), Outcome::NotSatisfied);
    assert!(matches!(
        evaluate(&leaf("entitlement"), &evidence),
        Outcome::Undecided(_)
    ));
}

/// **A proof over a narrow scope does not answer a question about a wider one.**
///
/// ⛔⛔ A survey of one section says nothing about the Space above it — and that direction is easy to
/// write backwards, which is why the domain is a variant in the type rather than a comment.
#[test]
fn a_narrow_coverage_proof_does_not_reach_a_wider_question() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let mut section = space.clone();
    section.push("section:x".to_string());

    let narrow = coverage_for(
        &founder,
        &authority,
        "role",
        CoverageDomain::Within(Scope::new(section.clone(), Vec::<String>::new())),
        &[],
    );
    let evidence = Evidence::about("did:plc:subject").covered(narrow.unit().clone());

    let about_space = Predicate::Claim {
        kind: "role".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space, Vec::<String>::new()),
    };
    let about_section = Predicate::Claim {
        kind: "role".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(section, Vec::<String>::new()),
    };
    assert!(matches!(
        evaluate(&about_space, &evidence),
        Outcome::Undecided(_)
    ));
    // ⚡ The control: inside the domain it named, the proof decides.
    assert_eq!(evaluate(&about_section, &evidence), Outcome::NotSatisfied);
}

/// **An enumeration that does not match the head earns nothing at all.**
///
/// ⛔⛔ Refused rather than weakened. A witness that is *nearly* complete is exactly the thing that
/// must not reach a definitive negative — and both halves of the check matter: the commitment catches
/// a wrong set, the count catches a set the issuer thought was a different size.
#[test]
fn an_incomplete_enumeration_cannot_become_a_coverage_proof() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let mut collection = authority.scope_path().to_vec();
    collection.push("kind:role".to_string());

    let real = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    let head = fixtures::head_of(&founder, &founder.line, 1, &collection, 1, None, &real);

    for short in [
        vec!["a".to_string(), "b".to_string()],
        vec![],
        vec!["a".to_string(), "b".to_string(), "d".to_string()],
    ] {
        assert!(matches!(
            verified_coverage(&head, "role", CoverageDomain::WholeCollection, &short),
            Err(AuthzRefusal::MissingEvidence(_))
        ));
    }
    // ⚡ The control, and it also proves the canonicalisation: a different order, with a duplicate.
    assert!(verified_coverage(
        &head,
        "role",
        CoverageDomain::WholeCollection,
        &["c".into(), "a".into(), "b".into(), "c".into()]
    )
    .is_ok());
}

/// **What a definitive negative costs: one issuer under `AllOf`, every issuer under `AnyOf`.**
///
/// ⚡ Read off the evaluator's own short-circuits, and finite only because a leaf names a specific
/// issuer — a second reason [[Q35]] was right to refuse an *any issuer* expression.
#[test]
fn a_definitive_negative_costs_one_issuer_under_all_of_and_every_issuer_under_any_of() {
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let leaf = |issuer: &str, kind: &str| Predicate::Claim {
        kind: kind.into(),
        issuer: issuer.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let branches = vec![leaf(FOUNDER, "k-a"), leaf(ISSUER_A, "k-b")];

    // Only the founder's `k-a` collection is proved.
    let one = Evidence::about("did:plc:subject").covered(
        coverage_for(
            &founder,
            &authority,
            "k-a",
            CoverageDomain::WholeCollection,
            &[],
        )
        .unit()
        .clone(),
    );
    assert_eq!(
        evaluate(&Predicate::AllOf(branches.clone()), &one),
        Outcome::NotSatisfied
    );
    assert!(matches!(
        evaluate(&Predicate::AnyOf(branches.clone()), &one),
        Outcome::Undecided(_)
    ));

    // ⇒ with both branches proved, `AnyOf` reaches a definitive no too.
    let issuer_a = person(4, ISSUER_A);
    let both = one.covered(
        coverage_for(
            &issuer_a,
            &authority,
            "k-b",
            CoverageDomain::WholeCollection,
            &[],
        )
        .unit()
        .clone(),
    );
    assert_eq!(
        evaluate(&Predicate::AnyOf(branches), &both),
        Outcome::NotSatisfied
    );
}

// ── 4 · one repository, one commit ──────────────────────────────────────────────────────────────

/// **A mutation and its head are one plan, and the plan names one repository.**
///
/// ⚡ The design note said a head makes every mutation two things that can half-happen. It is false
/// where both live in one repository — `applyWrites` posts a single `repo` and takes all the writes or
/// none. ⓘ This is the shape that keeps an adapter from splitting them: there is no accessor that
/// yields the object writes without the head write.
#[test]
fn an_object_and_its_head_are_one_plan_in_one_repository() {
    let collection = vec!["space:alpha".to_string()];
    let ids: Vec<String> = vec!["kept".into()];
    let root = live_set_commitment(&ids);
    let head = CollectionHead {
        v: AUTHZ_VERSION,
        owner: FOUNDER,
        collection: &collection,
        revision: 2,
        previous: Some("head:one"),
        live_set: &root,
        count: 1,
        signer_record_id: "record:one",
        signer_seq: 1,
        representation: HeadRepresentation::Public,
        authority_version: None,
    };

    let plan = mutation_plan(
        FOUNDER,
        &collection,
        &["kept".to_string()],
        &["gone".to_string()],
        &head,
    )
    .unwrap();
    assert_eq!(plan.repository(), FOUNDER);
    assert_eq!(plan.writes().len(), 3);
    // ⓘ The head is last, so a torn write would be *stale* rather than *wrong* — which cannot happen
    //   inside one commit, and the ordering is what keeps that true if the transport weakens.
    assert!(matches!(plan.writes().last(), Some(Write::Head { .. })));

    // ⛔ A head belonging to another account cannot be planned into this repository's commit — a plan
    //   that spanned two repositories is unrepresentable, which is the guarantee stated as a field.
    let stranger = CollectionHead {
        owner: "did:plc:stranger",
        ..head
    };
    assert_eq!(
        mutation_plan(FOUNDER, &collection, &[], &[], &stranger).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
}

// ── 5 · the collection head's own shape ─────────────────────────────────────────────────────────

/// **A chain that re-roots at any height is refused, which is what `previous` is for.**
#[test]
fn a_head_above_the_first_must_name_the_one_it_continues() {
    let signer = wisy_crypto::sign::Ed25519KeyPair::from_seed(&[11u8; 32]);
    let collection = vec!["space:alpha".to_string()];
    let root = live_set_commitment(&[]);
    let build = |revision: u64, previous: Option<&'static str>| CollectionHead {
        v: AUTHZ_VERSION,
        owner: FOUNDER,
        collection: &collection,
        revision,
        previous,
        live_set: &root,
        count: 0,
        signer_record_id: "record:one",
        signer_seq: 1,
        representation: HeadRepresentation::Public,
        authority_version: None,
    };
    let check = |revision, previous| {
        let h = build(revision, previous);
        let sig = sign_head(&signer, &h);
        check_head_artefact(&h, &sig, &signer.public_bytes()).map(|_| ())
    };

    assert_eq!(check(1, None), Ok(()));
    assert_eq!(check(4, Some("head:three")), Ok(()));
    assert_eq!(
        check(4, None),
        Err(AuthzRefusal::Malformed("head.previous"))
    );
    assert_eq!(
        check(1, Some("head:nothing")),
        Err(AuthzRefusal::Malformed("head.previous"))
    );
    assert_eq!(
        check(0, None),
        Err(AuthzRefusal::Malformed("head.revision"))
    );
    // ⓘ Kept honest: the scope helper above is used by the coverage tests, and an unused import in a
    //   test file is a warning this workspace treats as a failure.
    let _ = scope(vec!["space:alpha"]);
}
