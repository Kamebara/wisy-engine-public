//! The whole flow, from **outside** the crate, exactly as a consumer sees it.
//!
//! ⚡⚡ **A suite made only of *you cannot do this* proves nothing on its own.** An API that refuses
//! everything passes every negative test in `tests/ui/` and in `tests/bypasses.rs`, and would be
//! indistinguishable from one that is correctly closed. ⇒ this file is the positive control for both:
//! it walks the honest path end to end through the public API and answers `Admitted`.
//!
//! ⓘ An integration test is compiled as its own crate, so nothing private is reachable here — the same
//! view a downstream consumer has, rather than the module-internal one `src/tests.rs` has.

use wisy_protocol::authz::{CoverageDomain, Predicate, Scope};
use wisy_social::{
    audience_verdict, current_audience_policy, verified_coverage, AudienceQuestion,
    EffectiveAudience, Evidence, Verdict, VerifiedAuthority,
};

mod fixtures;
use fixtures::{claim_of, person, policy_at, FOUNDER, T0};

const READER: &str = "did:plc:reader";

#[test]
fn a_consumer_can_walk_the_whole_honest_path() {
    // 1. Somebody founds a Space, and the Engine walks its authority. ⓘ Nothing here is asserted by a
    //    caller: the id comes out of the genesis signature, the founder's key out of records this
    //    engine verified, and the two are compared before an authority exists at all.
    let founder = person(3, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    assert_eq!(authority.did(), FOUNDER);

    // 2. The authority signs an audience: members only, as attested by the founder — and the reader
    //    resolves which revision of it is in force rather than being handed one.
    let predicate = Predicate::Claim {
        kind: "membership".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let signed = policy_at(founder.keypair(), FOUNDER, &space, 1, &predicate);
    let signers =
        wisy_engine::verified_signers(&founder.line).expect("the founder's line resolves");
    let head = current_audience_policy(&authority, &signers, &[signed], &[], None).unwrap();
    let audience = EffectiveAudience::from(&head);

    // 3. The founder attests one member, and the claim is bound to the founder's proved signer.
    let scope = Scope::new(space.clone(), Vec::<String>::new());
    let held = claim_of(
        founder.keypair(),
        &founder.signer(),
        "membership",
        FOUNDER,
        READER,
        &scope,
    )
    .unwrap();
    assert_eq!(held.issuer(), FOUNDER);
    assert_eq!(
        held.issuer_record_id(),
        founder.signer().identity_record_id()
    );

    // 4. A reader holding that claim is admitted.
    let ask = |ev: &Evidence| {
        audience_verdict(&AudienceQuestion {
            audience: &audience,
            resource: &space,
            evidence: ev,
            now_ms: T0,
        })
    };
    // 5. The founder signs a head over its membership collection, and the reader recomputes the
    //    enumeration against it. ⓘ This is the whole of a coverage witness — nothing is published for
    //    it, and nothing about it is a second authority statement ([[Q34]]).
    let mut collection = space.clone();
    collection.push("kind:membership".to_string());
    let ids = vec![held.id().to_string()];
    let proved = fixtures::head_of(&founder, &founder.line, 1, &collection, 1, None, &ids);
    let complete =
        verified_coverage(&proved, "membership", CoverageDomain::WholeCollection, &ids).unwrap();

    assert_eq!(
        ask(&Evidence::about(READER)
            .with(&held)
            .unwrap()
            .covered(&complete)),
        Verdict::Admitted
    );

    // ⇒ and the honest negatives, so the `Admitted` above is not an API that says yes to everything.
    //   ⚡⚡ These two are now **different answers**, which is [[Q36]]'s whole ruling: a reader holding a
    //   coverage proof and finding nothing has a definitive `NotAdmitted`; a reader holding no proof
    //   is `Undecided`, and an index that answered `[]` reaches only the second.
    let empty_head = fixtures::head_of(&founder, &founder.line, 1, &collection, 1, None, &[]);
    let surveyed_empty = verified_coverage(
        &empty_head,
        "membership",
        CoverageDomain::WholeCollection,
        &[],
    )
    .unwrap();
    assert_eq!(
        ask(&Evidence::about(READER).covered(&surveyed_empty)),
        Verdict::NotAdmitted
    );
    assert!(matches!(
        ask(&Evidence::about(READER)),
        Verdict::Undecided(_)
    ));

    // ⛔⛔ **And a stranger's claim cannot be put into this reader's evidence at all.** This is the
    //   assertion that found the fifth seam: the evaluator's `EvidenceClaim` carries kind, issuer and
    //   scope and *not* the subject, so before this check a membership claim about anybody satisfied a
    //   membership policy about everybody. ⓘ Caught by writing the positive control, not by reading
    //   the code — which is the argument for having one.
    let elsewhere = claim_of(
        founder.keypair(),
        &founder.signer(),
        "membership",
        FOUNDER,
        "did:plc:stranger",
        &scope,
    )
    .unwrap();
    assert_eq!(
        Evidence::about(READER).with(&elsewhere).unwrap_err(),
        wisy_protocol::authz::AuthzRefusal::WrongSubject
    );
}
