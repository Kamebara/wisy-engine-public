//! ⚡ The interesting tests here are about **absences** — a conversion that must not exist, a product
//! word that must not have crossed the boundary, an ordering that must not have been derived. An
//! absence is the one property a reader cannot check by looking at what is there.

use crate::*;
use wisy_protocol::authz::{
    evaluate, AuthzRefusal, Evidence, EvidenceClaim, Outcome, Predicate, Scope, MAX_TEXT_LEN,
};

const T0: u64 = 1_721_800_000_000;
const HOUR: u64 = 3_600_000;

fn authority() -> VerifiedAuthority {
    VerifiedAuthority::from_engine_verified(
        "did:plc:founder",
        [7u8; 32],
        vec!["space:alpha".into()],
    )
    .unwrap()
}

fn evidence(claims: Vec<EvidenceClaim>, surveyed: Vec<&str>) -> Evidence {
    Evidence {
        subject: "did:plc:reader".into(),
        claims,
        surveyed: surveyed.into_iter().map(Into::into).collect(),
    }
}

// ── the boundary ────────────────────────────────────────────────────────────────────────────────

/// Everything in `source` that is not a comment.
///
/// ⚠⚠ **Every scan below needs this and the first draft of two of them did not have it.** Both
/// failed — not because the code was wrong, but because the *prose forbidding a thing has to name
/// it*. A scan that reads its own explanation is an instrument reporting on itself, and the rule for
/// this workspace is to suspect the instrument first.
fn code_only(source: &str, comment: &str) -> String {
    source
        .lines()
        .filter(|l| !l.trim_start().starts_with(comment))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_engine_has_never_heard_of_this_crate() {
    // ⛔⛔ The dependency arrow, asserted against the manifest rather than trusted to a review. A
    // `wisy-protocol` that depended on `wisy-social` would be the reusable layer importing one
    // product's vocabulary — the exact collapse this crate exists to make structural.
    let engine_manifest = code_only(include_str!("../../wisy-protocol/Cargo.toml"), "#");
    assert!(
        !engine_manifest.contains("wisy-social"),
        "wisy-protocol names wisy-social — the boundary is inverted",
    );
    // ⚡ The positive control: this crate really does depend on that one, so the scan above is
    // running against a manifest that lists dependencies at all.
    assert!(code_only(include_str!("../Cargo.toml"), "#").contains("wisy-protocol"));
}

#[test]
fn this_crate_holds_no_key_and_signs_nothing() {
    // ⚠ Stated in the manifest and asserted here: every signature this crate depends on was checked
    // before anything reached it. Taking the crypto dependency would make that a convention.
    assert!(!code_only(include_str!("../Cargo.toml"), "#").contains("wisy-crypto"));
}

#[test]
fn no_role_or_label_vocabulary_is_shipped_here() {
    // ⛔⛔ The categories are this crate's; the **words inside them** are the Space's. An engine that
    // shipped a fixed list of roles would have decided a product's vocabulary on the owner's behalf,
    // and every Space wanting a word not on the list would be waiting for a release.
    //
    // ⓘ The scan strips comments, since the prose has to be able to discuss what it forbids.
    const SOURCES: &[&str] = &[
        include_str!("kinds.rs"),
        include_str!("standing.rs"),
        include_str!("verdict.rs"),
        include_str!("authority.rs"),
    ];
    // ⚠ Words a vocabulary would be made of, not words a category is made of.
    const VOCABULARY: &[&str] = &[
        "\"editor\"",
        "\"moderator\"",
        "\"admin\"",
        "\"owner\"",
        "\"nsfw\"",
        "\"spam\"",
        "\"harassment\"",
        "\"contributor\"",
        "\"researcher\"",
    ];
    for source in SOURCES {
        let code = code_only(source, "//");
        for word in VOCABULARY {
            assert!(
                !code.contains(word),
                "a vocabulary word {word} is hardcoded"
            );
        }
    }
}

// ── standing ────────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_four_standings_are_four_and_are_not_a_ladder() {
    // ⛔⛔ The settled invariant. `Support` is money; it is not membership, not paid access, and not
    // authority — and none of the four implies any other.
    let support = Standing {
        kind: StandingKind::Support,
        subject: "did:plc:reader".into(),
        scope_path: vec!["space:alpha".into()],
        not_before: T0,
        not_after: T0 + HOUR,
    };
    let space = vec!["space:alpha".to_string()];

    assert!(support.satisfies(StandingKind::Support, &space, T0));
    for other in [
        StandingKind::Membership,
        StandingKind::Subscription,
        StandingKind::Authority,
    ] {
        assert!(
            !support.satisfies(other, &space, T0),
            "support satisfied a question it must never answer",
        );
    }
}

#[test]
fn no_ordering_exists_between_two_standings() {
    // ⚠⚠ An absence, asserted the only way an absence can be: by naming what would exist if it did.
    // `StandingKind` deliberately does not derive `PartialOrd`, because *at least a supporter* is a
    // question with no answer — the four are axes, not ranks, and somebody may hold any subset.
    let source = code_only(include_str!("standing.rs"), "//");
    let derives: Vec<&str> = source
        .lines()
        .filter(|l| l.trim_start().starts_with("#[derive"))
        .collect();
    assert!(!derives.is_empty(), "the scan found no derive lines at all");
    for line in derives {
        assert!(
            !line.contains("Ord"),
            "an ordering was derived on a standing: {line}",
        );
    }
    // ⛔ And no conversion, in either direction, between two relationships.
    for forbidden in [
        "impl From<",
        "fn as_membership",
        "fn is_at_least",
        "fn upgrade",
    ] {
        assert!(
            !source.contains(forbidden),
            "{forbidden} exists on a standing"
        );
    }
}

#[test]
fn a_standing_expires_and_a_donation_is_not_for_ever() {
    // ⚠⚠ How long a one-time donation is recognised for is the owner's to set, so the field is
    // required and its value comes from the policy. What this crate refuses to do is pick.
    let support = Standing {
        kind: StandingKind::Support,
        subject: "did:plc:reader".into(),
        scope_path: vec!["space:alpha".into()],
        not_before: T0,
        not_after: T0 + HOUR,
    };
    assert!(support.is_live_at(T0));
    assert!(support.is_live_at(T0 + HOUR - 1));
    assert!(!support.is_live_at(T0 + HOUR));
    assert!(!support.is_live_at(T0 - 1));
}

#[test]
fn a_standing_in_a_space_reaches_a_section_inside_it_and_never_the_reverse() {
    let inner = Standing {
        kind: StandingKind::Membership,
        subject: "did:plc:reader".into(),
        scope_path: vec!["space:alpha".into(), "section:x".into()],
        not_before: T0,
        not_after: T0 + HOUR,
    };
    assert!(inner.satisfies(
        StandingKind::Membership,
        &["space:alpha".into(), "section:x".into()],
        T0
    ));
    assert!(!inner.satisfies(StandingKind::Membership, &["space:alpha".into()], T0));
}

// ── the eight primitives ────────────────────────────────────────────────────────────────────────

#[test]
fn the_eight_primitives_are_eight_distinct_tokens() {
    // ⚠ Two primitives sharing a claim kind would make one satisfy a question about the other — the
    // classification-versus-decision collapse, which is the one this split exists for.
    let kinds: Vec<&str> = Primitive::ALL.iter().map(|p| p.claim_kind()).collect();
    assert_eq!(kinds.len(), 8);
    for (i, a) in kinds.iter().enumerate() {
        for b in kinds.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn a_claim_kind_is_not_an_nsid() {
    // ⓘ A record name is a published, irreversible decision the owner has not made. These are
    // internal discriminators, and spelling them alike is how one would quietly become the other.
    for p in Primitive::ALL {
        let kind = p.claim_kind();
        assert!(!kind.contains('.'), "{kind} is shaped like an NSID");
        assert!(!kind.starts_with("network.wisy"));
    }
}

#[test]
fn the_same_word_in_two_spaces_is_two_different_things() {
    // ⚡⚡ A name and its scope travel together. A bare string would let a word defined in one Space
    // be compared with the same word in another.
    let here = ScopedName::new(
        Primitive::Role,
        Scope::new(vec!["space:alpha"], Vec::<String>::new()),
        "curator",
    )
    .unwrap();
    let there = ScopedName::new(
        Primitive::Role,
        Scope::new(vec!["space:beta"], Vec::<String>::new()),
        "curator",
    )
    .unwrap();
    assert!(!here.is_same_as(&there));
    // ⚠⚠ And a Space-wide definition does not take over a section that made its own.
    let section = ScopedName::new(
        Primitive::Role,
        Scope::new(vec!["space:alpha", "section:x"], Vec::<String>::new()),
        "curator",
    )
    .unwrap();
    assert!(!here.is_same_as(&section));
    // ⚡ The control: the same word under the same authority is the same thing.
    assert!(here.is_same_as(
        &ScopedName::new(
            Primitive::Role,
            Scope::new(vec!["space:alpha"], Vec::<String>::new()),
            "curator"
        )
        .unwrap()
    ));
    // ⓘ And a role and a label sharing a word are still two things.
    assert!(!here.is_same_as(
        &ScopedName::new(
            Primitive::Attestation,
            Scope::new(vec!["space:alpha"], Vec::<String>::new()),
            "curator"
        )
        .unwrap()
    ));
}

#[test]
fn a_governed_name_is_bounded() {
    assert_eq!(
        ScopedName::new(
            Primitive::Role,
            Scope::new(vec!["space:alpha"], Vec::<String>::new()),
            ""
        ),
        Err(AuthzRefusal::Malformed("scoped name"))
    );
    assert_eq!(
        ScopedName::new(
            Primitive::Role,
            Scope::new(vec!["space:alpha"], Vec::<String>::new()),
            "x".repeat(MAX_TEXT_LEN + 1)
        ),
        Err(AuthzRefusal::Malformed("scoped name"))
    );
}

// ── authority ───────────────────────────────────────────────────────────────────────────────────

#[test]
fn an_authority_can_only_be_built_by_asserting_the_engine_verified_it() {
    // ⚠⚠ An absence again: the fields are private and there is exactly one constructor, whose name
    // states its own precondition. That does not make a caller honest — nothing can — but it puts the
    // word *verified* at every call site that asserts it.
    let source = code_only(include_str!("authority.rs"), "//");
    assert_eq!(source.matches("pub fn from_engine_verified").count(), 1);
    for forbidden in [
        "pub did:",
        "pub signing_public:",
        "pub scope_path:",
        "impl Default",
    ] {
        assert!(!source.contains(forbidden), "{forbidden} opens the type up");
    }
    // ⛔ And no second authority walk: this crate never re-derives a succession.
    for forbidden in ["founder", "succession", "identity_seq", "rotated_at"] {
        assert!(
            !source.to_lowercase().contains(forbidden),
            "{forbidden} suggests the authority walk was rebuilt here",
        );
    }
}

#[test]
fn an_authority_reaches_downward_and_never_up() {
    let a = authority();
    assert!(a.governs(&["space:alpha".into()]));
    assert!(a.governs(&["space:alpha".into(), "section:x".into()]));
    assert!(!a.governs(&["space:beta".into()]));
    // ⛔ The sibling case a flat string with a separator gets wrong.
    assert!(!a.governs(&["space:alphabet".into()]));
}

// ── the verdict ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_policy_from_the_wrong_authority_decides_nothing_about_a_person() {
    // ⚠⚠ The product rule the Engine could not have. A policy signed by an authority over a
    // different Space is not stricter or looser — it is not this object's policy at all, and
    // answering *no* would turn a wiring mistake into a statement about somebody.
    let a = authority();
    let policy = Predicate::Anyone;
    let ev = evidence(vec![], vec![]);
    let q = AudienceQuestion {
        authority: &a,
        resource: &["space:beta".to_string()],
        policy: &policy,
        evidence: &ev,
        now_ms: T0,
    };
    assert!(matches!(audience_verdict(&q), Verdict::Undecided(_)));

    // ⚡ The control: over a resource this authority does govern, the same policy admits.
    let q = AudienceQuestion {
        resource: &["space:alpha".to_string()],
        ..q
    };
    assert_eq!(audience_verdict(&q), Verdict::Admitted);
}

#[test]
fn an_unsurveyed_kind_leaves_the_door_undecided_rather_than_shut() {
    let a = authority();
    let policy = Predicate::Claim {
        kind: Primitive::Entitlement.claim_kind().into(),
        issuer: "did:plc:founder".into(),
        scope: Scope::new(vec!["space:alpha"], Vec::<String>::new()),
    };
    let q = |ev: &Evidence| {
        audience_verdict(&AudienceQuestion {
            authority: &a,
            resource: &["space:alpha".to_string()],
            policy: &policy,
            evidence: ev,
            now_ms: T0,
        })
    };
    assert!(matches!(
        q(&evidence(vec![], vec![])),
        Verdict::Undecided(_)
    ));
    assert_eq!(
        q(&evidence(vec![], vec!["entitlement"])),
        Verdict::NotAdmitted
    );
    assert_eq!(
        q(&evidence(
            vec![EvidenceClaim {
                kind: "entitlement".into(),
                issuer: "did:plc:founder".into(),
                scope: Scope::new(vec!["space:alpha"], Vec::<String>::new()),
            }],
            vec!["entitlement"]
        )),
        Verdict::Admitted
    );
}

#[test]
fn a_child_audience_cannot_broaden_its_parent_whatever_it_says() {
    // ⚡⚡ The rule as a shape rather than as a check. The child below tries to admit everybody; the
    // parent admits one account; the effective audience admits that one account and nobody else.
    let parent = Predicate::Account("did:plc:someone-else".into());
    let child = Predicate::Anyone;
    let effective = inherit(&parent, &child);

    let ev = evidence(vec![], vec![]);
    assert_eq!(evaluate(&child, &ev), Outcome::Satisfied);
    assert_eq!(evaluate(&effective, &ev), Outcome::NotSatisfied);

    // ⚡ The control, so the test above is not passing on an expression that refuses everybody: for
    // the account the parent does admit, the effective audience admits.
    let them = Evidence {
        subject: "did:plc:someone-else".into(),
        claims: vec![],
        surveyed: vec![],
    };
    assert_eq!(evaluate(&effective, &them), Outcome::Satisfied);
}

#[test]
fn inheritance_can_be_nested_and_still_only_narrows() {
    let space = Predicate::Claim {
        kind: "membership".into(),
        issuer: "did:plc:founder".into(),
        scope: Scope::new(vec!["space:alpha"], Vec::<String>::new()),
    };
    let section = inherit(&space, &Predicate::Anyone);
    let topic = inherit(&section, &Predicate::Anyone);

    // ⓘ Two levels of *everybody* underneath still cannot let anybody past the Space's own rule.
    assert_eq!(
        evaluate(&topic, &evidence(vec![], vec!["membership"])),
        Outcome::NotSatisfied
    );
    assert_eq!(
        evaluate(
            &topic,
            &evidence(
                vec![EvidenceClaim {
                    kind: "membership".into(),
                    issuer: "did:plc:founder".into(),
                    scope: Scope::new(vec!["space:alpha"], Vec::<String>::new()),
                }],
                vec!["membership"]
            )
        ),
        Outcome::Satisfied
    );
    // ⚠ And the nesting stays inside the Engine's depth bound rather than growing without one.
    assert_eq!(topic.check(), Ok(()));
}
