//! ⚡ The interesting tests here are about **absences** — a conversion that must not exist, a product
//! word that must not have crossed the boundary, an ordering that must not have been derived. An
//! absence is the one property a reader cannot check by looking at what is there.
//!
//! ⓘ The *downstream cannot construct this* half lives in `tests/`, where the crate is seen from
//! outside as a consumer sees it, and in `tests/ui/`, where the proof is that the code does not
//! compile at all.

use crate::*;
use wisy_crypto::sign::Ed25519KeyPair;
use wisy_protocol::authz::{
    evaluate, sign_claim, sign_policy, verify_claim_artefact, verify_policy_artefact, AuthzRefusal,
    Claim, CoverageObservation, Evidence, Outcome, PolicyStatement, Predicate, Scope,
    VerifiedClaim, AUTHZ_VERSION, MAX_TEXT_LEN,
};
use wisy_protocol::founding::{verify_space_authority, FounderLineage, VerifiedSpaceAuthority};
use wisy_protocol::space::{
    sign_space_genesis, SpaceGenesis, SPACE_GENESIS_VERSION, SPACE_NONCE_LEN,
};

const T0: u64 = 1_721_800_000_000;
const HOUR: u64 = 3_600_000;
const FOUNDER: &str = "did:plc:founder";

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[seed; 32])
}

/// A real Space, founded by `signer`, walked by the Engine's own authority function.
///
/// ⛔⛔ **There is no shortcut here and that is the change.** The fixture used to be
/// `VerifiedAuthority::from_engine_verified("did:plc:founder", [7u8; 32], vec!["space:alpha"])` —
/// three values typed into a call. Building one now means signing a genesis, because that is what the
/// only constructor takes.
fn founded(seed: u8, did: &str) -> (VerifiedSpaceAuthority, Ed25519KeyPair) {
    let signer = key(seed);
    let nonce = [seed; SPACE_NONCE_LEN];
    let signature = sign_space_genesis(&signer, SPACE_GENESIS_VERSION, did, "2026-08-23", &nonce);
    let genesis = SpaceGenesis {
        version: SPACE_GENESIS_VERSION,
        founder_did: did.to_string(),
        created_at: "2026-08-23".to_string(),
        nonce,
        founder_signing_public: signer.public_bytes(),
        signature,
    };
    // ⓘ No transitions and a resolved-but-empty-move line: the founder never handed the Space on, so
    // the standing is `current` and the identity line is never consulted.
    let proof = verify_space_authority(
        &genesis,
        &[],
        FounderLineage::Resolved(&[wisy_protocol::founding::FounderIdentityStep {
            identity_fp: "fp-1".to_string(),
            signing_public: signer.public_bytes(),
        }]),
        None,
    )
    .expect("a freshly founded space walks");
    (proof, signer)
}

fn authority() -> (VerifiedAuthority, Ed25519KeyPair, Vec<String>) {
    let (proof, signer) = founded(7, FOUNDER);
    let space = proof.scope_path().to_vec();
    (VerifiedAuthority::of(&proof).unwrap(), signer, space)
}

/// A signed audience policy over `resource`, issued by `did` and signed by `signer`.
fn policy_of(
    signer: &Ed25519KeyPair,
    did: &str,
    resource: &[String],
    predicate: &Predicate,
) -> wisy_protocol::authz::VerifiedPolicy {
    let s = PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: did,
        resource,
        revision: 1,
        policy: predicate,
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };
    let sig = sign_policy(signer, &s);
    verify_policy_artefact(&s, &sig, &signer.public_bytes(), T0).unwrap()
}

/// A verified claim about `did:plc:reader`, issued by `issuer` and signed for real.
fn claim_held(kind: &str, issuer: &str, scope: Scope) -> VerifiedClaim {
    let signer = key(30);
    let scope: &'static Scope = Box::leak(Box::new(scope));
    let c = Claim {
        v: AUTHZ_VERSION,
        kind: Box::leak(kind.to_string().into_boxed_str()),
        issuer: Box::leak(issuer.to_string().into_boxed_str()),
        subject: "did:plc:reader",
        scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let sig = sign_claim(&signer, &c);
    verify_claim_artefact(&c, &sig, &signer.public_bytes(), T0, &[], None).unwrap()
}

fn evidence(claims: Vec<VerifiedClaim>, surveyed: Vec<&str>) -> Evidence {
    let mut e = Evidence::about("did:plc:reader");
    for c in &claims {
        e = e.with(c);
    }
    for kind in surveyed {
        e = e.covering(CoverageObservation::observed(kind));
    }
    e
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

/// The `[dependencies]` section of a manifest, stopping at the next section header.
///
/// ⚠ Needed because the dev-dependencies genuinely do include the crypto crate — the tests have to
/// *produce* signed artefacts — and a scan over the whole file would report that as a shipped
/// dependency. ⓘ Reading the wrong region and calling it the right one is the instrument fault this
/// file already carries one scar from.
fn shipped_dependencies(manifest: &str) -> String {
    let body = code_only(manifest, "#");
    let start = match body.find("\n[dependencies]") {
        Some(at) => at + 1,
        None => return String::new(),
    };
    let rest = &body[start + "[dependencies]".len()..];
    match rest.find("\n[") {
        Some(end) => rest[..end].to_string(),
        None => rest.to_string(),
    }
}

#[test]
fn the_engine_has_never_heard_of_this_crate() {
    // ⛔⛔ The dependency arrow, asserted against the manifest rather than trusted to a review. A
    // `wisy-protocol` that depended on `wisy-social` would be the reusable layer importing one
    // product's vocabulary — the exact collapse this crate exists to make structural.
    for manifest in [
        include_str!("../../wisy-protocol/Cargo.toml"),
        include_str!("../../wisy-engine/Cargo.toml"),
    ] {
        assert!(
            !code_only(manifest, "#").contains("wisy-social"),
            "a crate beneath this one names wisy-social — the boundary is inverted",
        );
    }
    // ⚡ The positive control: this crate really does depend on the protocol crate, so the scan above
    // is running against manifests that list dependencies at all.
    assert!(shipped_dependencies(include_str!("../Cargo.toml")).contains("wisy-protocol"));
}

#[test]
fn this_crate_holds_no_key_and_signs_nothing() {
    // ⚠ Stated in the manifest and asserted here: every signature this crate depends on was checked
    // before anything reached it. Taking the crypto dependency in what ships would make that a
    // convention. ⓘ The scan is over `[dependencies]` alone — see `shipped_dependencies`.
    let shipped = shipped_dependencies(include_str!("../Cargo.toml"));
    assert!(!shipped.is_empty(), "the scan found no dependencies at all");
    assert!(!shipped.contains("wisy-crypto"));
    // ⛔ And nothing in the crate's own source signs, seals or opens anything.
    for source in [
        include_str!("kinds.rs"),
        include_str!("standing.rs"),
        include_str!("verdict.rs"),
        include_str!("authority.rs"),
        include_str!("lib.rs"),
    ] {
        let code = code_only(source, "//");
        for forbidden in ["Ed25519KeyPair", "fn sign_", ".sign(", "SecretKey"] {
            assert!(
                !code.contains(forbidden),
                "{forbidden} appears in this crate"
            );
        }
    }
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

fn observed(kind: StandingKind, claim_kind: &str, scope: Vec<&str>) -> ObservedStanding {
    ObservedStanding::from_verified_claim(
        &claim_held(claim_kind, FOUNDER, Scope::new(scope, Vec::<String>::new())),
        kind,
    )
}

#[test]
fn a_standing_cannot_be_written_out_of_nothing() {
    // ⛔⛔ **The seam this closes.** The type's fields were public and its doc called it *one verified
    // relationship*; a caller could therefore write a supporter into existence with a struct literal.
    // ⓘ The compile-time half of this is `tests/ui/standing_has_no_raw_constructor.rs`; what is
    // asserted here is that the one constructor really does carry the claim's own facts through.
    let claim = claim_held(
        "some-token",
        FOUNDER,
        Scope::new(vec!["space:alpha"], Vec::<String>::new()),
    );
    let s = ObservedStanding::from_verified_claim(&claim, StandingKind::Support);
    assert_eq!(s.subject(), "did:plc:reader");
    assert_eq!(s.issuer(), FOUNDER);
    assert_eq!(s.claim_kind(), "some-token");
    assert_eq!(s.not_after(), T0 + HOUR);
}

#[test]
fn the_four_standings_are_four_and_are_not_a_ladder() {
    // ⛔⛔ The settled invariant. `Support` is money; it is not membership, not paid access, and not
    // authority — and none of the four implies any other.
    let support = observed(StandingKind::Support, "some-token", vec!["space:alpha"]);
    let space = vec!["space:alpha".to_string()];

    assert!(support.describes(StandingKind::Support, &space, T0));
    for other in [
        StandingKind::Membership,
        StandingKind::Subscription,
        StandingKind::Authority,
    ] {
        assert!(
            !support.describes(other, &space, T0),
            "support answered a question it must never answer",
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
fn a_standing_never_reaches_a_verdict() {
    // ⛔⛔ **The honest half of the standing decision.** Which opaque claim kind *means* support is a
    // mapping nobody has signed, so a standing read off one is an observation and must not decide
    // anything. ⓘ Asserted against the types rather than by convention: nothing in the verdict path
    // mentions the type at all, so giving it a say would mean changing a signature.
    //
    // ⚠⚠ **The first draft of this scanned `lib.rs` too and failed** — because `lib.rs` *has* to
    // re-export the type, and a re-export is not a decision path. Third time in this file that the
    // instrument was wrong before the subject was.
    let code = code_only(include_str!("verdict.rs"), "//");
    assert!(
        !code.contains("ObservedStanding") && !code.contains("StandingKind"),
        "a standing reached the verdict path",
    );
    // ⚡ The control: the type does exist and the scan can see it where it lives.
    assert!(code_only(include_str!("standing.rs"), "//").contains("ObservedStanding"));
}

#[test]
fn a_standing_expires_and_a_donation_is_not_for_ever() {
    // ⚠⚠ How long a one-time donation is recognised for is the owner's to set, so the window comes
    // from the claim its issuer signed. What this crate refuses to do is pick.
    let support = observed(StandingKind::Support, "some-token", vec!["space:alpha"]);
    assert!(support.is_live_at(T0));
    assert!(support.is_live_at(T0 + HOUR - 1));
    assert!(!support.is_live_at(T0 + HOUR));
    assert!(!support.is_live_at(T0 - 1));
}

#[test]
fn a_standing_in_a_space_reaches_a_section_inside_it_and_never_the_reverse() {
    let inner = observed(
        StandingKind::Membership,
        "some-token",
        vec!["space:alpha", "section:x"],
    );
    assert!(inner.describes(
        StandingKind::Membership,
        &["space:alpha".into(), "section:x".into()],
        T0
    ));
    assert!(!inner.describes(StandingKind::Membership, &["space:alpha".into()], T0));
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
fn an_authority_exists_only_where_a_space_was_actually_walked() {
    // ⛔⛔ **The seam this closes, and it was the whole of the defence before.** There is no
    // constructor taking a DID and a key; the one that exists takes a proof whose own constructor is
    // the Engine's walk over a signed genesis.
    let source = code_only(include_str!("authority.rs"), "//");
    assert!(!source.contains("from_engine_verified"));
    assert_eq!(source.matches("pub fn of(").count(), 1);
    for forbidden in [
        "pub did:",
        "pub signing_public:",
        "pub scope_path:",
        "pub proof:",
        "impl Default",
    ] {
        assert!(!source.contains(forbidden), "{forbidden} opens the type up");
    }
    // ⛔ And no second authority walk: this crate never re-derives a succession.
    for forbidden in ["succession", "identity_seq", "rotated_at", "_chain"] {
        assert!(
            !source.to_lowercase().contains(forbidden),
            "{forbidden} suggests the authority walk was rebuilt here",
        );
    }
}

#[test]
fn a_forged_founding_key_never_produces_an_authority() {
    // ⚡ A genesis signed by one key and presented as another's is refused by the walk, so nothing
    // downstream ever sees it.
    let signer = key(7);
    let impostor = key(8);
    let nonce = [7u8; SPACE_NONCE_LEN];
    let signature = sign_space_genesis(
        &signer,
        SPACE_GENESIS_VERSION,
        FOUNDER,
        "2026-08-23",
        &nonce,
    );
    let forged = SpaceGenesis {
        version: SPACE_GENESIS_VERSION,
        founder_did: FOUNDER.to_string(),
        created_at: "2026-08-23".to_string(),
        nonce,
        // ⛔ The lie: somebody else's key over a signature that is not theirs.
        founder_signing_public: impostor.public_bytes(),
        signature,
    };
    assert!(verify_space_authority(&forged, &[], FounderLineage::Unresolved, None).is_err());
}

#[test]
fn an_authority_whose_line_was_not_read_is_refused_rather_than_downgraded() {
    // ⚠⚠ D68.5: a Space still *reads* when its founder's server is dark, and *who governs it now* does
    // not. A verifier that answered from an unknown standing would turn an outage into a decision
    // about a person.
    let signer = key(9);
    let nonce = [9u8; SPACE_NONCE_LEN];
    let signature = sign_space_genesis(
        &signer,
        SPACE_GENESIS_VERSION,
        FOUNDER,
        "2026-08-23",
        &nonce,
    );
    let genesis = SpaceGenesis {
        version: SPACE_GENESIS_VERSION,
        founder_did: FOUNDER.to_string(),
        created_at: "2026-08-23".to_string(),
        nonce,
        founder_signing_public: signer.public_bytes(),
        signature,
    };
    let unread = verify_space_authority(&genesis, &[], FounderLineage::Unresolved, None).unwrap();
    assert!(matches!(
        VerifiedAuthority::of(&unread),
        Err(AuthzRefusal::MissingEvidence(_))
    ));
    // ⚡ The control: with the line resolved, the same Space produces an authority.
    let (proof, _) = founded(9, FOUNDER);
    assert!(VerifiedAuthority::of(&proof).is_ok());
}

#[test]
fn an_authority_reaches_downward_and_never_up() {
    let (a, _, space) = authority();
    let id = space[1].clone();
    assert!(a.governs(&space));
    assert!(a.governs(&["space".into(), id.clone(), "section:x".into()]));
    assert!(!a.governs(&["space".into(), "another-id".into()]));
    // ⛔ The sibling case a flat string with a separator gets wrong.
    assert!(!a.governs(&["space".into(), format!("{id}extra")]));
}

// ── the verdict ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_policy_from_the_wrong_authority_is_never_this_objects_policy() {
    // ⛔⛔ **The seam this closes.** The verdict used to take a bare `Predicate`, so the audience was
    // whatever the calling code passed. Now it takes a signature, and a signature by the wrong party
    // is refused before any evidence is touched.
    let (a, _, _) = authority();
    let (stranger_proof, stranger_key) = founded(21, "did:plc:stranger");
    let stranger_authority = VerifiedAuthority::of(&stranger_proof).unwrap();

    // ⚠ A policy the stranger signed over *their own* Space is valid — and is not this authority's.
    let theirs = policy_of(
        &stranger_key,
        "did:plc:stranger",
        stranger_authority.scope_path(),
        &Predicate::Anyone,
    );
    assert_eq!(
        VerifiedAudiencePolicy::of(&a, &theirs).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
    // ⚡ The control: bound to the authority that did sign it, the same policy is accepted.
    assert!(VerifiedAudiencePolicy::of(&stranger_authority, &theirs).is_ok());
}

#[test]
fn an_authority_cannot_write_policy_for_a_resource_it_does_not_govern() {
    let (a, signer, _) = authority();
    let elsewhere = vec!["space".to_string(), "some-other-space".to_string()];
    let stray = policy_of(&signer, FOUNDER, &elsewhere, &Predicate::Anyone);
    assert_eq!(
        VerifiedAudiencePolicy::of(&a, &stray).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );
}

#[test]
fn a_policy_signed_for_one_branch_does_not_answer_about_another() {
    // ⚠⚠ A second, separate check from the issuer one, and dropping it is silent: a policy signed for
    // one section would otherwise decide a sibling section it never mentioned.
    let (a, signer, space) = authority();
    let mut section = space.clone();
    section.push("section:x".to_string());
    let for_section = policy_of(&signer, FOUNDER, &section, &Predicate::Anyone);
    let bound = VerifiedAudiencePolicy::of(&a, &for_section).unwrap();
    let effective = EffectiveAudience::from(&bound);
    let ev = evidence(vec![], vec![]);

    let mut sibling = space.clone();
    sibling.push("section:y".to_string());
    assert!(matches!(
        audience_verdict(&AudienceQuestion {
            audience: &effective,
            resource: &sibling,
            evidence: &ev,
            now_ms: T0,
        }),
        Verdict::Undecided(_)
    ));
    // ⓘ Nor about the Space above it — containment goes one way.
    assert!(matches!(
        audience_verdict(&AudienceQuestion {
            audience: &effective,
            resource: &space,
            evidence: &ev,
            now_ms: T0,
        }),
        Verdict::Undecided(_)
    ));
    // ⚡ The control: about its own resource it admits.
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &effective,
            resource: &section,
            evidence: &ev,
            now_ms: T0,
        }),
        Verdict::Admitted
    );
}

#[test]
fn an_unsurveyed_kind_leaves_the_door_undecided_rather_than_shut() {
    let (a, signer, space) = authority();
    let predicate = Predicate::Claim {
        kind: Primitive::Entitlement.claim_kind().into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let bound =
        VerifiedAudiencePolicy::of(&a, &policy_of(&signer, FOUNDER, &space, &predicate)).unwrap();
    let effective = EffectiveAudience::from(&bound);
    let ask = |ev: &Evidence| {
        audience_verdict(&AudienceQuestion {
            audience: &effective,
            resource: &space,
            evidence: ev,
            now_ms: T0,
        })
    };
    assert!(matches!(
        ask(&evidence(vec![], vec![])),
        Verdict::Undecided(_)
    ));
    assert_eq!(
        ask(&evidence(vec![], vec!["entitlement"])),
        Verdict::NotAdmitted
    );
    assert_eq!(
        ask(&evidence(
            vec![claim_held(
                "entitlement",
                FOUNDER,
                Scope::new(space.clone(), Vec::<String>::new())
            )],
            vec!["entitlement"]
        )),
        Verdict::Admitted
    );
}

#[test]
fn a_child_audience_cannot_broaden_its_parent_whatever_it_says() {
    // ⚡⚡ The rule as a shape rather than as a check. The child below tries to admit everybody; the
    // parent admits one account; the effective audience admits that one account and nobody else.
    let (a, signer, space) = authority();
    let mut section = space.clone();
    section.push("section:x".to_string());

    let parent = VerifiedAudiencePolicy::of(
        &a,
        &policy_of(
            &signer,
            FOUNDER,
            &space,
            &Predicate::Account("did:plc:someone-else".into()),
        ),
    )
    .unwrap();
    let child = VerifiedAudiencePolicy::of(
        &a,
        &policy_of(&signer, FOUNDER, &section, &Predicate::Anyone),
    )
    .unwrap();
    let effective = inherit(&EffectiveAudience::from(&parent), &child).unwrap();

    let ask = |ev: &Evidence| {
        audience_verdict(&AudienceQuestion {
            audience: &effective,
            resource: &section,
            evidence: ev,
            now_ms: T0,
        })
    };
    // ⓘ The child alone would admit this reader.
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &EffectiveAudience::from(&child),
            resource: &section,
            evidence: &evidence(vec![], vec![]),
            now_ms: T0,
        }),
        Verdict::Admitted
    );
    assert_eq!(ask(&evidence(vec![], vec![])), Verdict::NotAdmitted);

    // ⚡ The control, so the test above is not passing on an expression that refuses everybody: for
    // the account the parent does admit, the effective audience admits.
    let them = Evidence::about("did:plc:someone-else");
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &effective,
            resource: &section,
            evidence: &them,
            now_ms: T0,
        }),
        Verdict::Admitted
    );
}

#[test]
fn a_child_outside_its_parent_is_not_inheritance_at_all() {
    // ⛔ Two unrelated policies multiplied together would produce an audience neither authority wrote.
    let (a, signer, space) = authority();
    let mut one = space.clone();
    one.push("section:x".to_string());
    let mut other = space.clone();
    other.push("section:y".to_string());

    let parent =
        VerifiedAudiencePolicy::of(&a, &policy_of(&signer, FOUNDER, &one, &Predicate::Anyone))
            .unwrap();
    let child =
        VerifiedAudiencePolicy::of(&a, &policy_of(&signer, FOUNDER, &other, &Predicate::Anyone))
            .unwrap();
    assert_eq!(
        inherit(&EffectiveAudience::from(&parent), &child).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );
}

#[test]
fn inheritance_can_be_nested_and_still_only_narrows() {
    let (a, signer, space) = authority();
    let mut section = space.clone();
    section.push("section:x".to_string());
    let mut topic = section.clone();
    topic.push("topic:t".to_string());

    let bind = |resource: &[String], p: &Predicate| {
        VerifiedAudiencePolicy::of(&a, &policy_of(&signer, FOUNDER, resource, p)).unwrap()
    };
    let space_policy = bind(
        &space,
        &Predicate::Claim {
            kind: "membership".into(),
            issuer: FOUNDER.into(),
            scope: Scope::new(space.clone(), Vec::<String>::new()),
        },
    );
    let section_policy = bind(&section, &Predicate::Anyone);
    let topic_policy = bind(&topic, &Predicate::Anyone);

    // ⓘ Nesting accumulates: each call takes the already-narrowed audience as its parent, so every
    // level above stays in the conjunction rather than being dropped.
    let two = inherit(&EffectiveAudience::from(&space_policy), &section_policy).unwrap();
    let three = inherit(&two, &topic_policy).unwrap();

    let ev_no = evidence(vec![], vec!["membership"]);
    let ev_yes = evidence(
        vec![claim_held(
            "membership",
            FOUNDER,
            Scope::new(space.clone(), Vec::<String>::new()),
        )],
        vec!["membership"],
    );
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &two,
            resource: &section,
            evidence: &ev_no,
            now_ms: T0,
        }),
        Verdict::NotAdmitted
    );
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &two,
            resource: &section,
            evidence: &ev_yes,
            now_ms: T0,
        }),
        Verdict::Admitted
    );
    // ⛔⛔ **Two levels of *everybody* underneath still cannot let anybody past the Space's own
    // rule** — which is only true because the parent of the second call is the accumulated audience
    // and not the section's own policy. A version that narrowed one step at a time would answer
    // `Admitted` here, and the Space's membership requirement would have been dropped two levels down.
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &three,
            resource: &topic,
            evidence: &ev_no,
            now_ms: T0,
        }),
        Verdict::NotAdmitted
    );
    // ⚡ The control: the member is admitted all the way down.
    assert_eq!(
        audience_verdict(&AudienceQuestion {
            audience: &three,
            resource: &topic,
            evidence: &ev_yes,
            now_ms: T0,
        }),
        Verdict::Admitted
    );
    // ⚠ And the nesting stays inside the Engine's bounds rather than growing without one.
    assert_eq!(evaluate(&Predicate::Anyone, &ev_no), Outcome::Satisfied);
}

// ── the compile-fail suite ──────────────────────────────────────────────────────────────────────

#[test]
fn a_downstream_caller_cannot_forge_any_verified_type() {
    // ⛔⛔ **The only test here that proves an absence rather than describing one.** Everything above
    // shows that a verified type refuses bad input; these show that a consumer outside this workspace
    // cannot build one at all — and that is a fact about the compiler, not about a runtime check.
    //
    // ⚠ Regenerate the expected output with `TRYBUILD=overwrite cargo test -p wisy-social`.
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
