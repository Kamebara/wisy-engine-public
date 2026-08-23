//! ⚡ The interesting tests here are about **absences** — a conversion that must not exist, a product
//! word that must not have crossed the boundary, an ordering that must not have been derived. An
//! absence is the one property a reader cannot check by looking at what is there.
//!
//! ⓘ The *downstream cannot construct this* half lives in `tests/`, where the crate is seen from
//! outside as a consumer sees it, and in `tests/ui/`, where the proof is that the code does not
//! compile at all.

use crate::*;
use wisy_crypto::sign::Ed25519KeyPair;
use wisy_engine::types::{EngineDeviceList, EngineIdentityRecord};
use wisy_engine::{current_signer, engine_space_authority, Engine, VerifiedSigner};
use wisy_protocol::authz::{
    check_policy_artefact, live_set_commitment, sign_claim, sign_head, sign_policy,
    sign_revocation, AuthzRefusal, Claim, CollectionHead, CoverageDomain, HeadRepresentation,
    PolicyStatement, Predicate, Revocation, Scope, SignatureCheckedPolicy, AUTHZ_VERSION,
    MAX_TEXT_LEN,
};
use wisy_protocol::identity::Identity;

const T0: u64 = 1_721_800_000_000;
const HOUR: u64 = 3_600_000;
const FOUNDER: &str = "did:plc:founder";
const READER: &str = "did:plc:reader";
const AT: &str = "2026-08-23T00:00:00.000Z";

/// One account: an engine, its published identity line, and the key it signs with.
///
/// ⛔⛔ **There is no shortcut here and that is the change, twice over.** The first fixture was
/// `VerifiedAuthority::from_engine_verified(did, key, scope)` — three values typed into a call. The
/// second signed a real genesis and then handed the walk a `FounderLineage` it typed, which is the
/// bypass `tests/bypasses.rs` measured. This one publishes an identity record and lets the Engine read
/// it, because that is what the only producer takes.
struct Person {
    did: String,
    engine: Engine,
    identity: Identity,
    line: Vec<EngineIdentityRecord>,
}

fn person(seed: u8, did: &str) -> Person {
    let bytes = [seed; 32];
    let engine = Engine::from_identity_seed(did, &bytes).expect("a 32-byte seed");
    let record = engine
        .sign_identity_record(
            AT,
            None,
            EngineDeviceList {
                identity_seq: 1,
                keys: Vec::new(),
                key_version: None,
            },
        )
        .expect("this engine holds the account");
    Person {
        did: did.to_string(),
        identity: Identity::from_seed(&bytes).expect("a 32-byte seed"),
        engine,
        line: vec![record],
    }
}

impl Person {
    fn keypair(&self) -> &Ed25519KeyPair {
        self.identity.signing()
    }
    fn signer(&self) -> VerifiedSigner {
        current_signer(&self.line).expect("a published line resolves")
    }
    fn founds(&self) -> VerifiedAuthority {
        let genesis = self.engine.found_space(AT).expect("this engine can found");
        VerifiedAuthority::of(
            &engine_space_authority(&genesis, &[], &self.line, None)
                .expect("a freshly founded space walks"),
        )
    }
}

fn authority() -> (VerifiedAuthority, Person, Vec<String>) {
    let founder = person(7, FOUNDER);
    let a = founder.founds();
    let space = a.scope_path().to_vec();
    (a, founder, space)
}

/// A policy over `resource`, issued by `did` and signed by `signer` — checked, not yet bound.
fn policy_of(
    signer: &Ed25519KeyPair,
    did: &str,
    resource: &[String],
    predicate: &Predicate,
) -> SignatureCheckedPolicy {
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
    check_policy_artefact(&s, &sig, &signer.public_bytes(), T0).unwrap()
}

/// The audience in force, from one signed policy — the resolver's own one-candidate case.
///
/// ⓘ Every authority in this module is `person(7, FOUNDER)`, whose derivation is deterministic, so
/// re-deriving its line here is the same account and not a lookalike. A test that rotates a key
/// resolves for itself rather than through this helper.
fn bind(
    a: &VerifiedAuthority,
    p: &SignatureCheckedPolicy,
) -> Result<CurrentAudiencePolicy, AuthzRefusal> {
    let signers = wisy_engine::verified_signers(&person(7, FOUNDER).line).expect("a line resolves");
    current_audience_policy(a, &signers, std::slice::from_ref(p), &[], None)
}

/// A coverage proof over a **real** signed head, owned by the founder and bound to their authority.
///
/// ⚡ There is no shorter route to one, and that is the point: the founder signs a head over a
/// collection inside the Space it governs, the Engine binds the signature to the founder's proved
/// identity position, and the enumeration is recomputed against the head's own commitment. A caller
/// asserting *I looked* reaches nothing.
fn coverage(
    founder: &Person,
    a: &VerifiedAuthority,
    kind: &str,
    bodies: &[&VerifiedClaim],
) -> VerifiedCoverage {
    let family = family_of(a, kind, CoverageDomain::WholeCollection);
    let head = head_over(founder, family.collection(), bodies);
    verified_coverage(&family, &head, bodies)
        .expect("an enumeration of bodies matching the head it was computed from")
}

/// The family a test needs — ⛔ crate-internal, and that is the whole of the coverage boundary: a
/// consumer outside this crate cannot name what a collection holds, so it cannot earn a negative.
fn family_of(a: &VerifiedAuthority, kind: &str, domain: CoverageDomain) -> ClaimFamily {
    let mut collection = a.scope_path().to_vec();
    collection.push(format!("kind:{kind}"));
    ClaimFamily::declared(a.did(), collection, kind, domain)
}

/// A real signed head over `collection`, committing to exactly the derived ids of `bodies`.
fn head_over(
    founder: &Person,
    collection: &[String],
    bodies: &[&VerifiedClaim],
) -> wisy_engine::EngineCollectionHead {
    let ids: Vec<String> = bodies.iter().map(|b| b.id().to_string()).collect();
    head_committing_to(founder, collection, &ids)
}

/// A real signed head over `collection`, committing to whatever ids it is handed.
///
/// ⚠ Separate from [`head_over`] on purpose: the laundering attacks need a head whose commitment and
/// the bodies a caller holds **disagree**, which is the case the honest fixture cannot produce.
fn head_committing_to(
    founder: &Person,
    collection: &[String],
    ids: &[String],
) -> wisy_engine::EngineCollectionHead {
    let root = live_set_commitment(ids);
    let mut canonical: Vec<&str> = ids.iter().map(String::as_str).collect();
    canonical.sort_unstable();
    canonical.dedup();
    let collection = collection.to_vec();
    let signer = founder.signer();
    let h = CollectionHead {
        v: AUTHZ_VERSION,
        owner: &founder.did,
        collection: &collection,
        revision: 1,
        previous: None,
        live_set: &root,
        count: canonical.len() as u64,
        signer_record_id: signer.identity_record_id(),
        signer_seq: signer.identity_seq(),
        representation: HeadRepresentation::Public,
        authority_version: None,
    };
    let sig = sign_head(founder.keypair(), &h);
    let signers = wisy_engine::verified_signers(&founder.line).expect("a line resolves");
    wisy_engine::engine_collection_head(&h, &sig, &signers).expect("the founder's own")
}

/// A claim about [`READER`], issued and signed by `who`, proved against their own signer.
fn claim_held(who: &Person, kind: &str, scope: Scope) -> VerifiedClaim {
    claim_about(who, kind, READER, scope).expect("an account's own claim verifies")
}

fn claim_about(
    who: &Person,
    kind: &str,
    subject: &str,
    scope: Scope,
) -> Result<VerifiedClaim, AuthzRefusal> {
    let c = Claim {
        v: AUTHZ_VERSION,
        kind,
        issuer: &who.did,
        subject,
        scope: &scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let sig = sign_claim(who.keypair(), &c);
    verified_claim(&c, &sig, &who.signer(), T0, &[], None)
}

fn evidence(claims: Vec<VerifiedClaim>, surveyed: Vec<&str>) -> Evidence {
    let (a, founder, _) = authority();
    let mut e = Evidence::about(READER);
    for c in &claims {
        e = e
            .with(c)
            .expect("the fixture's claims are about the reader");
    }
    for kind in surveyed {
        e = e.covered(&coverage(&founder, &a, kind, &[]));
    }
    e
}

// ── coverage laundering ─────────────────────────────────────────────────────────────────────────

/// **A trusted issuer's head over some *other* collection is not a survey of this one.**
///
/// ⛔⛔ Green on `05859af`, and it is a false-negative authority bypass. The producer took the `kind`
/// and the [`CoverageDomain`] from the **caller**, so any signed head at all — including an empty one
/// the issuer keeps for something else entirely — became *I enumerated their membership records and
/// there are none*, and a membership leaf was decided `NotAdmitted`.
///
/// ⇒ the family names the collection, and the head must be over **that** collection.
#[test]
fn a_head_over_another_collection_is_not_a_survey_of_this_one() {
    let (a, founder, _) = authority();
    let membership = family_of(&a, "membership", CoverageDomain::WholeCollection);

    // The issuer's real head, empty and honestly signed — over a collection that is not membership's.
    let mut elsewhere = a.scope_path().to_vec();
    elsewhere.push("kind:something-else".to_string());
    let unrelated = head_committing_to(&founder, &elsewhere, &[]);

    // ⛔⛔ **Measured, not described.** This is the call the old producer made, and it still succeeds
    //    at the mechanism layer — where it is honest, because a `CoverageUnit` down there is not
    //    authority evidence. What changed is that it can no longer become one.
    let laundered = wisy_protocol::authz::coverage_unit(
        unrelated.checked(),
        "membership",
        CoverageDomain::WholeCollection,
        &[],
    )
    .expect("the mechanism still builds it, and that was the whole attack");
    assert_eq!(laundered.issuer(), FOUNDER);
    assert_eq!(laundered.kind(), "membership");

    assert_eq!(
        verified_coverage(&membership, &unrelated, &[]).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );

    // ⚡ The control: the issuer's own membership collection, genuinely empty, does earn the negative —
    //   so the test above is not passing because coverage stopped working.
    let real = head_committing_to(&founder, membership.collection(), &[]);
    assert!(verified_coverage(&membership, &real, &[]).is_ok());
}

/// **Knowing the ids is not holding the records.**
///
/// ⛔⛔ The old producer took `enumerated: &[String]`, so a reader that had seen a head and could read
/// its committed id list — which is public for a public head — reconstructed the commitment without
/// fetching a single record body. It never established *what* any of those statements said, only how
/// many there were, and that was enough for a definitive negative.
///
/// ⇒ the enumeration is derived from **proved bodies**, so a record a reader cannot fetch or cannot
/// verify leaves the set short, and short is refused.
#[test]
fn the_ids_a_head_commits_to_are_not_the_records_it_commits_to() {
    let (a, founder, space) = authority();
    let membership = family_of(&a, "membership", CoverageDomain::WholeCollection);
    let scope = Scope::new(space, Vec::<String>::new());

    // ⓘ Two different subjects, so these really are two records. A derived id is a function of the
    //   statement, so the same claim about the same person twice is **one** id — correct, and it would
    //   make the short-by-one case below measure nothing.
    let one = claim_held(&founder, "membership", scope.clone());
    let two = claim_about(&founder, "membership", "did:plc:other-member", scope)
        .expect("an account's own claim verifies");
    assert_ne!(one.id(), two.id());
    let ids = vec![one.id().to_string(), two.id().to_string()];
    let head = head_committing_to(&founder, membership.collection(), &ids);

    // ⛔⛔ **Measured.** The old producer took the id list, and the id list alone is what an index
    //    listing hands a reader — no record body, nothing established about what any of the two
    //    statements says. It still builds at the mechanism layer, and it no longer reaches a verdict.
    assert!(wisy_protocol::authz::coverage_unit(
        head.checked(),
        "membership",
        CoverageDomain::WholeCollection,
        &ids
    )
    .is_ok());

    // ⛔ Every id, no bodies at all — which is exactly what an index listing gives a reader.
    assert!(matches!(
        verified_coverage(&membership, &head, &[]),
        Err(AuthzRefusal::MissingEvidence(_))
    ));
    // ⛔ And one body short, which is the case a reader reaches when a record fails to verify.
    assert!(matches!(
        verified_coverage(&membership, &head, &[&one]),
        Err(AuthzRefusal::MissingEvidence(_))
    ));
    // ⚡ The control: with both bodies proved, the survey stands.
    assert!(verified_coverage(&membership, &head, &[&one, &two]).is_ok());

    // ⛔⛔ And a body from another issuer cannot pad the count out — the collection is the head
    //    owner's own statements, and a stranger's record in it is two collections being mixed.
    let stranger = person(44, "did:plc:stranger");
    let theirs = claim_about(
        &stranger,
        "membership",
        READER,
        Scope::new(a.scope_path().to_vec(), Vec::<String>::new()),
    )
    .expect("an account's own claim verifies");
    assert_eq!(
        verified_coverage(&membership, &head, &[&one, &theirs]).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
}

/// **A narrow collection cannot be declared a wide proof, and a body of another kind cannot join it.**
///
/// ⛔⛔ `WholeCollection` is a statement about a **record layout**: *this issuer files every claim of
/// this kind here and nowhere else.* It was a value the caller passed, so a survey of one section
/// answered about the Space above it. ⇒ it belongs to the family, and a family is not something a
/// consumer of this crate can build at all until [[Q34]] names the records.
#[test]
fn the_reach_of_a_survey_belongs_to_the_family_and_not_to_the_caller() {
    let (a, founder, space) = authority();
    let mut section = space.clone();
    section.push("section:x".to_string());

    // The same collection, read under two different families. The **family** decides what it means.
    let narrow = ClaimFamily::declared(
        a.did(),
        family_of(&a, "membership", CoverageDomain::WholeCollection)
            .collection()
            .to_vec(),
        "membership",
        CoverageDomain::Within(Scope::new(section.clone(), Vec::<String>::new())),
    );
    let head = head_committing_to(&founder, narrow.collection(), &[]);
    let proof = verified_coverage(&narrow, &head, &[]).expect("its own collection, enumerated");

    let leaf = |at: &[String]| Predicate::Claim {
        kind: "membership".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(at.to_vec(), Vec::<String>::new()),
    };
    let ev = Evidence::about(READER).covered(&proof);
    let bound = |p: &Predicate| {
        let resolved = bind(&a, &policy_of(founder.keypair(), FOUNDER, &section, p)).unwrap();
        audience_verdict(&AudienceQuestion {
            audience: &EffectiveAudience::from(&resolved),
            resource: &section,
            evidence: &ev,
            now_ms: T0,
        })
    };
    // ⛔ The wider question is undecided — the survey never looked where it points.
    assert!(matches!(bound(&leaf(&space)), Verdict::Undecided(_)));
    // ⚡ The control: inside the domain the family named, the same proof decides.
    assert_eq!(bound(&leaf(&section)), Verdict::NotAdmitted);

    // ⛔⛔ And a body of the wrong kind cannot be counted into this family's collection.
    let other = claim_held(
        &founder,
        "entitlement",
        Scope::new(section.clone(), Vec::<String>::new()),
    );
    let padded = head_committing_to(&founder, narrow.collection(), &[other.id().to_string()]);
    assert_eq!(
        verified_coverage(&narrow, &padded, &[&other]).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );
}

/// **A definitive negative cannot be reached from outside this crate at all, today.**
///
/// ⚡⚡ The honest state of the ruling, asserted rather than described. `kind` and `domain` are the
/// family's, a family names a record layout, and [[Q34]] has not named one — so
/// [`ClaimFamily::declared`] is crate-internal, no consumer can build a [`VerifiedCoverage`], and no
/// coverage-derived [`Verdict::NotAdmitted`] can reach a product. ⓘ The mechanism is intact and
/// exercised above: verified, and not authoritative, which is what was asked for.
#[test]
fn no_public_constructor_reaches_a_claim_family() {
    let source = include_str!("coverage.rs");
    let code = code_only(source, "//");
    assert!(
        code.contains("pub(crate) fn declared("),
        "the only producer of a ClaimFamily must stay crate-internal"
    );
    // ⛔ And nothing else in the crate hands one out either.
    for file in [
        include_str!("lib.rs"),
        include_str!("artefact.rs"),
        include_str!("head.rs"),
        include_str!("policy.rs"),
        include_str!("verdict.rs"),
        // ⚡ Added when `audience_snapshot` started requiring a family. That producer is now
        //   unreachable outside this crate for the same reason `verified_coverage` is, and a
        //   convenience constructor appearing here would quietly undo both at once.
        include_str!("object.rs"),
    ] {
        assert!(
            !code_only(file, "//").contains("pub fn declared"),
            "a public route to a ClaimFamily appeared"
        );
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
    let founder = person(7, FOUNDER);
    ObservedStanding::from_verified_claim(
        &claim_held(
            &founder,
            claim_kind,
            Scope::new(scope, Vec::<String>::new()),
        ),
        kind,
    )
}

#[test]
fn a_standing_cannot_be_written_out_of_nothing() {
    // ⛔⛔ **The seam this closes.** The type's fields were public and its doc called it *one verified
    // relationship*; a caller could therefore write a supporter into existence with a struct literal.
    // ⓘ The compile-time half of this is `tests/ui/standing_has_no_raw_constructor.rs`; what is
    // asserted here is that the one constructor really does carry the claim's own facts through.
    let founder = person(7, FOUNDER);
    let claim = claim_held(
        &founder,
        "some-token",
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
    // ⛔⛔ **The seam this closes, and it has now been closed twice.** There is no constructor taking a
    // DID and a key, and there is no constructor taking a *protocol* walk either — the one that exists
    // takes `wisy_engine::EngineSpaceAuthority`, whose single producer reads identity records.
    let source = code_only(include_str!("authority.rs"), "//");
    assert!(!source.contains("from_engine_verified"));
    assert!(
        !source.contains("space_authority_candidate"),
        "the protocol candidate must not reach this crate",
    );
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
fn only_the_founders_own_identity_line_produces_an_authority() {
    // ⛔⛔ **Bypass C, as a rule.** The walk used to settle against a lineage the caller typed, so
    // anybody could name the key a Space ends on. The Engine now derives the founder's current key from
    // records it verified, and the Space's settled key has to *be* that one.
    let founder = person(7, FOUNDER);
    let stranger = person(8, "did:plc:stranger");
    let genesis = founder.engine.found_space(AT).unwrap();

    // ⚡ The control first, so the refusals below are about the records and not about the genesis.
    assert!(engine_space_authority(&genesis, &[], &founder.line, None).is_ok());
    // ⛔ Somebody else's line is not this founder's.
    assert!(engine_space_authority(&genesis, &[], &stranger.line, None).is_err());
    // ⚠⚠ D68.5: with no line at all the Space still *reads*; who governs it **now** has no answer, and
    //    is refused rather than downgraded — an outage must not become a decision about a person.
    assert!(
        engine_space_authority(&genesis, &[], &Vec::<EngineIdentityRecord>::new(), None).is_err()
    );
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

// ── artefacts: the signer binding ───────────────────────────────────────────────────────────────

/// A withdrawal of `target`, signed by `who` and bound to their own proved signer.
fn withdrawal(who: &Person, target: &str, at: u64) -> Result<VerifiedRevocation, AuthzRefusal> {
    let r = Revocation {
        v: AUTHZ_VERSION,
        issuer: &who.did,
        target,
        revoked_at: at,
        authority_version: None,
    };
    let sig = sign_revocation(who.keypair(), &r);
    verified_revocation(&r, &sig, &who.signer(), T0)
}

#[test]
fn a_withdrawn_claim_is_withdrawn_and_not_merely_expired() {
    // ⓘ Moved here from `wisy-protocol`, where it was asserted over a `&[VerifiedRevocation]` that
    // layer could not check. ⚠⚠ The order of the two answers is still the message: a person told
    // *expired* about a claim that was taken back has been given the softer of two true things.
    let founder = person(7, FOUNDER);
    let scope = Scope::new(vec!["space:alpha"], Vec::<String>::new());
    let held = claim_held(&founder, "role", scope.clone());
    let taken_back = [withdrawal(&founder, held.id(), T0).unwrap()];

    let again = |now: u64, revocations: &[VerifiedRevocation]| {
        let c = Claim {
            v: AUTHZ_VERSION,
            kind: "role",
            issuer: &founder.did,
            subject: READER,
            scope: &scope,
            value: None,
            issued_at: T0,
            not_before: T0,
            not_after: T0 + HOUR,
            supersedes: None,
            authority_version: None,
        };
        let sig = sign_claim(founder.keypair(), &c);
        verified_claim(&c, &sig, &founder.signer(), now, revocations, None)
    };

    assert!(again(T0, &[]).is_ok());
    assert_eq!(again(T0, &taken_back).unwrap_err(), AuthzRefusal::Revoked);
    // ⛔ Withdrawn wins over expired, at an instant where both are true.
    assert_eq!(
        again(T0 + 2 * HOUR, &taken_back).unwrap_err(),
        AuthzRefusal::Revoked
    );
    // ⚡ The positive control: without the withdrawal, that instant is expiry.
    assert_eq!(
        again(T0 + 2 * HOUR, &[]).unwrap_err(),
        AuthzRefusal::Expired {
            not_after: T0 + HOUR
        }
    );
}

#[test]
fn a_withdrawal_only_bites_on_the_target_it_names_and_only_from_its_own_issuer() {
    let founder = person(7, FOUNDER);
    let stranger = person(8, "did:plc:stranger");
    let held = claim_held(
        &founder,
        "role",
        Scope::new(vec!["space:alpha"], Vec::<String>::new()),
    );
    let mine = withdrawal(&founder, held.id(), T0).unwrap();

    // ⚡ The control: the withdrawal that names this claim does bite.
    assert!(mine.authorises(held.id(), FOUNDER, T0));
    // ⛔ One naming something else does not.
    assert!(!mine.authorises("another-claim", FOUNDER, T0));
    // ⚠⚠ Nor a stranger's, however well signed — otherwise anybody could make somebody else's record
    //    unreadable by publishing rubbish about it. ⓘ And this is the case the previous round could
    //    not even ask: the stranger's withdrawal is *genuinely theirs*, and still reaches nothing.
    let theirs = withdrawal(&stranger, held.id(), T0).unwrap();
    assert!(!theirs.authorises(held.id(), FOUNDER, T0));
    // ⓘ And it has not happened until it has happened.
    assert!(!mine.authorises(held.id(), FOUNDER, T0 - 1));
}

#[test]
fn a_replaced_claim_needs_a_replacement_somebody_actually_signed() {
    // ⛔⛔ **The old signature took `superseded_by: Option<&str>`** — a bare id, so *this was replaced*
    // was a sentence any caller could say about anybody's claim. It now takes a verified claim, by the
    // same issuer, naming this one.
    let founder = person(7, FOUNDER);
    let stranger = person(8, "did:plc:stranger");
    let scope = Scope::new(vec!["space:alpha"], Vec::<String>::new());
    let old = claim_held(&founder, "role", scope.clone());

    let replacement = |who: &Person, supersedes: Option<&str>| {
        let c = Claim {
            v: AUTHZ_VERSION,
            kind: "role",
            issuer: &who.did,
            subject: READER,
            scope: &scope,
            value: None,
            issued_at: T0 + 1,
            not_before: T0,
            not_after: T0 + HOUR,
            supersedes,
            authority_version: None,
        };
        let sig = sign_claim(who.keypair(), &c);
        verified_claim(&c, &sig, &who.signer(), T0, &[], None).unwrap()
    };

    let newer = replacement(&founder, Some(old.id()));
    let again = |by: Option<&VerifiedClaim>| {
        let c = Claim {
            v: AUTHZ_VERSION,
            kind: "role",
            issuer: &founder.did,
            subject: READER,
            scope: &scope,
            value: None,
            issued_at: T0,
            not_before: T0,
            not_after: T0 + HOUR,
            supersedes: None,
            authority_version: None,
        };
        let sig = sign_claim(founder.keypair(), &c);
        verified_claim(&c, &sig, &founder.signer(), T0, &[], by)
    };
    assert_eq!(
        again(Some(&newer)).unwrap_err(),
        AuthzRefusal::Superseded {
            by: newer.id().to_string()
        }
    );
    // ⛔ A stranger's claim naming this one replaces nothing.
    assert!(again(Some(&replacement(&stranger, Some(old.id())))).is_ok());
    // ⛔ Nor does the issuer's own later claim that does not name it.
    assert!(again(Some(&replacement(&founder, None))).is_ok());
}

#[test]
fn a_retired_key_cannot_make_a_new_statement_and_its_old_ones_still_read() {
    // ⚡⚡ **Two different sentences, and folding them loses either an account's history or its
    // security.** A key the account has rotated away from signed real things while it was in force.
    let mut founder = person(7, FOUNDER);
    let scope = Scope::new(vec!["space:alpha"], Vec::<String>::new());

    // The account rotates: a successor identity, attested by the one being retired.
    let successor = person(77, FOUNDER);
    let fp = successor.engine.fingerprints().identity;
    let rotation = founder
        .engine
        .attest_successor(&fp, AT)
        .expect("the live key attests");
    let rotated = successor
        .engine
        .sign_rotated_identity_record(
            AT,
            None,
            AT,
            rotation,
            EngineDeviceList {
                identity_seq: 2,
                keys: Vec::new(),
                key_version: None,
            },
        )
        .expect("the successor signs its own record");
    founder.line.push(rotated);

    let old_signer = wisy_engine::signer_at_seq(&founder.line, 1).unwrap();
    assert!(!old_signer.is_current());

    let c = Claim {
        v: AUTHZ_VERSION,
        kind: "role",
        issuer: FOUNDER,
        subject: READER,
        scope: &scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let sig = sign_claim(founder.keypair(), &c);

    // ⛔ A new statement under the retired key is refused, and named for what it is.
    assert_eq!(
        verified_claim(&c, &sig, &old_signer, T0, &[], None).unwrap_err(),
        AuthzRefusal::SignerRetired
    );
    // ⇒ and the same bytes still read as history, at the position that signed them.
    let past = historically_signed(&c, &sig, &old_signer).unwrap();
    assert_eq!(past.issuer(), FOUNDER);
    assert_eq!(past.at_seq(), 1);
    // ⚠ History is still not a licence: there is no route from one of these into evidence.
    assert!(
        !code_only(include_str!("artefact.rs"), "//").contains("impl From<&HistoricalStatement>")
    );
}

// ── the verdict ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_policy_from_the_wrong_authority_is_never_this_objects_policy() {
    // ⛔⛔ **The seam this closes.** The verdict used to take a bare `Predicate`, so the audience was
    // whatever the calling code passed. Now it takes a signature, and a signature by the wrong party
    // is refused before any evidence is touched.
    let (a, _, _) = authority();
    let stranger = person(21, "did:plc:stranger");
    let stranger_authority = stranger.founds();

    // ⚠ A policy the stranger signed over *their own* Space is valid — and is not this authority's.
    let theirs = policy_of(
        stranger.keypair(),
        "did:plc:stranger",
        stranger_authority.scope_path(),
        &Predicate::Anyone,
    );
    // ⛔⛔ The stranger's own proved signer, handed in with the stranger's own policy, and *this*
    //    authority: still refused. The binding is to the authority's account, not to whoever signed.
    assert_eq!(
        HistoricallyVerifiedPolicy::of(&a, &stranger.signer(), &theirs).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
    // ⚡ The control: bound to the authority that did sign it, the same policy is accepted.
    assert!(
        HistoricallyVerifiedPolicy::of(&stranger_authority, &stranger.signer(), &theirs).is_ok()
    );
}

#[test]
fn an_authority_cannot_write_policy_for_a_resource_it_does_not_govern() {
    let (a, founder, _) = authority();
    let signer = founder.keypair();
    let elsewhere = vec!["space".to_string(), "some-other-space".to_string()];
    let stray = policy_of(signer, FOUNDER, &elsewhere, &Predicate::Anyone);
    assert_eq!(
        HistoricallyVerifiedPolicy::of(&a, &founder.signer(), &stray).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );
}

#[test]
fn a_policy_signed_for_one_branch_does_not_answer_about_another() {
    // ⚠⚠ A second, separate check from the issuer one, and dropping it is silent: a policy signed for
    // one section would otherwise decide a sibling section it never mentioned.
    let (a, founder, space) = authority();
    let signer = founder.keypair();
    let mut section = space.clone();
    section.push("section:x".to_string());
    let for_section = policy_of(signer, FOUNDER, &section, &Predicate::Anyone);
    let bound = bind(&a, &for_section).unwrap();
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
fn an_unproved_kind_leaves_the_door_undecided_and_a_proved_one_shuts_it() {
    let (a, founder, space) = authority();
    let signer = founder.keypair();
    let predicate = Predicate::Claim {
        kind: Primitive::Entitlement.claim_kind().into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let bound = bind(&a, &policy_of(signer, FOUNDER, &space, &predicate)).unwrap();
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
    // ⇒ **And a proved-empty view is a definitive `NotAdmitted`**, which it was not two rounds ago.
    //    The difference is what earns it: not a caller's word about a kind, but an enumeration
    //    recomputed against a head the issuer signed, keyed on `(issuer, kind, domain)` ([[Q36]]). ⓘ An
    //    index that answered `[]` still reaches the line above, because `[]` is not a commitment.
    assert_eq!(
        ask(&evidence(vec![], vec!["entitlement"])),
        Verdict::NotAdmitted
    );
    assert_eq!(
        ask(&evidence(
            vec![claim_held(
                &founder,
                "entitlement",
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
    let (a, founder, space) = authority();
    let signer = founder.keypair();
    let mut section = space.clone();
    section.push("section:x".to_string());

    let parent = bind(
        &a,
        &policy_of(
            signer,
            FOUNDER,
            &space,
            &Predicate::Account("did:plc:someone-else".into()),
        ),
    )
    .unwrap();
    let child = bind(
        &a,
        &policy_of(signer, FOUNDER, &section, &Predicate::Anyone),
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
    // ⇒ and inside the conjunction it is a definitive `NotAdmitted`: the parent names an **account**,
    //   which needs no survey at all — the subject was given rather than fetched.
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
    let (a, founder, space) = authority();
    let signer = founder.keypair();
    let mut one = space.clone();
    one.push("section:x".to_string());
    let mut other = space.clone();
    other.push("section:y".to_string());

    let parent = bind(&a, &policy_of(signer, FOUNDER, &one, &Predicate::Anyone)).unwrap();
    let child = bind(&a, &policy_of(signer, FOUNDER, &other, &Predicate::Anyone)).unwrap();
    assert_eq!(
        inherit(&EffectiveAudience::from(&parent), &child).unwrap_err(),
        AuthzRefusal::ScopeNotNarrowed
    );
}

#[test]
fn inheritance_can_be_nested_and_still_only_narrows() {
    let (a, founder, space) = authority();
    let signer = founder.keypair();
    let mut section = space.clone();
    section.push("section:x".to_string());
    let mut topic = section.clone();
    topic.push("topic:t".to_string());

    let head = |resource: &[String], p: &Predicate| {
        bind(&a, &policy_of(signer, FOUNDER, resource, p)).unwrap()
    };
    let space_policy = head(
        &space,
        &Predicate::Claim {
            kind: "membership".into(),
            issuer: FOUNDER.into(),
            scope: Scope::new(space.clone(), Vec::<String>::new()),
        },
    );
    let section_policy = head(&section, &Predicate::Anyone);
    let topic_policy = head(&topic, &Predicate::Anyone);

    // ⓘ Nesting accumulates: each call takes the already-narrowed audience as its parent, so every
    // level above stays in the conjunction rather than being dropped.
    let two = inherit(&EffectiveAudience::from(&space_policy), &section_policy).unwrap();
    let three = inherit(&two, &topic_policy).unwrap();

    let ev_no = evidence(vec![], vec!["membership"]);
    let ev_yes = evidence(
        vec![claim_held(
            &founder,
            "membership",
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
    assert_eq!(topic_policy.resource(), topic.as_slice());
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
