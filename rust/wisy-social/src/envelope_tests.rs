//! Attacks on the sealed envelope and the device wrap, written as attacks.
//!
//! ⚡⚡ **Every one of them was run against the build before the binding existed, and every one of them
//! worked.** There was no envelope on `7687269` — a product wanting a private object had a content key,
//! a device wrap and nothing at all binding the two to a place, a revision or an audience. So the *old
//! answer* recorded beside each attack below is not a verdict this code once gave; it is the verdict
//! **the absence of this code gave**, which for a transplant, a substitution, a replay and a
//! cross-device open is the same word every time: **it opened.**
//!
//! ⓘ The attacks a `wisy-social` consumer cannot even express — a hand-built recipient token, a
//! hand-assembled sealed object — live in `tests/ui/` as compile failures. An attack that will not
//! compile is the strongest verdict available.
//!
//! ## ⚡⚡ What Q40 changed about the *shape* of an attack here
//!
//! Half of these used to be written as *present the ciphertext under other metadata*, because the
//! metadata was a struct a caller assembled and published. It is not any more: the coordinates are a
//! **sealed private header**, so there is no metadata argument to substitute. ⇒ the attacks are now
//! written the way a relay would actually have to mount them — by **recombining published bytes**,
//! which [`SealedEnvelope`]'s public fields let a test do exactly as a relay could.
//!
//! ⛔⛔ **And the attacks the ruling adds are about what a relay learns without opening anything**:
//! whether two envelopes of one audience share a value, whether a device can be followed across the
//! objects it receives, and whether the published bytes name a reporter or a target.
//!
//! ## ⛔⛔ Why this file is **in the crate** and not in `tests/`
//!
//! It was an integration test until [`crate::audience_snapshot`] began requiring a
//! [`crate::ClaimFamily`], whose only producer is crate-internal until [[Q34]] names a record layout.
//! ⇒ no consumer can derive a generation, so no consumer can seal — which is the point of that change,
//! and it means the suite has to sit on this side of the boundary to exercise the mechanism at all.
//! ⓘ The fixtures are the very same file the other integration tests use, included by path rather than
//! copied: a second copy would drift, and these tests would then be measuring a different Space.
//!
//! ⚠⚠ **A suite made only of refusals proves nothing**, which is why the last test here is the honest
//! path: authority → current audience → admitted subject → active device → sealed object → opened
//! object.

use wisy_protocol::attachment::{
    open_attachment, open_chunk, open_manifest, published_chunk_bytes, AttachmentDescriptor,
    AttachmentRefusal, PrivateManifest,
};
use wisy_protocol::authz::{AuthzRefusal, CoverageDomain, Predicate, Scope};
use wisy_protocol::device::DeviceKeyPair;
use wisy_protocol::envelope::{
    delivery_tag, private_header_bytes, routing_aad, unwrap_content_key, ContentKey,
    EnvelopeBinding, EnvelopePurpose, EnvelopeRefusal, EnvelopeSuite, PayloadRepresentation,
    SealedEnvelope, SealedPayload, TargetRef, WrapBinding, WrappedContentKey, ENVELOPE_VERSION,
};

use crate::{
    audience_snapshot, begin_evidence, begin_object, content_key_for_device,
    current_audience_policy, distribution, envelope_standing, open_envelope, open_object,
    published_bytes, recipient_standing, seal_evidence, seal_object, verified_devices,
    verified_family_head, wrap_for_recipient, AdmittedRecipient, AudienceQuestion,
    AudienceSnapshot, ClaimFamily, Distribution, EffectiveAudience, EnvelopeStanding, Evidence,
    EvidenceRef, ObjectDraft, ObjectRef, Primitive, RecipientRefusal, RecipientStanding,
    SealedObject, VerifiedAuthority, VerifiedDevices, VerifiedFamilyHead,
};

use wisy_engine::EngineCollectionHead;

#[path = "../tests/fixtures.rs"]
mod fixtures;
use fixtures::{claim_of, head_of, person, policy_at, Person, FOUNDER, T0};

const BOB: &str = "did:plc:bob";
const CAROL: &str = "did:plc:carol";
/// A second, unrelated account whose word one of the audiences below also reads.
///
/// ⚡⚡ **The whole of §A in one constant.** A policy leaf names *whose* claims count, and the settled
/// product reads leaves whose issuer is not the Space's founder at all — a payments account, a
/// moderation service. Keying a family on its claim kind made this account's `membership` and the
/// founder's the same lookup.
const ISSUER: &str = "did:plc:issuer";
/// The claim kind the stage's audience admits on. ⚡ The membership family's kind must be **this**,
/// because a generation follows the heads the audience's own policy reads — see
/// [`crate::audience_snapshot`].
const MEMBERSHIP: &str = "membership";
/// The second family the multi-family stage reads — the shape the settled product is built on.
const SUPPORTER: &str = "supporter";

/// One Space, one audience, two members with real devices — assembled only through public producers.
struct Stage {
    founder: Person,
    bob: Person,
    authority: VerifiedAuthority,
    space: Vec<String>,
    audience: EffectiveAudience,
    generation: AudienceSnapshot,
    bob_pairs: Vec<DeviceKeyPair>,
    bob_devices: VerifiedDevices,
    carol_pairs: Vec<DeviceKeyPair>,
    carol_devices: VerifiedDevices,
}

/// A collection of this Space, by name.
fn under(space: &[String], leaf: &str) -> Vec<String> {
    let mut c = space.to_vec();
    c.push(leaf.to_string());
    c
}

/// The membership collection whose head revision is one mark of the audience generation.
fn members(space: &[String]) -> Vec<String> {
    under(space, "members")
}

/// The family that files this audience's membership — **the founder's**.
///
/// ⛔ Crate-internal, because [`ClaimFamily::declared`] is — see [`crate::audience_snapshot`] for
/// why that is the honest state of [[Q34]] rather than a gap in this fixture.
fn membership_family(space: &[String], kind: &str) -> ClaimFamily {
    ClaimFamily::declared(
        FOUNDER,
        members(space),
        kind,
        CoverageDomain::WholeCollection,
    )
}

/// A family of the founder's, filed in a named collection of this Space.
fn family_in(space: &[String], leaf: &str, kind: &str) -> ClaimFamily {
    ClaimFamily::declared(
        FOUNDER,
        under(space, leaf),
        kind,
        CoverageDomain::WholeCollection,
    )
}

/// A family of **somebody else's**, filed in a collection of their own repository.
fn foreign_family(issuer: &str, collection: &[String], kind: &str) -> ClaimFamily {
    ClaimFamily::declared(
        issuer,
        collection.to_vec(),
        kind,
        CoverageDomain::WholeCollection,
    )
}

/// A leaf naming one claim kind of the founder's, over the whole Space.
fn leaf_of(space: &[String], kind: &str) -> Predicate {
    leaf_by(FOUNDER, space, kind)
}

/// A leaf naming one issuer's claim kind, over an exact scope.
fn leaf_by(issuer: &str, scope: &[String], kind: &str) -> Predicate {
    Predicate::Claim {
        kind: kind.into(),
        issuer: issuer.into(),
        scope: Scope::new(scope.to_vec(), Vec::<String>::new()),
    }
}

fn audience_at(
    founder: &Person,
    authority: &VerifiedAuthority,
    space: &[String],
    revision: u64,
    predicate: &Predicate,
) -> EffectiveAudience {
    let signed = policy_at(founder.keypair(), FOUNDER, space, revision, predicate);
    let signers =
        wisy_engine::verified_signers(&founder.line).expect("the founder's line resolves");
    let head =
        current_audience_policy(authority, &signers, &[signed], &[], None).expect("one policy");
    EffectiveAudience::from(&head)
}

/// An Engine-proved head of `who`'s over `collection`, at `revision`, committing to `ids`.
///
/// ⚡ `ids` is a parameter because two heads at **one** revision committing to different sets are two
/// different derived names — which is the contest a mark can never separate, and the reason
/// `head_id` is in the generation at all.
fn head_of_at(
    who: &Person,
    collection: &[String],
    revision: u64,
    ids: &[&str],
) -> EngineCollectionHead {
    // ⓘ A head above the first names its predecessor — that is the rule that makes a gap visible, and
    //   a fixture that skipped it would be testing a shape the verifier refuses.
    let previous = format!("head-{}", revision - 1);
    let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
    head_of(
        who,
        &who.line,
        1,
        collection,
        revision,
        Some(&previous),
        &ids,
    )
}

/// The founder's own head over `collection`, at `revision`.
fn head_at(founder: &Person, collection: &[String], revision: u64) -> EngineCollectionHead {
    head_of_at(founder, collection, revision, &["member-a", "member-b"])
}

/// Prove one head against **the family's own issuer**, which is the boundary §A added.
///
/// ⓘ No rotations in these fixtures, so `carried` is empty — the carriage rule itself is measured
/// where it belongs, in `tests/heads.rs`.
fn proved(who: &Person, family: &ClaimFamily, head: &EngineCollectionHead) -> VerifiedFamilyHead {
    let signers = wisy_engine::verified_signers(&who.line).expect("a published line resolves");
    verified_family_head(family, &signers, head, &[]).expect("this issuer's own head")
}

/// The same, returning the refusal instead.
fn proving(
    who: &Person,
    family: &ClaimFamily,
    head: &EngineCollectionHead,
) -> Result<VerifiedFamilyHead, AuthzRefusal> {
    let signers = wisy_engine::verified_signers(&who.line).expect("a published line resolves");
    verified_family_head(family, &signers, head, &[])
}

fn generation_at(
    founder: &Person,
    space: &[String],
    audience: &EffectiveAudience,
    kind: &str,
    revision: u64,
) -> AudienceSnapshot {
    let head = head_at(founder, &members(space), revision);
    let family = membership_family(space, kind);
    audience_snapshot(audience, &[proved(founder, &family, &head)])
        .expect("this audience's own membership head")
}

fn stage() -> Stage {
    let founder = person(3, FOUNDER);
    let bob = person(4, BOB);
    let carol = person(5, CAROL);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    let predicate = Predicate::Claim {
        kind: MEMBERSHIP.into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let audience = audience_at(&founder, &authority, &space, 1, &predicate);
    let generation = generation_at(&founder, &space, &audience, MEMBERSHIP, 5);

    let (bob_pairs, bob_packages) = bob.devices(2);
    let bob_devices = verified_devices(&bob.signer(), &bob_packages, &[]).expect("bob's own list");
    let (carol_pairs, carol_packages) = carol.devices(1);
    let carol_devices =
        verified_devices(&carol.signer(), &carol_packages, &[]).expect("carol's own list");

    Stage {
        founder,
        bob,
        authority,
        space,
        audience,
        generation,
        bob_pairs,
        bob_devices,
        carol_pairs,
        carol_devices,
    }
}

impl Stage {
    /// Evidence that `who` is a member, signed by the founder and bound to its proved signer.
    fn membership(&self, who: &str) -> Evidence {
        let scope = Scope::new(self.space.clone(), Vec::<String>::new());
        let claim = claim_of(
            self.founder.keypair(),
            &self.founder.signer(),
            MEMBERSHIP,
            FOUNDER,
            who,
            &scope,
        )
        .expect("the founder's own claim");
        Evidence::about(who)
            .with(&claim)
            .expect("a claim about this very subject")
    }

    fn standing(
        &self,
        who: &str,
        devices: &VerifiedDevices,
        generation: &AudienceSnapshot,
    ) -> RecipientStanding {
        let evidence = self.membership(who);
        recipient_standing(
            &AudienceQuestion {
                audience: &self.audience,
                resource: &self.space,
                evidence: &evidence,
                now_ms: T0,
            },
            generation,
            devices,
            T0,
        )
    }

    fn admitted(&self, who: &str, devices: &VerifiedDevices) -> AdmittedRecipient {
        match self.standing(who, devices, &self.generation) {
            RecipientStanding::Admitted(r) => r,
            other => panic!("expected an admitted recipient, got {other:?}"),
        }
    }

    fn object(&self, object_id: &str, revision: u64, body: &[u8]) -> (SealedObject, ContentKey) {
        seal_object(
            &self.authority,
            &self.generation,
            &self.founder.signer(),
            &ObjectRef {
                resource: &self.space,
                object_id,
                revision,
                representation: PayloadRepresentation::Inline,
            },
            body,
        )
        .expect("the authority sealing inside its own Space")
    }
}

/// What a relay can actually do: keep one envelope's published bytes and move a piece of them onto
/// another envelope's.
///
/// ⓘ [`SealedEnvelope`]'s fields are public precisely because they **are** the published bytes — a
/// test that could not assemble this could not measure the attack a host can mount for free.
fn graft(
    onto: &SealedObject,
    header: Option<&SealedPayload>,
    body: Option<&SealedPayload>,
) -> SealedEnvelope {
    let mut out = onto.envelope().clone();
    if let Some(h) = header {
        out.header = h.clone();
    }
    if let Some(b) = body {
        out.payload = b.clone();
    }
    out
}

// ---------------------------------------------------------------------------
// 1 — a ciphertext transplanted onto another object or revision
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it opened.** With no metadata in the AAD a content key opened its ciphertext
/// wherever the ciphertext was put, so a paid article's bytes could be re-published as a free one's and
/// every holder of the free object's key read them.
///
/// ⚡ Written as a relay would mount it since Q40: the coordinates are sealed, so there is no metadata
/// to substitute — what an attacker moves is the **body ciphertext**, onto an envelope whose header a
/// victim can genuinely open.
#[test]
fn a_body_cannot_be_transplanted_onto_another_object_or_revision() {
    let s = stage();
    let (article, _) = s.object("article-1", 3, b"the private body");
    let (decoy, decoy_key) = s.object("article-2", 3, b"a different body");
    let (later, later_key) = s.object("article-1", 4, b"the next revision");

    // The victim opens the decoy's own header — that part is honest — and then the grafted body does
    // not open, because the body is authenticated against the header's exact bytes.
    let moved = open_envelope(
        &graft(&decoy, None, Some(&article.envelope().payload)),
        &decoy_key,
    )
    .expect("the decoy's own header still opens");
    assert_eq!(
        open_object(&moved, &decoy_key),
        Err(RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable))
    );

    // … and the same across two revisions of one object.
    let aged = open_envelope(
        &graft(&later, None, Some(&article.envelope().payload)),
        &later_key,
    )
    .expect("the later revision's own header still opens");
    assert_eq!(
        open_object(&aged, &later_key),
        Err(RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable))
    );

    // ⓘ The positive control: each opens under its own key and its own envelope, so the two refusals
    //   above are the binding and not a broken fixture.
    assert_eq!(
        open_object(&decoy, &decoy_key).unwrap(),
        b"a different body"
    );
    assert_eq!(
        open_object(&later, &later_key).unwrap(),
        b"the next revision"
    );
}

/// ⛔⛔ **Old answer: it opened.** A section's object presented as the Space's, or the Space's as a
/// section's, was one path string nobody hashed.
#[test]
fn a_body_cannot_be_moved_between_a_place_and_the_place_above_it() {
    let s = stage();
    let (inside, _) = s.object("article-1", 1, b"body");
    let mut section = s.space.clone();
    section.push("section:one".to_string());

    let (in_section, section_key) = seal_object(
        &s.authority,
        &s.generation,
        &s.founder.signer(),
        &ObjectRef {
            resource: &section,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"body",
    )
    .unwrap();

    let moved = open_envelope(
        &graft(&in_section, None, Some(&inside.envelope().payload)),
        &section_key,
    )
    .expect("the section object's own header still opens");
    assert_eq!(
        open_object(&moved, &section_key),
        Err(RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable))
    );
    assert_eq!(moved.header().resource(), section.as_slice());
}

/// ⛔⛔ **A sealed private header cannot be moved to another envelope**, because its own AAD names the
/// locator it was sealed under and that locator is drawn per envelope.
#[test]
fn a_private_header_cannot_be_moved_to_another_envelope() {
    let s = stage();
    let (one, key) = s.object("article-1", 1, b"body");
    let (two, _) = s.object("article-2", 1, b"body");
    assert_eq!(
        open_envelope(&graft(&two, Some(&one.envelope().header), None), &key)
            .expect_err("a header belongs to one envelope"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );
}

// ---------------------------------------------------------------------------
// 2 — substituting the audience policy revision
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it opened, and worse — nothing even noticed.** Without the audience in the AAD an
/// object sealed for *members* was indistinguishable from one sealed for *anyone*, so presenting it
/// under the permissive policy's metadata handed it to everybody that policy admits.
#[test]
fn an_audience_policy_revision_cannot_be_substituted() {
    let s = stage();
    let (object, key) = s.object("article-1", 1, b"members only");

    // The same authority's *other* policy — revision 2, on a different claim kind entirely.
    let open_to_all = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        2,
        &Predicate::Claim {
            kind: "subscriber".into(),
            issuer: FOUNDER.into(),
            scope: Scope::new(s.space.clone(), Vec::<String>::new()),
        },
    );
    let permissive = generation_at(&s.founder, &s.space, &open_to_all, "subscriber", 5);
    let (as_public, public_key) = seal_object(
        &s.authority,
        &permissive,
        &s.founder.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"members only",
    )
    .unwrap();

    assert_ne!(permissive.audience_id(), s.generation.audience_id());
    let moved = open_envelope(
        &graft(&as_public, None, Some(&object.envelope().payload)),
        &public_key,
    )
    .expect("the permissive object's own header opens");
    assert_eq!(
        open_object(&moved, &public_key),
        Err(RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable))
    );
    // ⇒ and a reader that has opened can say *which* of the two it is looking at rather than only
    //   that something failed.
    assert_eq!(
        envelope_standing(&object, &permissive),
        EnvelopeStanding::NotThisAudience
    );
    let _ = key;
}

/// ⚡⚡ A membership change moves the head, the head **is** the generation, and the generation is in the
/// private header — so a key from before a removal cannot open what was sealed after it.
#[test]
fn a_re_keyed_audience_leaves_the_old_key_behind() {
    let s = stage();
    let (before, key) = s.object("article-1", 1, b"body");
    let regenerated = generation_at(&s.founder, &s.space, &s.audience, MEMBERSHIP, 6);
    let (after, after_key) = seal_object(
        &s.authority,
        &regenerated,
        &s.founder.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"body",
    )
    .unwrap();

    assert_eq!(
        open_envelope(&after.envelope().clone(), &key)
            .expect_err("the old key opens nothing of the new generation"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );
    assert_eq!(
        envelope_standing(&before, &regenerated),
        EnvelopeStanding::Superseded {
            by_generation: regenerated.generation().to_string()
        }
    );
    // ⚠⚠ And the honest half of the same sentence: the **old** ciphertext still opens under the old
    //   key. Forward secrecy is a property of what the next generation is wrapped to, never of what an
    //   already-published ciphertext stops being — and a surface that claimed otherwise would be
    //   lying.
    assert_eq!(open_object(&before, &key).unwrap(), b"body");
    assert_eq!(open_object(&after, &after_key).unwrap(), b"body");
}

// ---------------------------------------------------------------------------
// 2b — a generation taken from a collection that is not the audience's membership
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it was accepted, and its revision became the generation.** Measured on `620e700`:
/// the producer checked only that the head's collection was **inside** what the audience governs,
/// which every collection of the Space is.
///
/// ⇒ an attacker who is merely the issuer — or anybody serving the issuer's own records — could choose
/// *which* signed head answered *how many times has this audience been re-keyed*. Picking a stale
/// articles head pins the generation, so a re-key that should have left a removed member behind
/// re-seals under the number they still hold; picking a further-along one skips generations nobody
/// minted. Both are signed, and neither is about membership.
///
/// ⛔⛔ **And a second answer was still wrong on `77e9d1a`, which this now closes.** The kind was
/// compared against `Primitive::Audience.claim_kind()` — a token *this crate* picked, unrelated to the
/// kind the Space's own signed policy admits on. A Space whose audience reads a `membership` claim
/// could therefore have its generation moved by a collection of `audience`-kind claims: two different
/// sets, so **adding or removing a member would not move the head at all**, and a removed member's
/// key would never be rotated away from. ⇒ the kind now comes from the audience's own expression.
#[test]
fn a_generation_cannot_be_taken_from_an_unrelated_governed_collection() {
    let s = stage();
    let mut articles = s.space.clone();
    articles.push("articles".to_string());

    // A perfectly genuine head, signed by the founder, over a collection the authority governs.
    let unrelated = head_at(&s.founder, &articles, 9);
    let membership = membership_family(&s.space, MEMBERSHIP);
    assert_eq!(
        proving(&s.founder, &membership, &unrelated)
            .expect_err("an articles head is not a membership head"),
        AuthzRefusal::ScopeNotNarrowed
    );

    // ⛔ And the family cannot be bent to fit it either: a family of another kind is not a kind this
    //   audience's own policy admits on, however well its collection lines up.
    let wrong_kind = ClaimFamily::declared(
        FOUNDER,
        articles.clone(),
        Primitive::Classification.claim_kind(),
        CoverageDomain::WholeCollection,
    );
    assert_eq!(
        audience_snapshot(&s.audience, &[proved(&s.founder, &wrong_kind, &unrelated)])
            .expect_err("a classification family does not file this audience's membership"),
        AuthzRefusal::MissingEvidence(
            "a family of an issuer and claim kind this audience's own policy admits on"
        )
    );

    // ⛔⛔ **The one `77e9d1a` accepted**: a family of the crate's own `audience` token, over the very
    //   collection the honest family names, with a genuine head. The Space admits on `membership`, so
    //   this head is not the head membership moves.
    let honest = head_at(&s.founder, &members(&s.space), 5);
    let engine_token = membership_family(&s.space, Primitive::Audience.claim_kind());
    assert_eq!(
        audience_snapshot(&s.audience, &[proved(&s.founder, &engine_token, &honest)])
            .expect_err("the engine's own token is not this Space's kind"),
        AuthzRefusal::MissingEvidence(
            "a family of an issuer and claim kind this audience's own policy admits on"
        )
    );

    // ⛔ Nor a family that enumerates only a slice of the collection: a generation is over the whole
    //   membership or it is a number about part of it. ⓘ Refused one layer earlier now, by the family
    //   verifier, so no path reaches a snapshot with a partial survey in it.
    let slice = ClaimFamily::declared(
        FOUNDER,
        members(&s.space),
        MEMBERSHIP,
        CoverageDomain::Within(Scope::new(s.space.clone(), Vec::<String>::new())),
    );
    assert_eq!(
        proving(&s.founder, &slice, &honest).expect_err("a partial survey is not a generation"),
        AuthzRefusal::ScopeNotNarrowed
    );

    // ⓘ The positive control: the audience's own membership family, over its own head, resolves.
    let good = audience_snapshot(&s.audience, &[proved(&s.founder, &membership, &honest)])
        .expect("the audience's own membership head");
    assert_eq!(good.revisions(), vec![5]);
    assert_eq!(good.family_count(), 1);
}

/// ⛔⛔ **Two issuers writing the same word are two families, and the second one used to vanish.**
///
/// ⚡⚡ This is §A's first seam. A leaf was keyed on its **claim kind**, so a policy reading the
/// founder's `membership` *and* a partner account's `membership` produced **one** entry: whichever
/// head happened to be offered first decided the generation, and the other issuer's collection could
/// move without re-keying anybody. ⇒ the identity is `(issuer, kind, scope)` and both are in.
#[test]
fn two_issuers_of_one_kind_are_two_families() {
    let s = stage();
    let partner = person(9, ISSUER);
    let partner_collection = vec![ISSUER.to_string(), "members".to_string()];
    let both = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        6,
        &Predicate::AllOf(vec![
            leaf_of(&s.space, MEMBERSHIP),
            leaf_by(ISSUER, &s.space, MEMBERSHIP),
        ]),
    );
    let ours = membership_family(&s.space, MEMBERSHIP);
    let theirs = foreign_family(ISSUER, &partner_collection, MEMBERSHIP);
    let m5 = head_at(&s.founder, &members(&s.space), 5);
    let p = |r| head_of_at(&partner, &partner_collection, r, &["member-a"]);
    let (p2, p3) = (p(2), p(3));

    // ⚡⚡ **The external issuer's own Engine-proved head works** — the positive control §A needs, and
    //     the thing the Space-authority verifier could never have accepted.
    let snap = |theirs_head: &EngineCollectionHead| {
        audience_snapshot(
            &both,
            &[
                proved(&s.founder, &ours, &m5),
                proved(&partner, &theirs, theirs_head),
            ],
        )
    };
    let base = snap(&p2).expect("two issuers, two proved heads");
    assert_eq!(base.family_count(), 2);
    // ⛔⛔ Ours untouched, theirs moved — a new generation. Under the old key this was silent.
    assert_ne!(base.generation(), snap(&p3).unwrap().generation());
    // ⓘ Order is still the caller's accident.
    assert_eq!(
        base.generation(),
        audience_snapshot(
            &both,
            &[
                proved(&partner, &theirs, &p2),
                proved(&s.founder, &ours, &m5),
            ]
        )
        .unwrap()
        .generation()
    );
    // ⛔⛔ And **one issuer's head cannot answer the other's leaf.** The family names the founder and
    //     the head is the partner's, so it never becomes evidence at all.
    assert_eq!(
        proving(&partner, &ours, &p2).expect_err("that is not the founder's collection"),
        AuthzRefusal::WrongIssuer
    );
    // ⛔ Nor can the founder cover the partner's leaf by declaring a family in their name: the head
    //   offered beside it is the founder's, and the Engine proved whose repository it is over.
    assert_eq!(
        proving(&s.founder, &theirs, &m5).expect_err("that is not the partner's collection"),
        AuthzRefusal::WrongIssuer
    );
    // ⛔ Covering only our own half is refused — the caller cannot drop the issuer it would rather
    //   not follow.
    assert_eq!(
        audience_snapshot(&both, &[proved(&s.founder, &ours, &m5)])
            .expect_err("one issuer is not the set"),
        AuthzRefusal::MissingEvidence(
            "a verified head for every claim family this audience's policy admits on"
        )
    );
}

/// ⛔⛔ **A head signed by a retired key needs the issuer's own carriage, and it is the issuer's line
/// that is walked — not the Space's.**
///
/// ⚡ [[Q39]]'s rule, re-used rather than re-stated. The point of the test is *whose* line: an
/// external issuer rotates its key on its own schedule, and asking the Space's authority whether that
/// rotation carried anything is asking the wrong account.
#[test]
fn a_retired_issuers_head_needs_that_issuers_own_carriage() {
    let partner = person(9, ISSUER);
    let collection = vec![ISSUER.to_string(), "members".to_string()];
    // The account rotates, and the head is one its **retired** position signed — read back against
    // the whole line, which is what makes `signer_is_current` false.
    let rotated = fixtures::rotate(&partner, 10);
    let head = head_of(
        &partner,
        &rotated.line,
        1,
        &collection,
        4,
        Some("head-3"),
        &["member-a".to_string()],
    );
    let family = foreign_family(ISSUER, &collection, MEMBERSHIP);
    let signers = wisy_engine::verified_signers(&rotated.line).expect("the whole line resolves");

    // ⛔⛔ Nothing carried it forward, so the authority stopped at the rotation.
    assert_eq!(
        verified_family_head(&family, &signers, &head, &[])
            .expect_err("a retired key's head with no carriage"),
        AuthzRefusal::RecoveryRequired
    );

    // ⓘ The positive control: a real dual-signed checkpoint carrying this very head, and it resolves.
    let checkpoint = fixtures::checkpoint(
        &partner,
        &rotated,
        &[wisy_protocol::authz::AcceptedHead {
            collection: collection.clone(),
            head_id: head.id().to_string(),
            revision: head.revision(),
        }],
    );
    let carried = crate::carried_forward(&checkpoint, &head, &["member-a".to_string()])
        .expect("the checkpoint names this head");
    let proof = verified_family_head(&family, &signers, &head, &[carried])
        .expect("carried forward, hop by hop");
    assert_eq!(proof.revision(), 4);
    assert_eq!(proof.head_id(), head.id());
}

/// ⛔⛔ **One issuer, one kind, two scopes are two entries — narrowing the scope re-keys.**
///
/// ⚡ A leaf says *a `membership` claim by this issuer covering **this** scope*. `membership` over the
/// whole Space and `membership` over one section admit different people, so an expression reading both
/// reads two admissions. A generation keyed on the kind folded them into one and could not tell the
/// two policies apart.
#[test]
fn one_kind_at_two_scopes_is_two_entries() {
    let s = stage();
    let section = under(&s.space, "wing");
    let wide = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        6,
        &Predicate::AllOf(vec![
            leaf_of(&s.space, MEMBERSHIP),
            leaf_by(FOUNDER, &section, MEMBERSHIP),
        ]),
    );
    let membership = membership_family(&s.space, MEMBERSHIP);
    let m5 = head_at(&s.founder, &members(&s.space), 5);
    let two = audience_snapshot(&wide, &[proved(&s.founder, &membership, &m5)])
        .expect("one family answers both leaves");
    // ⛔⛔ **Two entries over one family.** The evidence is a record layout and there is one of those;
    //     the *admissions* are two, and both are inside the commitment.
    assert_eq!(two.family_count(), 2);
    assert_eq!(two.revisions(), vec![5, 5]);

    // ⇒ and the same issuer, kind and head at only the wider scope is a **different** generation.
    let only_wide = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        6,
        &Predicate::AllOf(vec![leaf_of(&s.space, MEMBERSHIP)]),
    );
    let one = audience_snapshot(&only_wide, &[proved(&s.founder, &membership, &m5)])
        .expect("the wider leaf alone");
    assert_eq!(one.family_count(), 1);
    assert_ne!(one.generation(), two.generation());

    // ⓘ The control: the *same* leaf written twice is one statement written twice.
    let twice = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        6,
        &Predicate::AllOf(vec![
            leaf_of(&s.space, MEMBERSHIP),
            leaf_of(&s.space, MEMBERSHIP),
        ]),
    );
    assert_eq!(
        audience_snapshot(&twice, &[proved(&s.founder, &membership, &m5)])
            .unwrap()
            .family_count(),
        1
    );
}

/// ⛔⛔ **Two different heads at one revision are a contest, and a mark could never have said so.**
///
/// ⚡⚡ The generation used to be made of revisions. Two rival heads both at revision 5 — two signed
/// statements committing to different sets — produced the same mark, so a snapshot could be built
/// over either and neither reader could tell. ⇒ the head's **derived name** is in the commitment, and
/// a rival is refused before that.
#[test]
fn two_heads_at_one_revision_are_a_contest_not_a_duplicate() {
    let s = stage();
    let membership = membership_family(&s.space, MEMBERSHIP);
    let mine = head_of_at(&s.founder, &members(&s.space), 5, &["member-a", "member-b"]);
    let rival = head_of_at(&s.founder, &members(&s.space), 5, &["member-a", "member-c"]);
    assert_ne!(mine.id(), rival.id());
    assert_eq!(mine.revision(), rival.revision());

    let pair = |a: &EngineCollectionHead, b: &EngineCollectionHead| {
        audience_snapshot(
            &s.audience,
            &[
                proved(&s.founder, &membership, a),
                proved(&s.founder, &membership, b),
            ],
        )
    };
    for (a, b) in [(&mine, &rival), (&rival, &mine)] {
        assert_eq!(
            pair(a, b).expect_err("one revision, two signed sets — nothing here picks"),
            AuthzRefusal::AmbiguousAuthority
        );
    }
    // ⓘ The control: the same head twice is one record served twice, and is ordinary.
    assert!(pair(&mine, &mine).is_ok());

    // ⛔⛔ And a snapshot over the rival is a **different generation** even though every mark matches,
    //     which is exactly what a commitment of revisions could not express.
    let a = audience_snapshot(&s.audience, &[proved(&s.founder, &membership, &mine)]).unwrap();
    let b = audience_snapshot(&s.audience, &[proved(&s.founder, &membership, &rival)]).unwrap();
    assert_eq!(a.revisions(), b.revisions());
    assert_ne!(a.marks(), b.marks());
    assert_ne!(a.generation(), b.generation());
}

/// ⛔⛔ **Every family the audience's own expression reads must be covered, and a caller cannot
/// choose which one to leave out.**
///
/// ⚡⚡ This is the seam the read-back of `8f2da8e` found. The producer took **one** family and
/// refused an audience that read two kinds as `AmbiguousAuthority` — a safe refusal, and the settled
/// product is built entirely out of audiences like that: membership **and** supporter, a role, a
/// label. So *safe* meant *unbuildable*, and every real audience was outside the mechanism.
///
/// ⛔ The failure the multi-family model actually prevents is below: a supporter head that moves while
/// membership stands still **must** rename the generation, or a lapsed supporter keeps receiving keys.
#[test]
fn every_family_the_policy_reads_is_in_the_generation() {
    let s = stage();
    let both = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        6,
        &Predicate::AllOf(vec![
            leaf_of(&s.space, MEMBERSHIP),
            leaf_of(&s.space, SUPPORTER),
        ]),
    );
    let membership = membership_family(&s.space, MEMBERSHIP);
    let supporters = family_in(&s.space, "supporters", SUPPORTER);
    let m5 = head_at(&s.founder, &members(&s.space), 5);
    let m6 = head_at(&s.founder, &members(&s.space), 6);
    let sup = |r| head_at(&s.founder, &under(&s.space, "supporters"), r);
    let (s3, s4) = (sup(3), sup(4));

    let snap = |m: &EngineCollectionHead, p: &EngineCollectionHead| {
        audience_snapshot(
            &both,
            &[
                proved(&s.founder, &membership, m),
                proved(&s.founder, &supporters, p),
            ],
        )
    };
    let base = snap(&m5, &s3).expect("both heads offered");
    assert_eq!(base.family_count(), 2);

    // ⛔⛔ **The whole point.** Membership is untouched and the supporter head moved — and the
    //     generation is a different generation, so the next object draws a new key.
    assert_ne!(base.generation(), snap(&m5, &s4).unwrap().generation());
    // ⇒ and the other way round, which the one-family model did get right.
    assert_ne!(base.generation(), snap(&m6, &s3).unwrap().generation());
    // ⓘ The control: the same two heads name the same generation, whichever order they arrive in.
    assert_eq!(
        base.generation(),
        audience_snapshot(
            &both,
            &[
                proved(&s.founder, &supporters, &s3),
                proved(&s.founder, &membership, &m5),
            ]
        )
        .unwrap()
        .generation()
    );

    // ⛔⛔ **Leaving one out is refused**, in both directions — a caller cannot pick the family whose
    //     movement it would rather not follow.
    for offered in [
        vec![proved(&s.founder, &membership, &m5)],
        vec![proved(&s.founder, &supporters, &s3)],
        vec![],
    ] {
        assert_eq!(
            audience_snapshot(&both, &offered).expect_err("one family is not the set"),
            AuthzRefusal::MissingEvidence(
                "a verified head for every claim family this audience's policy admits on"
            )
        );
    }

    // ⛔ And an unrelated family cannot be padded in beside the real ones.
    let stranger = family_in(&s.space, "articles", "classification");
    let art = head_at(&s.founder, &under(&s.space, "articles"), 2);
    assert_eq!(
        audience_snapshot(
            &both,
            &[
                proved(&s.founder, &membership, &m5),
                proved(&s.founder, &supporters, &s3),
                proved(&s.founder, &stranger, &art),
            ]
        )
        .expect_err("this audience's policy does not read a classification family"),
        AuthzRefusal::MissingEvidence(
            "a family of an issuer and claim kind this audience's own policy admits on"
        )
    );
}

/// ⛔⛔ **An `AnyOf` binds every branch too**, because a change in *any* of them can change who is
/// admitted — and a role or a label is a family exactly like a membership.
#[test]
fn an_any_of_audience_follows_every_branch_it_could_admit_through() {
    let s = stage();
    let either = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        7,
        &Predicate::AnyOf(vec![
            leaf_of(&s.space, MEMBERSHIP),
            Predicate::AllOf(vec![leaf_of(&s.space, "role"), leaf_of(&s.space, "label")]),
        ]),
    );
    let membership = membership_family(&s.space, MEMBERSHIP);
    let roles = family_in(&s.space, "roles", "role");
    let labels = family_in(&s.space, "labels", "label");
    let m = head_at(&s.founder, &members(&s.space), 5);
    let r = head_at(&s.founder, &under(&s.space, "roles"), 2);
    let l = |rev| head_at(&s.founder, &under(&s.space, "labels"), rev);

    let snap = |labels_head: &EngineCollectionHead| {
        audience_snapshot(
            &either,
            &[
                proved(&s.founder, &membership, &m),
                proved(&s.founder, &roles, &r),
                proved(&s.founder, &labels, labels_head),
            ],
        )
    };
    let l2 = l(2);
    let base = snap(&l2).expect("all three branches covered");
    assert_eq!(base.family_count(), 3);
    // ⛔⛔ Membership untouched, the role untouched — and a label moved. It is a new generation.
    let l3 = l(3);
    assert_ne!(base.generation(), snap(&l3).unwrap().generation());
}

/// ⛔⛔ **Two heads for one family are a contest, and listing order settles nothing.**
#[test]
fn two_rival_heads_for_one_family_pick_no_winner() {
    let s = stage();
    let membership = membership_family(&s.space, MEMBERSHIP);
    let five = head_at(&s.founder, &members(&s.space), 5);
    let six = head_at(&s.founder, &members(&s.space), 6);
    let pair = |a, b| {
        audience_snapshot(
            &s.audience,
            &[
                proved(&s.founder, &membership, a),
                proved(&s.founder, &membership, b),
            ],
        )
    };
    for (a, b) in [(&five, &six), (&six, &five)] {
        assert_eq!(
            pair(a, b).expect_err("nothing here picks between two heads"),
            AuthzRefusal::AmbiguousAuthority
        );
    }
    // ⓘ The control: the same head offered twice is one record served twice, and is ordinary.
    assert!(pair(&five, &five).is_ok());
}

/// ⛔⛔ **`Account` re-keys on its policy and never on a collection, and `Anyone` has no recipient set
/// at all.** Neither gets a family invented for it.
#[test]
fn a_named_account_needs_no_family_and_anyone_has_no_recipient_set() {
    let s = stage();
    // ⛔⛔ An audience anybody satisfies is not a recipient set, and enumerating everybody is not
    //     available. It is said outright rather than answered with an empty list.
    let anyone = audience_at(&s.founder, &s.authority, &s.space, 3, &Predicate::Anyone);
    assert_eq!(
        audience_snapshot(&anyone, &[]).expect_err("there is nobody in particular to seal to"),
        AuthzRefusal::PublicAudience
    );
    // ⇒ and it does not matter what is offered beside it.
    let membership = membership_family(&s.space, MEMBERSHIP);
    let head = head_at(&s.founder, &members(&s.space), 5);
    assert_eq!(
        audience_snapshot(&anyone, &[proved(&s.founder, &membership, &head)])
            .expect_err("a family does not narrow an audience that admits anybody"),
        AuthzRefusal::PublicAudience
    );
    // ⛔ An `Anyone` inside an `AnyOf` still admits anybody — the branch is what makes it public.
    let any_branch = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        8,
        &Predicate::AnyOf(vec![leaf_of(&s.space, MEMBERSHIP), Predicate::Anyone]),
    );
    assert_eq!(
        audience_snapshot(&any_branch, &[proved(&s.founder, &membership, &head)])
            .expect_err("one open branch opens the whole audience"),
        AuthzRefusal::PublicAudience
    );

    // ⚡⚡ `Account` is a **policy-bound** generation: no collection is invented for it, and it is not
    //    refused either. Its recipient set is written in the policy, so it moves when the policy does.
    let named = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        4,
        &Predicate::Account(BOB.into()),
    );
    let bound = audience_snapshot(&named, &[]).expect("a named account needs no family");
    assert_eq!(bound.family_count(), 0);
    assert!(bound.marks().is_empty());
    assert!(!bound.generation().is_empty());
    // ⇒ and the same account at a later policy revision is a different generation.
    let later = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        5,
        &Predicate::Account(BOB.into()),
    );
    assert_ne!(
        bound.generation(),
        audience_snapshot(&later, &[]).unwrap().generation()
    );
    // ⛔ And a family cannot be pushed into it to change the answer.
    assert_eq!(
        audience_snapshot(&named, &[proved(&s.founder, &membership, &head)])
            .expect_err("this audience's policy reads no claim family"),
        AuthzRefusal::MissingEvidence(
            "a family of an issuer and claim kind this audience's own policy admits on"
        )
    );

    // ⓘ The control: `AllOf([Anyone, membership])` is just `membership`, so the vacuous conjunct
    //   neither opens the audience nor asks for a family of its own.
    let vacuous = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        9,
        &Predicate::AllOf(vec![Predicate::Anyone, leaf_of(&s.space, MEMBERSHIP)]),
    );
    assert!(audience_snapshot(&vacuous, &[proved(&s.founder, &membership, &head)]).is_ok());
}

/// ⛔⛔ **A generation that cannot be ordered is said to be unorderable, never called superseded.**
///
/// ⚡ With one membership head *different* meant *older*. With several it does not: two snapshots can
/// each be ahead on a different family, and a reader whose own heads are behind is looking at an
/// envelope from the future. Guessing either way would be this layer inventing an order the evidence
/// does not carry.
#[test]
fn two_generations_that_cannot_be_ordered_are_not_called_superseded() {
    let s = stage();
    let both = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        6,
        &Predicate::AllOf(vec![
            leaf_of(&s.space, MEMBERSHIP),
            leaf_of(&s.space, SUPPORTER),
        ]),
    );
    let membership = membership_family(&s.space, MEMBERSHIP);
    let supporters = family_in(&s.space, "supporters", SUPPORTER);
    let mh = |r| head_at(&s.founder, &members(&s.space), r);
    let sh = |r| head_at(&s.founder, &under(&s.space, "supporters"), r);
    let snap = |m: &EngineCollectionHead, p: &EngineCollectionHead| {
        audience_snapshot(
            &both,
            &[
                proved(&s.founder, &membership, m),
                proved(&s.founder, &supporters, p),
            ],
        )
        .expect("both heads")
    };
    let (m5, m6, s3, s4) = (mh(5), mh(6), sh(3), sh(4));
    let sealed_under = snap(&m5, &s4);
    let (object, _) = seal_object(
        &s.authority,
        &sealed_under,
        &s.founder.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"body",
    )
    .expect("the authority sealing in its own Space");

    // ⓘ The control, both halves: the same generation is current, and one behind on **every** family
    //   is genuinely superseded.
    assert_eq!(
        envelope_standing(&object, &sealed_under),
        EnvelopeStanding::Current
    );
    let ahead = snap(&m6, &sh(5));
    assert_eq!(
        envelope_standing(&object, &ahead),
        EnvelopeStanding::Superseded {
            by_generation: ahead.generation().to_string()
        }
    );
    // ⛔⛔ Ahead on membership, behind on supporters. Neither is the other's past.
    let crossed = snap(&m6, &s3);
    assert_eq!(
        envelope_standing(&object, &crossed),
        EnvelopeStanding::Unordered {
            current: crossed.generation().to_string()
        }
    );
    // ⛔ And a reader that is simply behind says the same thing rather than accusing the envelope.
    let behind = snap(&m5, &s3);
    assert_eq!(
        envelope_standing(&object, &behind),
        EnvelopeStanding::Unordered {
            current: behind.generation().to_string()
        }
    );
}

// ---------------------------------------------------------------------------
// 3 — a Channel epoch wrap replayed into a social envelope
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: nothing separated them.** A content key and an epoch root are both 32 drawn bytes
/// wrapped to a device key through the same hybrid; with one label the two would be interchangeable,
/// and an epoch key delivered as a content key would open a Space's private objects.
#[test]
fn a_channel_epoch_wrap_cannot_be_replayed_as_a_content_key_wrap() {
    let s = stage();
    let device = &s.bob_pairs[0];
    let key_id = &s.bob_devices.live_key_ids_at(T0)[0];
    let (object, content_key) = s.object("article-1", 1, b"body");

    let epoch_key = wisy_protocol::epoch::generate_epoch_key().unwrap();
    let epoch_wrap = wisy_protocol::epoch::wrap_epoch_key_for_device(
        &epoch_key,
        &device.ecdh_public(),
        &device.mlkem_public(),
        &wisy_protocol::epoch::DeviceWrapContext {
            epoch_key_commitment: "commit",
            epoch_id: "chan_epoch_1",
            key_id,
            created_by: FOUNDER,
        },
    )
    .unwrap();

    // The attacker relabels the epoch wrap as a content-key wrap for this very device and envelope.
    let digest = object.envelope().digest();
    let disguised = WrappedContentKey {
        delivery_tag: delivery_tag(&content_key, &object.envelope().envelope_id, key_id),
        ephemeral_public: epoch_wrap.ephemeral_public,
        iv: epoch_wrap.iv,
        encrypted_key: epoch_wrap.encrypted_key,
        kem_ciphertext: epoch_wrap.kem_ciphertext.unwrap(),
    };
    let binding = WrapBinding {
        v: ENVELOPE_VERSION,
        suite: EnvelopeSuite::AesGcmHybridV1,
        envelope_id: &object.envelope().envelope_id,
        envelope_digest: &digest,
        recipient: BOB,
        identity_record_id: s.bob_devices.identity_record_id(),
        key_id,
    };
    assert_eq!(
        unwrap_content_key(device, &disguised, &binding).expect_err("two labels, two keys"),
        EnvelopeRefusal::NotOpenable
    );

    // ⇒ and the other direction, because a separation that only holds one way is not one. A content
    //   key wrapped for this device is not an epoch key for it either.
    let bob = s.admitted(BOB, &s.bob_devices);
    let social = &wrap_for_recipient(&bob, &object, &content_key).unwrap()[0];
    let as_epoch = wisy_protocol::epoch::WrappedEpochKey {
        ephemeral_public: social.ephemeral_public,
        iv: social.iv,
        encrypted_key: social.encrypted_key.clone(),
        kem_ciphertext: Some(social.kem_ciphertext.clone()),
    };
    for pair in &s.bob_pairs {
        for id in bob.key_ids() {
            assert!(wisy_protocol::epoch::unwrap_epoch_key_for_device(
                pair,
                &as_epoch,
                &wisy_protocol::epoch::DeviceWrapContext {
                    epoch_key_commitment: "commit",
                    epoch_id: "chan_epoch_1",
                    key_id: &id,
                    created_by: FOUNDER,
                },
            )
            .is_err());
        }
    }
    // ⓘ The positive control: the same wrap really is one of Bob's, under this crate's own binding.
    assert!(s
        .bob_pairs
        .iter()
        .any(|p| bob.key_ids().iter().any(|id| content_key_for_device(
            object.envelope(),
            std::slice::from_ref(social),
            p,
            &s.bob_devices,
            id
        )
        .is_ok())));
}

// ---------------------------------------------------------------------------
// 4 · 5 — a wrap on the wrong device
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it opened.** A bare hybrid wrap is addressed by ECDH point alone, so anybody
/// holding the private half opened it — and *which* device that was, and whose, went into no
/// derivation.
#[test]
fn one_persons_wrap_does_not_open_on_another_persons_device() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let carol = s.admitted(CAROL, &s.carol_devices);
    let (object, key) = s.object("article-1", 1, b"body");

    let for_bob = wrap_for_recipient(&bob, &object, &key).unwrap();
    // ⓘ Carol is genuinely admitted and genuinely has a device — the refusal is about *which* device,
    //   not about her standing.
    assert!(!carol.key_ids().is_empty());
    // ⇒ Carol holds the bytes, holds a private half, and is herself admitted. The wraps are bound to
    //   **Bob's** account and **Bob's** identity record, so no key schedule of hers reproduces one.
    for id in carol.key_ids().iter().chain(bob.key_ids().iter()) {
        assert_eq!(
            content_key_for_device(
                object.envelope(),
                &for_bob,
                &s.carol_pairs[0],
                &s.carol_devices,
                id
            )
            .expect_err("none of these wraps is carol's"),
            RecipientRefusal::Question(AuthzRefusal::MissingEvidence(
                "a wrap addressed to this device key"
            ))
        );
    }
    // ⓘ The positive control: Bob's own device does find one, so the refusals are the binding and not
    //   an empty wrap list.
    assert!(s.bob_pairs.iter().any(|p| bob.key_ids().iter().any(|id| {
        content_key_for_device(object.envelope(), &for_bob, p, &s.bob_devices, id).is_ok()
    })));
}

/// ⛔ And within one account: the laptop's wrap does not open on the phone.
#[test]
fn one_device_of_a_person_cannot_open_another_devices_wrap() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let wraps = wrap_for_recipient(&bob, &object, &key).unwrap();
    assert_eq!(wraps.len(), 2, "every live device, never one per person");

    // Each pair opens exactly one of the account's key ids and no other.
    for pair in &s.bob_pairs {
        let opened = bob
            .key_ids()
            .iter()
            .filter(|id| {
                content_key_for_device(object.envelope(), &wraps, pair, &s.bob_devices, id).is_ok()
            })
            .count();
        assert_eq!(opened, 1, "a device opened a wrap that was not its own");
    }
}

// ---------------------------------------------------------------------------
// 6 — a revoked device receiving a new wrap
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it received one.** There was no producer holding the recipient set, so *which
/// devices to wrap to* was whatever list the calling code happened to be carrying — and a revoked key
/// stays in the identity record by design, so a caller filtering by hand was one forgotten predicate
/// away from delivering to it.
#[test]
fn a_revoked_device_receives_no_further_wrap_and_keeps_what_it_had() {
    let s = stage();
    // ⓘ Rebuilt from the stage's own pairs so the revoked package is the very key that already holds a
    //   wrap — which is what makes the second half of this test mean something.
    let mut packages = Vec::new();
    for (n, pair) in s.bob_pairs.iter().enumerate() {
        packages.push(pair.package(s.bob.keypair(), BOB, &format!("{BOB}-device-{n}"), T0));
    }
    let devices = verified_devices(&s.bob.signer(), &packages, &[]).unwrap();
    let bob = s.admitted(BOB, &devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let before = wrap_for_recipient(&bob, &object, &key).unwrap();
    assert_eq!(before.len(), 2);

    // The owner revokes the second device.
    packages[1].revoked_at = Some(T0);
    let after_revoke = verified_devices(&s.bob.signer(), &packages, &[]).unwrap();
    let bob_after = s.admitted(BOB, &after_revoke);
    assert_eq!(bob_after.key_ids().len(), 1);

    let (next, next_key) = s.object("article-2", 1, b"later body");
    let after = wrap_for_recipient(&bob_after, &next, &next_key).unwrap();
    assert_eq!(after.len(), 1);
    assert!(content_key_for_device(
        next.envelope(),
        &after,
        &s.bob_pairs[1],
        &after_revoke,
        &packages[1].key_id
    )
    .is_err());

    // ⚠⚠ **And the honest half.** The wrap it already received still opens, because it was published
    //   and a published ciphertext cannot be recalled. Revocation is *no further wraps*, and any
    //   surface that renders it as *unshared* is lying.
    assert!(content_key_for_device(
        object.envelope(),
        &before,
        &s.bob_pairs[1],
        &devices,
        &packages[1].key_id
    )
    .is_ok());
}

// ---------------------------------------------------------------------------
// 7 — two wraps for one device
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: whichever the repository listed first.** The same shape that let a duplicate hide
/// a genuine rival in the policy resolver (`88382f7`) — and here the winner decides which key a device
/// installs.
#[test]
fn two_conflicting_wraps_for_one_device_are_a_contest_in_both_orders() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");

    let honest = wrap_for_recipient(&bob, &object, &key).unwrap();
    // A second wrap of a *different* key to the same devices: two statements about which key they are
    // meant to hold.
    let (_, rival_key) = s.object("article-1", 1, b"body");
    let mut rival = wrap_for_recipient(&bob, &object, &rival_key).unwrap();
    // ⚡ **And the attacker files them under this object's own labels**, which since the tag became
    //   keyed is the only way a rival reaches an auditing reader at all. ⓘ That is not a weakening: a
    //   wrap under another key's label is a *different object's* wrap, and calling it a contest here
    //   would be this function answering about something it was not asked about. What a rival must do
    //   to be seen is exactly what it must do to be believed, and it is caught.
    for (i, w) in rival.iter_mut().enumerate() {
        w.delivery_tag = honest[i].delivery_tag.clone();
    }

    let pair = |a: &WrappedContentKey, b: &WrappedContentKey| vec![a.clone(), b.clone()];
    for (i, j) in [(0usize, 0usize), (1, 1)] {
        for order in [pair(&honest[i], &rival[j]), pair(&rival[j], &honest[i])] {
            assert_eq!(
                distribution(&bob, &object, &key, &order).expect_err("nothing picks between two"),
                RecipientRefusal::Question(AuthzRefusal::AmbiguousAuthority)
            );
        }
    }
    // ⇒ and on the device itself: whichever of its own key ids it asks under, two different wraps
    //   that both open are a contest and never a preference.
    for pair_of_bobs in &s.bob_pairs {
        for id in bob.key_ids() {
            let both = vec![
                honest[0].clone(),
                honest[1].clone(),
                rival[0].clone(),
                rival[1].clone(),
            ];
            match content_key_for_device(
                object.envelope(),
                &both,
                pair_of_bobs,
                &s.bob_devices,
                &id,
            ) {
                Err(RecipientRefusal::Question(AuthzRefusal::AmbiguousAuthority)) => {}
                Err(RecipientRefusal::Question(AuthzRefusal::MissingEvidence(_))) => {}
                other => panic!("expected a contest or nothing addressed, got {other:?}"),
            }
        }
    }

    // ⚡ A repository serving one record twice is ordinary and must not brick anything.
    let twice = pair(&honest[0], &honest[0]);
    assert!(matches!(
        distribution(&bob, &object, &key, &twice),
        Ok(Distribution::Partial { .. })
    ));
}

// ---------------------------------------------------------------------------
// 9 — a half-written distribution read as a refusal
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: there was one answer, so a caller had no way to tell them apart.** *This person
/// may read* and *this person has been given the means to* are two facts, and a sealer partway through
/// writing makes the second false while the first is true.
#[test]
fn a_missing_wrap_is_never_a_refusal() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let all = wrap_for_recipient(&bob, &object, &key).unwrap();

    match distribution(&bob, &object, &key, &all[..1]).unwrap() {
        Distribution::Partial {
            delivered,
            awaiting,
        } => {
            assert_eq!(delivered.len(), 1);
            assert_eq!(awaiting.len(), 1);
        }
        other => panic!("expected a partial distribution, got {other:?}"),
    }
    // ⇒ and the standing is untouched by how much of the writing has happened.
    assert!(matches!(
        s.standing(BOB, &s.bob_devices, &s.generation),
        RecipientStanding::Admitted(_)
    ));
    // ⇒ the device that already holds its wrap reads normally throughout.
    assert!(s.bob_pairs.iter().any(|p| bob.key_ids().iter().any(|id| {
        content_key_for_device(object.envelope(), &all[..1], p, &s.bob_devices, id).is_ok()
    })));
    assert_eq!(
        distribution(&bob, &object, &key, &all).unwrap(),
        Distribution::Complete {
            delivered: bob.key_ids()
        }
    );
}

/// ⛔ An admitted person with no live device is its own state, and it is not a refusal either.
#[test]
fn an_admitted_person_with_no_live_device_is_not_refused() {
    let s = stage();
    let (_, packages) = s.bob.devices(1);
    let devices = verified_devices(&s.bob.signer(), &packages, &[]).unwrap();
    // ⓘ Long after the key's own window has closed — the person has not changed, their device has.
    let evidence = s.membership(BOB);
    let standing = recipient_standing(
        &AudienceQuestion {
            audience: &s.audience,
            resource: &s.space,
            evidence: &evidence,
            now_ms: T0,
        },
        &s.generation,
        &devices,
        T0 + 400 * 24 * 3_600_000,
    );
    assert_eq!(
        standing,
        RecipientStanding::AdmittedWithoutUsableDevice {
            did: BOB.to_string()
        }
    );
}

/// ⛔⛔ And the one route to a definitive *no* stays the verdict's own.
#[test]
fn a_stranger_is_undecided_and_not_silently_admitted() {
    let s = stage();
    let evidence = Evidence::about(BOB);
    let standing = recipient_standing(
        &AudienceQuestion {
            audience: &s.audience,
            resource: &s.space,
            evidence: &evidence,
            now_ms: T0,
        },
        &s.generation,
        &s.bob_devices,
        T0,
    );
    assert!(matches!(standing, RecipientStanding::Undecided(_)));
}

// ---------------------------------------------------------------------------
// 10 · 14 — an unknown version, and the coordinates edited under a fixed body
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: a decryption failure, reported as tampering.** Telling somebody their record is
/// forged because the reader is out of date is the fault Q32.4 measured against a published artefact.
///
/// ⚡⚡ **And Q40 moved this sentence somewhere stronger**: the version is in the **public** bytes, so a
/// reader holding no key at all is told *I do not implement this rule* rather than *this did not
/// open*. That is why [`EnvelopeStanding`] no longer has an unsupported variant — the answer belongs
/// where it can be given without the key.
#[test]
fn an_unknown_version_is_named_and_not_reported_as_a_forgery() {
    let s = stage();
    let (object, key) = s.object("article-1", 1, b"body");
    let future = SealedEnvelope {
        v: 9,
        ..object.envelope().clone()
    };
    assert_eq!(
        open_envelope(&future, &key),
        Err(RecipientRefusal::Envelope(
            EnvelopeRefusal::UnsupportedVersion(9)
        ))
    );
    let absent = SealedEnvelope {
        v: 0,
        ..object.envelope().clone()
    };
    assert_eq!(
        open_envelope(&absent, &key),
        Err(RecipientRefusal::Envelope(
            EnvelopeRefusal::RedundantVersion
        ))
    );
    // ⓘ And it is decidable from the published bytes alone, with no key in hand at all.
    assert_eq!(
        routing_aad(&future.routing()),
        Err(EnvelopeRefusal::UnsupportedVersion(9))
    );
}

/// ⛔⛔ **Old answer: it opened.** Nothing was authenticated but the bytes, so every field beside them
/// was free to be rewritten.
///
/// ⚡ Two halves, and together they are the whole sentence. **Here**: every coordinate an authority
/// sets really does reach the private header's bytes, so none of them is decoration. **In
/// `wisy_protocol::envelope`**: a body sealed beside one header does not open beside a header of
/// different bytes, forged or otherwise — which is the half that needs the raw key and therefore
/// belongs on that side of the boundary, since [`ContentKey`] deliberately has no accessor.
#[test]
fn every_coordinate_an_authority_sets_reaches_the_sealed_header() {
    let s = stage();
    let (object, _) = s.object("article-1", 3, b"body");
    let elsewhere = vec!["space:other".to_string()];
    let honest = private_header_bytes(&object.header().binding()).unwrap();

    let edits = [
        EnvelopeBinding {
            issuer: BOB,
            ..object.header().binding()
        },
        EnvelopeBinding {
            resource: &elsewhere,
            ..object.header().binding()
        },
        EnvelopeBinding {
            object_id: "article-2",
            ..object.header().binding()
        },
        EnvelopeBinding {
            revision: 4,
            ..object.header().binding()
        },
        EnvelopeBinding {
            audience_id: "audience-other",
            ..object.header().binding()
        },
        EnvelopeBinding {
            generation: "generation-other",
            ..object.header().binding()
        },
        EnvelopeBinding {
            generation_marks: &[wisy_protocol::envelope::GenerationMark {
                head_id: "head-99".into(),
                revision: 99,
            }],
            ..object.header().binding()
        },
        EnvelopeBinding {
            policy_revision: 99,
            ..object.header().binding()
        },
        EnvelopeBinding {
            representation: PayloadRepresentation::Detached,
            ..object.header().binding()
        },
        EnvelopeBinding {
            author: BOB,
            ..object.header().binding()
        },
        EnvelopeBinding {
            purpose: EnvelopePurpose::Evidence,
            ..object.header().binding()
        },
        EnvelopeBinding {
            target: Some(TargetRef {
                uri: "at://x",
                cid: "bafy",
                revision: 1,
            }),
            ..object.header().binding()
        },
    ];
    for (i, edit) in edits.iter().enumerate() {
        assert_ne!(
            private_header_bytes(edit).unwrap(),
            honest,
            "edit {i} moved nothing"
        );
    }
    // ⓘ The positive control: the object's own binding round-trips to the very bytes it decoded from,
    //   so the inequalities above are edits and not an encoder that never agrees with itself.
    assert_eq!(honest, object.header().bytes());
}

// ---------------------------------------------------------------------------
// 15 — the randomness boundary
// ---------------------------------------------------------------------------

/// ⚡⚡ **One `seal_object` takes exactly four draws — a key, a locator and one nonce per layer — and
/// all four come from the one platform door.**
///
/// ⛔⛔ **Old answer: `assert_ne!` on two nonces.** That is a probability dressed as a property, and a
/// suite reporting it as *reuse is structurally impossible* is reporting something it never measured.
/// ⇒ counted instead, through [`wisy_crypto::random::fault`], which is a dev-dependency door and exists
/// in no release build. ⓘ The honest ceiling stays: a repeated nonce would mean the **platform**
/// repeated a draw, because no function in this crate takes one — `seal_object` draws its own key and
/// there is no argument for it.
#[test]
fn one_seal_object_takes_one_key_one_locator_and_two_nonces() {
    use wisy_crypto::random::fault;
    let s = stage();

    fault::restore();
    let (_, _) = s.object("article-1", 1, b"body");
    assert_eq!(
        fault::draws(),
        4,
        "one content key, one locator and one nonce per layer, and nothing else"
    );
    fault::restore();
}

/// ⛔⛔ **A randomness failure refuses and never falls back**, at every one of the four draws, and no
/// sealed object comes back.
#[test]
fn a_randomness_failure_stops_a_seal_rather_than_weakening_it() {
    use wisy_crypto::random::fault;
    let s = stage();

    for fail_at in 0u64..4 {
        fault::fail_after(fail_at);
        let refused = seal_object(
            &s.authority,
            &s.generation,
            &s.founder.signer(),
            &ObjectRef {
                resource: &s.space,
                object_id: "article-1",
                revision: 1,
                representation: PayloadRepresentation::Inline,
            },
            b"body",
        )
        .expect_err("the platform could not supply randomness");
        fault::restore();
        assert_eq!(
            refused,
            RecipientRefusal::Envelope(EnvelopeRefusal::RandomnessUnavailable),
            "draw {fail_at} did not refuse"
        );
    }
    // ⓘ The control: with the platform back, the very same call succeeds.
    assert_eq!(fault::draws(), 0);
    let (object, key) = s.object("article-1", 1, b"body");
    assert_eq!(open_object(&object, &key).unwrap(), b"body");
}

/// ⚡ Every object and every revision still gets its own key, and the second key does not open the
/// first — which is what *a fresh key per object* means when both objects have the same coordinates.
#[test]
fn every_object_draws_its_own_key() {
    let s = stage();
    let (first, first_key) = s.object("article-1", 1, b"identical body");
    let (second, _) = s.object("article-1", 1, b"identical body");
    assert_ne!(first.envelope().envelope_id, second.envelope().envelope_id);
    assert_ne!(first.envelope().payload.iv, second.envelope().payload.iv);
    assert_ne!(
        first.envelope().payload.ciphertext,
        second.envelope().payload.ciphertext
    );

    assert_eq!(
        open_envelope(second.envelope(), &first_key).expect_err("a different key"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );

    let (next_revision, _) = s.object("article-1", 2, b"identical body");
    assert_eq!(
        open_envelope(next_revision.envelope(), &first_key).expect_err("a different key"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );
}

// ---------------------------------------------------------------------------
// 11 · 12 · 13 — the private evidence envelope
// ---------------------------------------------------------------------------

const MODERATION: &str = "moderation";

fn evidence_stage() -> (Stage, AudienceSnapshot) {
    let s = stage();
    // A **separate** audience: attested under a different claim kind entirely.
    let moderators = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        7,
        &Predicate::Claim {
            kind: MODERATION.into(),
            issuer: FOUNDER.into(),
            scope: Scope::new(s.space.clone(), Vec::<String>::new()),
        },
    );
    let generation = generation_at(&s.founder, &s.space, &moderators, MODERATION, 5);
    (
        Stage {
            audience: moderators,
            ..s
        },
        generation,
    )
}

fn report(
    s: &Stage,
    generation: &AudienceSnapshot,
    target: TargetRef<'_>,
    body: &[u8],
) -> (SealedObject, ContentKey) {
    seal_evidence(
        &s.authority,
        generation,
        &s.bob.signer(),
        &EvidenceRef {
            resource: &s.space,
            report_id: "report-1",
            revision: 1,
            target,
            representation: PayloadRepresentation::Inline,
        },
        body,
    )
    .expect("a reporter sealing evidence for the moderation audience")
}

/// ⛔⛔ **Old answer: it opened.** One cipher, one key schedule and no purpose in the metadata means
/// evidence sealed for three moderators is an ordinary object of the Space, readable by the Space's
/// whole audience.
#[test]
fn evidence_cannot_be_presented_as_an_ordinary_object() {
    let (s, moderation) = evidence_stage();
    let target = TargetRef {
        uri: "at://did:plc:someone/post/1",
        cid: "bafyexact",
        revision: 2,
    };
    let (sealed, _) = report(&s, &moderation, target, b"the private evidence");

    // An ordinary object with the *same* coordinates — everything equal except the purpose.
    let (as_object, object_key) = seal_object(
        &s.authority,
        &moderation,
        &s.bob.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "report-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"the private evidence",
    )
    .unwrap();

    let moved = open_envelope(
        &graft(&as_object, None, Some(&sealed.envelope().payload)),
        &object_key,
    )
    .expect("the ordinary object's own header opens");
    assert_eq!(
        open_object(&moved, &object_key),
        Err(RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable))
    );
    assert_eq!(sealed.header().purpose(), EnvelopePurpose::Evidence);
    assert_eq!(as_object.header().purpose(), EnvelopePurpose::Object);
}

/// ⛔⛔ **Old answer: it opened.** Evidence about one post could be re-attached to another, so a real
/// screenshot of a real breach became evidence against whoever the attacker preferred.
#[test]
fn evidence_cannot_be_moved_to_another_target() {
    let (s, moderation) = evidence_stage();
    let (about_one, _) = report(
        &s,
        &moderation,
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy-one",
            revision: 2,
        },
        b"the private evidence",
    );
    for elsewhere in [
        TargetRef {
            uri: "at://did:plc:someone/post/2",
            cid: "bafy-one",
            revision: 2,
        },
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy-two",
            revision: 2,
        },
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy-one",
            revision: 3,
        },
    ] {
        let (about_another, another_key) =
            report(&s, &moderation, elsewhere, b"the private evidence");
        let moved = open_envelope(
            &graft(&about_another, None, Some(&about_one.envelope().payload)),
            &another_key,
        )
        .expect("the other report's own header opens");
        assert_eq!(
            open_object(&moved, &another_key),
            Err(RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable))
        );
    }
}

/// ⛔⛔ **Old answer: whoever ran the Space read it.** With no separate audience the only boundary was
/// *can you manage this place*, which is exactly the boundary a report about a manager must not have.
#[test]
fn managing_a_space_does_not_open_its_moderation_evidence() {
    let (s, moderation) = evidence_stage();
    let (sealed, key) = report(
        &s,
        &moderation,
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy",
            revision: 1,
        },
        b"the private evidence",
    );

    // The founder governs the resource and signed the policy. Under the moderation audience they have
    // no claim of that kind, so nothing here admits them — and there is no privileged branch anywhere.
    let (_, founder_packages) = s.founder.devices(1);
    let founder_devices = verified_devices(&s.founder.signer(), &founder_packages, &[]).unwrap();
    let evidence = Evidence::about(FOUNDER);
    let standing = recipient_standing(
        &AudienceQuestion {
            audience: &s.audience,
            resource: &s.space,
            evidence: &evidence,
            now_ms: T0,
        },
        &moderation,
        &founder_devices,
        T0,
    );
    assert!(
        matches!(standing, RecipientStanding::Undecided(_)),
        "the Space's own authority must earn no standing in the moderation audience"
    );

    // ⇒ so no wrap can be produced for them at all: the argument that authorises one cannot be built.
    assert_eq!(sealed.header().purpose(), EnvelopePurpose::Evidence);
    let _ = key;
}

// ---------------------------------------------------------------------------
// Q40 — what a relay learns without opening anything
// ---------------------------------------------------------------------------

/// ⛔⛔ **What the engine envelope's public fields carry, asserted rather than described.**
///
/// ⚡⚡ This test **was** the record of two things left in the clear — the reporter and the exact
/// target — and of a stable `audience_id` on every object of one audience. The owner ruled Q40
/// privacy-first on 2026-08-23, so the same three sentences are now asserted the other way round.
///
/// ⚠⚠ **And it measures [`published_bytes`], which is not *what a server sees*.** The record that
/// carries these bytes names a repository, a collection and a key of its own; that surface waits on
/// [[Q34]]'s schema and filing rule, and no test here may be read as proving end-to-end traffic
/// privacy. ⓘ The name of this test says *the engine envelope* for that reason.
#[test]
fn the_engine_envelopes_public_fields_carry_only_a_version_a_suite_and_a_drawn_locator() {
    let (s, moderation) = evidence_stage();
    let (sealed, key) = report(
        &s,
        &moderation,
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy",
            revision: 1,
        },
        b"attachment.png image/png and a private comment",
    );
    let published = published_bytes(&sealed, &[]);
    let haystack = String::from_utf8_lossy(&published).to_string();
    let _ = key;

    for secret in [
        // the body and everything in it
        "attachment.png",
        "image/png",
        "a private comment",
        // the audience and its graph
        moderation.audience_id(),
        MODERATION,
        CAROL,
        // the coordinates
        FOUNDER,
        "report-1",
        // ⛔⛔ the two Q40 named by name: the reporter, and the exact target
        BOB,
        "at://did:plc:someone/post/1",
    ] {
        assert!(
            !haystack.contains(secret),
            "{secret} left in the clear on the published bytes"
        );
    }
    // ⓘ The positive control: the bytes that are *meant* to be public are there, so this is not a
    //   test that passes because nothing was published.
    assert!(!published.is_empty());
    assert!(haystack.contains(&sealed.envelope().envelope_id));
}

/// ⛔⛔ **And no device key id survives into a published wrap either** — that was the audience
/// fingerprint hiding one layer down. Device key ids are published in their owner's identity record,
/// so a stable one on every wrap let a relay group a Space's envelopes by the set of devices
/// addressed, which is the audience under another name.
#[test]
fn the_published_wraps_name_no_device_and_no_account() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let wraps = wrap_for_recipient(&bob, &object, &key).unwrap();
    assert_eq!(wraps.len(), 2);

    let published = published_bytes(&object, &wraps);
    let haystack = String::from_utf8_lossy(&published).to_string();
    for id in s.bob_devices.live_key_ids_at(T0) {
        assert!(!haystack.contains(&id), "a device key id is in the clear");
    }
    assert!(!haystack.contains(BOB), "the recipient is in the clear");
    assert!(
        !haystack.contains(s.bob_devices.identity_record_id()),
        "the recipient's identity record is in the clear"
    );
    // ⓘ The positive control: the wraps really are in these bytes.
    for wrap in &wraps {
        assert!(haystack.contains(&wrap.delivery_tag));
    }
}

/// ⛔⛔ **A delivery audit costs the content key, and a correct guess at everything else is not
/// enough.**
///
/// ⚡⚡ The seam this closes: the label was `SHA-256(locator ‖ privateHeaderBytes ‖ keyId)`, and two of
/// those three are published. A relay that could **propose** the header could recompute the tag and
/// read *yes* off a match — a verifier for exactly the coordinates the header was sealed to hide.
/// ⇒ what the test asserts is that the honest reader still works and the guesser still does not.
#[test]
fn a_delivery_audit_needs_the_key_and_a_correct_guess_is_not_one() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let wraps = wrap_for_recipient(&bob, &object, &key).unwrap();

    // ⓘ The sealer's own audit — the case that could not be answered any other way, because a sealer
    //   holds no recipient's private key and so could never find these wraps by trying them.
    assert_eq!(
        distribution(&bob, &object, &key, &wraps).unwrap(),
        Distribution::Complete {
            delivered: bob.key_ids()
        }
    );

    // ⚡ And a **reader** that has actually opened the envelope: it unwraps by trying, and the key it
    //   comes out with answers the same question.
    // ⓘ Which of bob's pairs answers to which key id is not this test's subject — a device knows its
    //   own, and here that is found by trying, which is exactly what a real device does now.
    let recovered = s
        .bob_pairs
        .iter()
        .flat_map(|p| bob.key_ids().into_iter().map(move |id| (p, id)))
        .find_map(|(p, id)| {
            content_key_for_device(object.envelope(), &wraps, p, &s.bob_devices, &id).ok()
        })
        .expect("bob's own device finds its wrap");
    let opened = open_envelope(object.envelope(), &recovered).expect("and opens the envelope");
    assert_eq!(open_object(&opened, &recovered).unwrap(), b"body");
    assert_eq!(
        distribution(&bob, &opened, &recovered, &wraps).unwrap(),
        Distribution::Complete {
            delivered: bob.key_ids()
        }
    );

    // ⛔⛔ The adversary's position, and it is deliberately **stronger** than a relay's: the published
    //    bytes, every device key id, and the private header **exactly right**. Every unkeyed function
    //    of that material — the old transcript first — and none of them is a published tag.
    let header = opened.header();
    let published: Vec<&str> = wraps.iter().map(|w| w.delivery_tag.as_str()).collect();
    for id in s.bob_devices.live_key_ids_at(T0) {
        for guess in [
            wisy_crypto::encoding::b64(&wisy_crypto::hash::sha256(
                &[
                    object.envelope().envelope_id.as_bytes(),
                    header.bytes(),
                    id.as_bytes(),
                ]
                .concat(),
            )),
            wisy_crypto::encoding::b64(&wisy_crypto::hash::sha256(header.bytes())),
            wisy_crypto::encoding::b64(&wisy_crypto::hash::sha256(id.as_bytes())),
        ] {
            assert!(
                !published.contains(&guess.as_str()),
                "a delivery tag reachable without the content key"
            );
        }
    }
    // ⛔ And a different content key names different labels, which is what makes the key the thing a
    //   match is evidence of.
    let (_, other_key) = s.object("article-1", 1, b"body");
    for id in bob.key_ids() {
        assert!(!published
            .contains(&delivery_tag(&other_key, &object.envelope().envelope_id, &id).as_str()));
    }
    // ⛔⛔ ⇒ so an audit under the wrong key sees nothing delivered rather than everything.
    assert!(matches!(
        distribution(&bob, &object, &other_key, &wraps).unwrap(),
        Distribution::Partial { delivered, .. } if delivered.is_empty()
    ));
}

/// ⛔⛔ **Two objects of one audience share no value in the clear** — which is the correlation Q40 was
/// raised about, and the whole of the ruling.
#[test]
fn two_objects_of_one_audience_carry_no_common_identifier() {
    let (s, moderation) = evidence_stage();
    fn target(uri: &str) -> TargetRef<'_> {
        TargetRef {
            uri,
            cid: "bafy",
            revision: 1,
        }
    }
    let (one, _) = report(&s, &moderation, target("at://x/1"), b"first");
    let (two, _) = report(&s, &moderation, target("at://x/2"), b"second");

    assert_ne!(one.envelope().envelope_id, two.envelope().envelope_id);
    // ⇒ and the routing bytes — everything a relay is authenticated against — differ in the locator
    //   and agree in nothing else that names this audience.
    let a = routing_aad(&one.envelope().routing()).unwrap();
    let b = routing_aad(&two.envelope().routing()).unwrap();
    assert_ne!(a, b);
    for named in [moderation.audience_id(), FOUNDER, BOB] {
        for bytes in [&a, &b] {
            assert!(!bytes.windows(named.len()).any(|w| w == named.as_bytes()));
        }
    }

    // ⛔⛔ And the wraps: one device, two objects, two labels with nothing in common. A relay that
    //    could match them would have the audience's device set, which is the audience.
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (o1, k1) = s.object("article-1", 1, b"one");
    let (o2, k2) = s.object("article-2", 1, b"two");
    let w1 = wrap_for_recipient(&bob, &o1, &k1).unwrap();
    let w2 = wrap_for_recipient(&bob, &o2, &k2).unwrap();
    for a in &w1 {
        for b in &w2 {
            assert_ne!(a.delivery_tag, b.delivery_tag);
        }
    }
    // ⓘ The control: within one object the labels are stable, which is what makes delivery auditable
    //   for somebody who has opened it.
    assert_eq!(
        wrap_for_recipient(&bob, &o1, &k1)
            .unwrap()
            .iter()
            .map(|w| w.delivery_tag.clone())
            .collect::<Vec<_>>(),
        w1.iter()
            .map(|w| w.delivery_tag.clone())
            .collect::<Vec<_>>()
    );
}

/// ⛔⛔ **A reader holding the published bytes and no key can say nothing about the audience** — not
/// *this is mine*, and not *this is not mine* either. Both answers moved behind the key with the
/// fields they are made of.
#[test]
fn a_reader_decides_nothing_until_it_has_opened_the_private_header() {
    let s = stage();
    let (object, key) = s.object("article-1", 1, b"body");
    let elsewhere = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        2,
        &Predicate::Claim {
            kind: "subscriber".into(),
            issuer: FOUNDER.into(),
            scope: Scope::new(s.space.clone(), Vec::<String>::new()),
        },
    );
    let other_generation = generation_at(&s.founder, &s.space, &elsewhere, "subscriber", 5);

    // Without the key there is no `SealedObject` at all, so there is nothing to ask.
    let (_, stranger_key) = s.object("article-2", 1, b"body");
    assert_eq!(
        open_envelope(object.envelope(), &stranger_key)
            .expect_err("a stranger's key opens nothing"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );

    // ⇒ with it, all three answers are reachable and each is its own sentence.
    let opened = open_envelope(object.envelope(), &key).expect("the holder of the key");
    assert_eq!(
        envelope_standing(&opened, &s.generation),
        EnvelopeStanding::Current
    );
    assert_eq!(
        envelope_standing(&opened, &other_generation),
        EnvelopeStanding::NotThisAudience
    );
    let later = generation_at(&s.founder, &s.space, &s.audience, MEMBERSHIP, 6);
    assert_eq!(
        envelope_standing(&opened, &later),
        EnvelopeStanding::Superseded {
            by_generation: later.generation().to_string()
        }
    );
}

// ---------------------------------------------------------------------------
// the honest downstream control
// ---------------------------------------------------------------------------

/// ⚡⚡ **Authority → current audience → admitted subject → active device → sealed object → opened
/// object, through the crate's own API and nothing else.**
///
/// ⓘ Without this every refusal above would be satisfied by an API that says no to everything.
#[test]
fn a_consumer_can_walk_the_whole_honest_path() {
    // 1. The Engine walks a real Space's authority; nothing here is asserted by a caller.
    let founder = person(3, FOUNDER);
    let bob = person(4, BOB);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    // 2. The authority signs an audience, and the reader **resolves** which revision is in force.
    let predicate = Predicate::Claim {
        kind: MEMBERSHIP.into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let signed = policy_at(founder.keypair(), FOUNDER, &space, 1, &predicate);
    let signers = wisy_engine::verified_signers(&founder.line).unwrap();
    let current = current_audience_policy(&authority, &signers, &[signed], &[], None).unwrap();
    let audience = EffectiveAudience::from(&current);

    // 3. The generation comes from a **signed** head over the audience's own membership family, of the
    //    claim kind that audience's own policy admits on — never a number, and never another of the
    //    issuer's collections.
    let head = head_of(
        &founder,
        &founder.line,
        1,
        &members(&space),
        5,
        Some("head-4"),
        &["member-a".to_string()],
    );
    let family = membership_family(&space, MEMBERSHIP);
    let generation = audience_snapshot(&audience, &[proved(&founder, &family, &head)]).unwrap();
    assert_eq!(generation.revisions(), vec![5]);
    assert_eq!(generation.audience_id(), audience.identity());

    // 4. Bob is attested a member and publishes two device keys.
    let scope = Scope::new(space.clone(), Vec::<String>::new());
    let claim = claim_of(
        founder.keypair(),
        &founder.signer(),
        MEMBERSHIP,
        FOUNDER,
        BOB,
        &scope,
    )
    .unwrap();
    let evidence = Evidence::about(BOB).with(&claim).unwrap();
    let (pairs, packages) = bob.devices(2);
    let devices = verified_devices(&bob.signer(), &packages, &[]).unwrap();

    // 5. The audience admits him, and the token that authorises a wrap comes out of that verdict.
    let recipient = match recipient_standing(
        &AudienceQuestion {
            audience: &audience,
            resource: &space,
            evidence: &evidence,
            now_ms: T0,
        },
        &generation,
        &devices,
        T0,
    ) {
        RecipientStanding::Admitted(r) => r,
        other => panic!("expected admitted, got {other:?}"),
    };
    assert_eq!(recipient.key_ids(), devices.live_key_ids_at(T0));

    // 6. The authority seals an object and wraps its key to every live device.
    let (object, key) = seal_object(
        &authority,
        &generation,
        &founder.signer(),
        &ObjectRef {
            resource: &space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"the private body",
    )
    .unwrap();
    let wraps = wrap_for_recipient(&recipient, &object, &key).unwrap();
    assert_eq!(
        distribution(&recipient, &object, &key, &wraps).unwrap(),
        Distribution::Complete {
            delivered: recipient.key_ids()
        }
    );

    // 7. ⇒ Bob's own device takes the key out of the published bytes, opens the private header,
    //    decides where the object stands, and only then reads the body.
    let published = object.envelope().clone();
    let mine = &recipient.key_ids()[0];
    let opener = pairs
        .iter()
        .find(|p| content_key_for_device(&published, &wraps, p, &devices, mine).is_ok())
        .expect("one of bob's devices is the addressed one");
    let recovered = content_key_for_device(&published, &wraps, opener, &devices, mine).unwrap();
    let opened = open_envelope(&published, &recovered).unwrap();
    assert_eq!(
        envelope_standing(&opened, &generation),
        EnvelopeStanding::Current
    );
    assert_eq!(
        open_object(&opened, &recovered).unwrap(),
        b"the private body"
    );
}

// ---------------------------------------------------------------------------
// 18 — the composition: attachments whose manifests actually travel inside the body
// ---------------------------------------------------------------------------

/// ⛔⛔ **A test-local arrangement, and deliberately not a schema.**
///
/// The real body of an article is [[Q34]]'s and does not exist. What these tests need is only that
/// *something* carries several [`PrivateManifest`] values inside the object's plaintext, so the body
/// here is length-prefixed manifests and nothing else. ⓘ If it looked like a format somebody would
/// eventually find it and treat it as one — which is why it lives in the test file, is four lines
/// long, and names no domain.
fn body_of(manifests: &[&PrivateManifest]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in manifests {
        out.extend_from_slice(&(m.private_bytes().len() as u32).to_be_bytes());
        out.extend_from_slice(m.private_bytes());
    }
    out
}

/// The inverse, for the reader's half of the round trip.
fn manifests_in(body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < body.len() {
        let len = u32::from_be_bytes(body[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        out.push(body[at..at + len].to_vec());
        at += len;
    }
    out
}

/// A file of `len` bytes that is not all one byte, so a wrong chunk is a visible wrong chunk.
fn file_of(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn descriptor<'a>(filename: &'a str, media_type: &'a str) -> AttachmentDescriptor<'a> {
    AttachmentDescriptor {
        filename,
        media_type,
    }
}

impl Stage {
    /// Begin an object of this Space, as the founder.
    fn draft(&self, object_id: &str, revision: u64) -> ObjectDraft {
        begin_object(
            &self.authority,
            &self.generation,
            &self.founder.signer(),
            &ObjectRef {
                resource: &self.space,
                object_id,
                revision,
                representation: PayloadRepresentation::Detached,
            },
        )
        .expect("the authority beginning an object inside its own Space")
    }
}

/// ⚡⚡ **The sequence the whole round exists for, driven entirely through the public API.**
///
/// ⛔⛔ **Old answer: it could not be written.** Not *it failed* — there was no ordering of the old
/// producers that reached step 3. A manifest needs the object's content key and its locator, and
/// `seal_object` returned both only after the body was sealed; sealing again drew a new pair the
/// manifests no longer named. The paragraph in [`wisy_protocol::attachment`] describing the
/// arrangement was true of the design and false of the API for one commit.
///
/// ⓘ Two attachments, one of them multi-chunk, because a single one cannot show that two manifests
/// coexist in one body under one key.
#[test]
fn two_attachments_travel_inside_the_body_of_the_object_they_belong_to() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);

    // 1. Begin: the authority is checked, then the key and the locator are drawn.
    let draft = s.draft("article-1", 1);
    let envelope_id = draft.envelope_id().to_string();
    assert!(!envelope_id.is_empty());

    // 2. Two attachments, sealed under the object that does not exist yet.
    let small = file_of(900, 7);
    let large = file_of(4096 * 2 + 11, 200);
    let a = draft
        .seal_attachment(4096, &descriptor("cover.png", "image/png"), &small)
        .unwrap();
    let b = draft
        .seal_attachment(4096, &descriptor("report.pdf", "application/pdf"), &large)
        .unwrap();
    assert_eq!(a.chunks().len(), 1);
    assert_eq!(b.chunks().len(), 3);
    assert_ne!(a.attachment_id(), b.attachment_id());

    // 3. ⇒ their manifests go into the plaintext body. **This is the step that did not exist.**
    let body = body_of(&[a.private_manifest(), b.private_manifest()]);

    // 4. Finish: the body is sealed once, and the draft is consumed.
    let (object, key) = draft.finish(&body).unwrap();
    let wraps = wrap_for_recipient(&bob, &object, &key).unwrap();
    assert_eq!(object.envelope().envelope_id, envelope_id);

    // 5-7. Bob's device unwraps, opens the header and reads the body back.
    let mine = &bob.key_ids()[0];
    let published = object.envelope().clone();
    let opener = s
        .bob_pairs
        .iter()
        .find(|p| content_key_for_device(&published, &wraps, p, &s.bob_devices, mine).is_ok())
        .expect("one of bob's devices");
    let recovered =
        content_key_for_device(&published, &wraps, opener, &s.bob_devices, mine).unwrap();
    let opened = open_envelope(&published, &recovered).unwrap();
    let read_back = open_object(&opened, &recovered).unwrap();
    assert_eq!(read_back, body);

    // 8-10. ⇒ the manifests come out of the body, open under the same key, and the chunks assemble.
    let found = manifests_in(&read_back);
    assert_eq!(found.len(), 2);
    let ma = open_manifest(&recovered, &envelope_id, &found[0]).unwrap();
    let mb = open_manifest(&recovered, &envelope_id, &found[1]).unwrap();
    assert_eq!(ma.filename(), "cover.png");
    assert_eq!(mb.media_type(), "application/pdf");
    assert_eq!(open_attachment(&ma, a.chunks()).unwrap(), small);
    assert_eq!(open_attachment(&mb, b.chunks()).unwrap(), large);

    // ⓘ And the range half still costs one chunk: page two of the large file, alone.
    assert_eq!(
        open_chunk(&mb, 1, &b.chunks()[1]).unwrap(),
        large[4096..8192]
    );
}

/// ⛔⛔ **One draft's manifest opens under that draft's object and nowhere else** — the same sentence
/// from three directions, because a manifest that travelled would be a file key handed to the wrong
/// audience.
#[test]
fn a_manifest_belongs_to_exactly_one_object() {
    let s = stage();

    let one = s.draft("article-1", 1);
    let a = one
        .seal_attachment(
            4096,
            &descriptor("a.bin", "application/octet-stream"),
            b"aaa",
        )
        .unwrap();
    let a_bytes = a.private_manifest().private_bytes().to_vec();
    let one_id = one.envelope_id().to_string();
    let (_, one_key) = one.finish(&body_of(&[a.private_manifest()])).unwrap();

    let two = s.draft("article-2", 1);
    let two_id = two.envelope_id().to_string();
    let bee = two
        .seal_attachment(
            4096,
            &descriptor("b.bin", "application/octet-stream"),
            b"bbb",
        )
        .unwrap();
    let (_, two_key) = two.finish(&body_of(&[bee.private_manifest()])).unwrap();

    // ⓘ The control: under its own key and its own locator it opens.
    assert!(open_manifest(&one_key, &one_id, &a_bytes).is_ok());

    // ⛔ Draft A's manifest under draft B's key: the wrapping key is another object's.
    assert_eq!(
        open_manifest(&two_key, &one_id, &a_bytes).expect_err("another object's key"),
        AttachmentRefusal::NotOpenable
    );
    // ⛔ And under draft B's locator: refused on the binding, before the cipher.
    assert_eq!(
        open_manifest(&one_key, &two_id, &a_bytes).expect_err("another object's locator"),
        AttachmentRefusal::Malformed("manifest.envelopeId")
    );
    // ⛔⛔ And draft A's manifest against draft B's chunks — the pairing an attacker actually wants.
    let ma = open_manifest(&one_key, &one_id, &a_bytes).unwrap();
    assert_eq!(
        open_attachment(&ma, bee.chunks()).expect_err("another attachment's chunks"),
        AttachmentRefusal::NotOpenable
    );
}

/// ⛔⛔ **A streaming sealer cannot have its manifest written by another draft** — refused before the
/// cipher, so a producer never publishes something its own reader would reject.
#[test]
fn a_draft_will_not_write_a_manifest_for_another_drafts_attachment() {
    let s = stage();
    let one = s.draft("article-1", 1);
    let two = s.draft("article-2", 1);

    let sealer = one
        .attachment_sealer(4096, 10, &descriptor("a.bin", "application/octet-stream"))
        .unwrap();

    assert_eq!(
        two.manifest_of(&sealer)
            .expect_err("a sealer of the other draft"),
        RecipientRefusal::Attachment(AttachmentRefusal::NotThisEnvelope)
    );
    // ⓘ The control: its own draft writes it.
    assert!(one.manifest_of(&sealer).is_ok());
}

/// ⚡⚡ **Retry and re-seal are safe inside one draft's life, and that is what the streaming form is
/// for.** ⓘ Resume across a process restart is deliberately still absent — see
/// [`wisy_protocol::attachment::AttachmentSealer`] — and this test measures the half that exists.
#[test]
fn a_chunk_can_be_resealed_while_the_draft_is_alive() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let draft = s.draft("article-1", 1);
    let file = file_of(4096 * 2, 3);

    let sealer = draft
        .attachment_sealer(
            4096,
            file.len() as u64,
            &descriptor("big.bin", "application/octet-stream"),
        )
        .unwrap();
    assert_eq!(sealer.chunk_count(), 2);

    // ⛔ A short non-final chunk is refused **at sealing time** rather than sealed and later rejected.
    assert_eq!(
        sealer
            .seal_chunk(0, &file[..10])
            .expect_err("not the length that position holds"),
        AttachmentRefusal::WrongChunkLength {
            index: 0,
            expected: 4096,
            given: 10
        }
    );

    // ⇒ an upload that failed at position 0 simply seals it again, and gets a different nonce.
    let first_try = sealer.seal_chunk(0, &file[..4096]).unwrap();
    let second_try = sealer.seal_chunk(0, &file[..4096]).unwrap();
    assert_ne!(first_try.nonce(), second_try.nonce());
    assert_ne!(first_try.ciphertext(), second_try.ciphertext());
    let tail = sealer.seal_chunk(1, &file[4096..]).unwrap();

    let manifest = draft.manifest_of(&sealer).unwrap();
    let envelope_id = draft.envelope_id().to_string();
    let (object, key) = draft.finish(&body_of(&[&manifest])).unwrap();
    let _ = wrap_for_recipient(&bob, &object, &key).unwrap();

    // ⇒ **either** attempt at position 0 assembles the same file, because each authenticated its own
    //   ciphertext under its own nonce and neither is the other's.
    let opened = open_manifest(&key, &envelope_id, manifest.private_bytes()).unwrap();
    assert_eq!(
        open_attachment(&opened, &[first_try.clone(), tail.clone()]).unwrap(),
        file
    );
    assert_eq!(open_attachment(&opened, &[second_try, tail]).unwrap(), file);
}

/// ⚡⚡ **The convenience path and the two-phase path produce one format**, because the first *is* the
/// second — [`seal_object`] has no branch of its own.
#[test]
fn the_attachmentless_convenience_path_is_the_two_phase_path() {
    let s = stage();
    let (convenient, ck) = s.object("article-1", 1, b"the private body");

    // ⓘ `Inline`, matching what `seal_object` was handed — the representation is a coordinate like any
    //   other, and comparing two headers that declared different ones would prove nothing.
    let draft = begin_object(
        &s.authority,
        &s.generation,
        &s.founder.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
    )
    .unwrap();
    let (two_phase, tk) = draft.finish(b"the private body").unwrap();

    // ⓘ Not byte equality — every seal draws its own key, locator and nonces, which is the property
    //   the round *before* this one bought. What has to match is the shape a reader depends on.
    let a = open_envelope(convenient.envelope(), &ck).unwrap();
    let b = open_envelope(two_phase.envelope(), &tk).unwrap();
    assert_eq!(a.header().bytes(), b.header().bytes());
    assert_eq!(open_object(&a, &ck).unwrap(), open_object(&b, &tk).unwrap());
    assert_eq!(convenient.envelope().v, two_phase.envelope().v);
    assert_eq!(convenient.envelope().suite, two_phase.envelope().suite);
}

/// ⛔⛔ **Evidence keeps its purpose and its target across the split**, because both are fixed at
/// `begin` and there is no setter — a draft cannot be finished as an ordinary object of the same
/// place, and it cannot be re-pointed at another target on the way.
#[test]
fn an_evidence_draft_cannot_be_finished_as_something_else() {
    let s = stage();
    let target = TargetRef {
        uri: "at://did:plc:bob/app.post/1",
        cid: "bafy-1",
        revision: 4,
    };
    let draft = begin_evidence(
        &s.authority,
        &s.generation,
        &s.founder.signer(),
        &EvidenceRef {
            resource: &s.space,
            report_id: "report-1",
            revision: 1,
            target,
            representation: PayloadRepresentation::Detached,
        },
    )
    .unwrap();
    let attachment = draft
        .seal_attachment(4096, &descriptor("shot.png", "image/png"), b"screenshot")
        .unwrap();
    let envelope_id = draft.envelope_id().to_string();
    let (sealed, key) = draft
        .finish(&body_of(&[attachment.private_manifest()]))
        .unwrap();

    let opened = open_envelope(sealed.envelope(), &key).unwrap();
    assert_eq!(opened.header().purpose(), EnvelopePurpose::Evidence);
    assert_eq!(
        opened.header().target(),
        Some(("at://did:plc:bob/app.post/1", "bafy-1", 4))
    );
    // ⓘ And its attachment is still this envelope's, which is what makes the evidence one document.
    let body = open_object(&opened, &key).unwrap();
    let manifest = open_manifest(&key, &envelope_id, &manifests_in(&body)[0]).unwrap();
    assert_eq!(
        open_attachment(&manifest, attachment.chunks()).unwrap(),
        b"screenshot"
    );
}

/// ⚡⚡ **The published bytes of an attachment name nothing about the object that owns it**, which is
/// what makes carrying the manifest inside the body worth the two phases.
#[test]
fn an_attachments_published_bytes_name_neither_the_object_nor_the_file() {
    let s = stage();
    let draft = s.draft("article-1", 1);
    let envelope_id = draft.envelope_id().to_string();
    let a = draft
        .seal_attachment(
            4096,
            &descriptor("payslip.pdf", "application/pdf"),
            b"salary",
        )
        .unwrap();
    let manifest = a.private_manifest().private_bytes().to_vec();
    let (object, key) = draft.finish(&body_of(&[a.private_manifest()])).unwrap();
    let wraps = wrap_for_recipient(&s.admitted(BOB, &s.bob_devices), &object, &key).unwrap();

    let chunk_bytes = published_chunk_bytes(a.chunks());
    let object_bytes = published_bytes(&object, &wraps);
    let contains =
        |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len().max(1)).any(|w| w == needle);
    // ⛔ Nothing of the file, the object or the Space is in **either** published surface.
    for needle in [
        b"payslip.pdf".as_slice(),
        b"application/pdf".as_slice(),
        b"salary".as_slice(),
        s.space[0].as_bytes(),
        b"article-1".as_slice(),
        FOUNDER.as_bytes(),
        &manifest,
    ] {
        assert!(!contains(&chunk_bytes, needle), "a chunk named something");
        assert!(
            !contains(&object_bytes, needle),
            "the object named something"
        );
    }
    // ⛔⛔ **And the chunks do not name the object they belong to**, which is the whole reason the two
    // surfaces are separable at all: a store holding chunks cannot join them to the record holding
    // the envelope.
    assert!(!contains(&chunk_bytes, envelope_id.as_bytes()));
    assert!(!contains(&chunk_bytes, a.attachment_id().as_bytes()));

    // ⚠⚠ **The one thing that is published, said plainly rather than asserted away.** The envelope's
    // own drawn locator is a public field of [`SealedEnvelope`] and is in the object's bytes by
    // design — it is derived from nothing, so it correlates two envelopes with nothing, but it is
    // *there*. ⓘ The first draft of this test asserted its absence and failed, which is the check
    // working: an absence nobody measured is how a false privacy claim gets written down.
    assert!(contains(&object_bytes, envelope_id.as_bytes()));
}

/// ⛔⛔ **A randomness failure at any draw of the whole composition refuses, and nothing publishable
/// comes back.** ⓘ Counted rather than asserted: `begin` is two draws, one attachment of one chunk is
/// four, and `finish` is two — **eight**, and every one of them fails on its own turn below.
#[test]
fn a_randomness_failure_anywhere_in_the_composition_refuses() {
    use wisy_crypto::random::fault;
    let s = stage();

    fault::restore();
    let draft = s.draft("article-1", 1);
    assert_eq!(fault::draws(), 2, "a content key and a locator, at begin");
    let a = draft
        .seal_attachment(
            4096,
            &descriptor("a.bin", "application/octet-stream"),
            b"aaa",
        )
        .unwrap();
    assert_eq!(
        fault::draws(),
        2 + 4,
        "a locator, a file key, one chunk nonce and the wrap nonce"
    );
    let (_, _) = draft.finish(&body_of(&[a.private_manifest()])).unwrap();
    assert_eq!(fault::draws(), 2 + 4 + 2, "one nonce per sealed layer");
    fault::restore();

    // ⛔ Each of the eight, one at a time.
    for stop in 0u64..8 {
        fault::fail_after(stop);
        let refused = (|| -> Result<(), RecipientRefusal> {
            let draft = begin_object(
                &s.authority,
                &s.generation,
                &s.founder.signer(),
                &ObjectRef {
                    resource: &s.space,
                    object_id: "article-1",
                    revision: 1,
                    representation: PayloadRepresentation::Detached,
                },
            )?;
            let a = draft.seal_attachment(
                4096,
                &descriptor("a.bin", "application/octet-stream"),
                b"aaa",
            )?;
            draft.finish(&body_of(&[a.private_manifest()]))?;
            Ok(())
        })()
        .expect_err("the platform could not supply randomness");
        fault::restore();
        assert!(
            matches!(
                refused,
                RecipientRefusal::Envelope(EnvelopeRefusal::RandomnessUnavailable)
                    | RecipientRefusal::Attachment(AttachmentRefusal::RandomnessUnavailable)
            ),
            "draw {stop} did not refuse: {refused:?}"
        );
    }
    // ⓘ The control: with the platform back, the eighth draw is never reached and the whole thing
    //   succeeds.
    fault::fail_after(8);
    let draft = s.draft("article-1", 1);
    let a = draft
        .seal_attachment(
            4096,
            &descriptor("a.bin", "application/octet-stream"),
            b"aaa",
        )
        .unwrap();
    assert!(draft.finish(&body_of(&[a.private_manifest()])).is_ok());
    fault::restore();
}
