//! Sealing an object for an audience — **the half that decides who a key may reach.**
//!
//! ⚡⚡ **[`wisy_protocol::envelope`] holds the cryptography and this module holds the authority.** That
//! crate can bind a ciphertext to an exact place, revision and audience; it cannot say whether a person
//! is in that audience, because saying so needs a verdict over verified evidence. ⇒ everything here is
//! built out of things that were already proved, and the one type that authorises a wrap has exactly
//! one producer.
//!
//! ## ⛔⛔ What may not become recipient authority, and is structurally unable to
//!
//! A raw DID, an OAuth session, a row from an index, a label somebody wrote, a boolean the caller
//! passed, and a bare [`wisy_protocol::authz::Predicate`] — **none of them can reach
//! [`wrap_for_recipient`]**, because its first argument is an [`AdmittedRecipient`], whose fields are
//! private and whose only producer is [`recipient_standing`]. That producer takes a verdict it
//! computes itself, over an [`crate::AudienceQuestion`] whose audience is a resolved head and whose
//! evidence is claims bound to proved signers.
//!
//! ⓘ Same shape as [`crate::VerifiedCoverage`] and [`crate::VerifiedAuthority`] one layer over, and
//! for the same reason: *a type called verified that any caller could mint removes nothing*.
//!
//! ## ⚡⚡ The generation is derived from **every** family, and that is what makes re-keying honest
//!
//! An audience can change in two ways and both have to move the key. The **policy** can change — a new
//! revision, a new expression, a different chain — and the **membership** can change without the policy
//! moving at all. ⇒ [`AudienceSnapshot`] takes both from signed material and neither from a caller.
//!
//! ⛔⛔ **And *membership* is the wrong word for it, which is what the first cut got wrong.** A
//! generation was one membership head's revision. The settled product's audiences read several
//! families at once — membership, supporter, a paid entitlement, a role, a label, combined with
//! `AllOf` and `AnyOf` — and any one of them moving changes who the next key may reach. A number taken
//! from one head is a re-key that ignores the others: a lapsed supporter keeps receiving keys because
//! nobody touched the membership collection.
//!
//! ⇒ the generation is a **commitment over every family the audience's own signed expression reads**,
//! and the required set is derived from that expression rather than passed in, so a caller cannot leave
//! one out.
//!
//! ⛔⛔ **And a family is not identified by the claim kind it holds**, which is the seam the second cut
//! left. Two issuers can both write `membership`; one issuer's `membership` over a Space and over a
//! section are two admissions; two signed heads can share a revision and disagree. ⇒ a leaf is
//! `(issuer, kind, scope)`, its evidence is `(collection, head name, revision)`, and all six are in
//! the commitment. A head is proved against the leaf's **own** issuer by
//! [`crate::verified_family_head`] — never against the Space's authority, which is a different account
//! and a different question.
//!
//! ⛔⛔ There is no constructor that takes a value. A caller that could type a generation could seal an
//! object under a stale one, wrap it to the members it preferred, and present it as current. ⛔⛔ And
//! *which* collection is a family is not the caller's either: [`audience_snapshot`] takes
//! [`VerifiedFamilyHead`] values, built from [`crate::ClaimFamily`], whose only producer is
//! crate-internal until [[Q34]] names a record layout — so this producer is **unreachable outside this
//! crate today**, deliberately, exactly as [`crate::verified_coverage`] is.
//!
//! ## ⛔⛔ What a re-key does and does not do
//!
//! Wrapping the next generation to a smaller set of devices ends **future** access and reaches nothing
//! already opened. A plaintext somebody lawfully decrypted has been decrypted; a content key they hold
//! stays held; the wraps that were published stay published. ⇒ there is no function in this module
//! that takes access back, and a surface rendering a re-key as *unshared* is lying on this module's
//! behalf. Same sentence as [`crate::VerifiedRevocation`], the Channel's leave semantics, and
//! [`wisy_protocol::envelope`]'s own header.
//!
//! ## ⛔⛔ Sealing is two phases, because the one-phase producer could not compose
//!
//! An attachment's manifest belongs **inside** the object's sealed body and is built from the
//! object's content key and its locator. A producer that draws both and returns them *after* sealing
//! the body cannot reach that arrangement in any order — see [`ObjectDraft`], which is the whole of
//! why the shape changed. ⇒ [`begin_object`] checks the authority and draws the pair;
//! [`ObjectDraft::finish`] takes the assembled body and consumes the draft.
//!
//! ⛔⛔ **And what `finish` hands back is an opener's capability, not a sealer's.** A
//! [`ContentKey`] cannot seal anything — see its own header — so a member who unwrapped one cannot
//! publish a new object under a key the audience already holds.
//!
//! ## ⚠⚠ Missing a wrap is not being refused
//!
//! [`RecipientStanding::NotAdmitted`] is reachable **only** from [`crate::Verdict::NotAdmitted`], and
//! [`Distribution`] is a separate answer to a separate question. A recipient with no wrap yet is
//! `Admitted` and `Partial`; a reader that folded the two would tell somebody they had been excluded
//! because a sealer had not finished writing.

use wisy_protocol::attachment::{
    AttachmentDescriptor, AttachmentRefusal, AttachmentSealer, PrivateManifest, SealedAttachment,
};
use wisy_protocol::authz::{AuthzRefusal, Predicate, Scope};
use wisy_protocol::device::{DeviceKeyPackage, DeviceKeyPair, DeviceRefusal};
use wisy_protocol::envelope::{
    decode_private_header, delivery_tag, open_body, open_private_header, private_header_bytes,
    wrap_content_key, ContentKey, EnvelopeBinding, EnvelopeDraft, EnvelopePurpose, EnvelopeRefusal,
    EnvelopeSuite, GenerationMark, OpenedHeader, PayloadRepresentation, SealedEnvelope, TargetRef,
    WrapBinding, WrappedContentKey, ENVELOPE_VERSION,
};
use wisy_protocol::renewal::{self, DeviceRenewal, RenewalRefusal};

use crate::authority::VerifiedAuthority;
use crate::family::VerifiedFamilyHead;
use crate::verdict::{audience_verdict, AudienceQuestion, Verdict};

use wisy_engine::VerifiedSigner;

/// Whether `outer` is a prefix of `inner` — containment over segments, one way only.
fn contains(outer: &[String], inner: &[String]) -> bool {
    outer.len() <= inner.len() && outer.iter().zip(inner).all(|(a, b)| a == b)
}

/// Why a recipient, a device list or a sealed object cannot be worked with.
///
/// ⚡ Four sources kept apart rather than flattened into one string, for
/// [`AuthzRefusal`]'s reason: *this account's device list is not admissible*, *its renewal evidence is
/// not*, *the key that attested it is retired* and *the question itself is wrong* are four different
/// facts, and only the last is about the person asking.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecipientRefusal {
    /// The key that attested this device list is one its account has already retired.
    ///
    /// ⚠ Deliberately not folded into [`RecipientRefusal::Devices`]: the packages may be perfectly
    /// sound, and what is wrong is that the account has moved on from the key that signed them.
    SignerRetired,
    /// The identity-signed device list is not admissible.
    Devices(DeviceRefusal),
    /// The renewal evidence beside it is not admissible.
    Renewals(RenewalRefusal),
    /// Something about the authorisation question is wrong.
    Question(AuthzRefusal),
    /// Something about the envelope is wrong.
    Envelope(EnvelopeRefusal),
    /// Something about an attachment sealed under this object is wrong.
    ///
    /// ⚠ Kept apart from [`RecipientRefusal::Envelope`] for the reason the other four are apart: *the
    /// file you offered is not the length that position holds* and *this envelope did not open* are
    /// two facts, and a caller that has to re-slice a file needs to be told which one it hit.
    Attachment(AttachmentRefusal),
}

impl RecipientRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    pub fn reason(&self) -> &'static str {
        match self {
            RecipientRefusal::SignerRetired => {
                "this device list was attested by a key its account has since retired"
            }
            RecipientRefusal::Devices(d) => d.reason(),
            RecipientRefusal::Renewals(r) => r.reason(),
            RecipientRefusal::Question(a) => a.reason(),
            RecipientRefusal::Envelope(e) => e.reason(),
            RecipientRefusal::Attachment(a) => a.reason(),
        }
    }
}

impl core::fmt::Display for RecipientRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

impl From<AuthzRefusal> for RecipientRefusal {
    fn from(a: AuthzRefusal) -> Self {
        RecipientRefusal::Question(a)
    }
}

impl From<EnvelopeRefusal> for RecipientRefusal {
    fn from(e: EnvelopeRefusal) -> Self {
        RecipientRefusal::Envelope(e)
    }
}

impl From<AttachmentRefusal> for RecipientRefusal {
    fn from(a: AttachmentRefusal) -> Self {
        RecipientRefusal::Attachment(a)
    }
}

// ---------------------------------------------------------------------------
// the audience generation
// ---------------------------------------------------------------------------

/// Which audience, at which re-keying, a content key belongs to — **every** family its admission
/// reads, at the revision each was proved at.
///
/// ⛔⛔ **Private fields, one producer, and no field of it is a value a caller chose.** See
/// [`audience_snapshot`].
///
/// ## ⚡⚡ Why a snapshot and not a number
///
/// The first cut was one membership head's revision. That is the whole answer only where admission
/// reads exactly one claim family, and the settled product reads several: membership, supporter, a
/// paid entitlement, a role, a label — combined with `AllOf` and `AnyOf`. Any one of them moving
/// changes who the next key may reach. ⇒ a generation taken from one head is a re-key that ignores the
/// others, and *ignores* means a lapsed supporter keeps receiving keys because the membership head
/// never moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudienceSnapshot {
    audience_id: String,
    policy_revision: u64,
    resource: Vec<String>,
    leaves: Vec<SnapshotLeaf>,
    commitment: String,
}

/// One leaf of a snapshot, in canonical order: **who** the policy reads, **what** it reads of them,
/// **where** it demands it, and the exact head that answered.
///
/// ⛔⛔ The first three fields are the leaf's *identity*, taken from the signed expression; the last
/// three are the *evidence*, taken from a [`VerifiedFamilyHead`]. Neither half is a caller's word.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SnapshotLeaf {
    issuer: String,
    kind: String,
    scope: Scope,
    collection: Vec<String>,
    head_id: String,
    revision: u64,
}

impl SnapshotLeaf {
    /// The canonical order, mirroring [`wisy_protocol::envelope::generation_commitment`]'s own.
    ///
    /// ⚠ Hand-written rather than derived because [`Scope`] is not [`Ord`], and a derive that
    /// silently ordered on a different tuple would put the marks in one order and the commitment in
    /// another.
    fn order(&self, other: &Self) -> core::cmp::Ordering {
        self.issuer
            .cmp(&other.issuer)
            .then_with(|| self.kind.cmp(&other.kind))
            .then_with(|| self.scope.path.cmp(&other.scope.path))
            .then_with(|| self.scope.actions.cmp(&other.scope.actions))
            .then_with(|| self.collection.cmp(&other.collection))
            .then_with(|| self.head_id.cmp(&other.head_id))
    }
}

impl AudienceSnapshot {
    /// The resolved audience's derived identity.
    pub fn audience_id(&self) -> &str {
        &self.audience_id
    }
    /// The revision of the innermost policy that decided it.
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
    /// The derived name of this generation — a commitment over every family it is made of.
    pub fn generation(&self) -> &str {
        &self.commitment
    }
    /// The head each leaf stands at, in the same canonical order the commitment took them in.
    pub fn marks(&self) -> Vec<GenerationMark> {
        self.leaves
            .iter()
            .map(|l| GenerationMark {
                head_id: l.head_id.clone(),
                revision: l.revision,
            })
            .collect()
    }

    /// The revisions alone, in that same order — what an ordering is actually compared on.
    pub fn revisions(&self) -> Vec<u64> {
        self.leaves.iter().map(|l| l.revision).collect()
    }
    /// What the audience governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
    /// How many families decide this audience's recipient set.
    ///
    /// ⓘ `0` is a real and honest answer: an audience admitting a named account re-keys when its
    /// **policy** changes and never otherwise, so it has no family to follow. See
    /// [`audience_snapshot`].
    pub fn family_count(&self) -> usize {
        self.leaves.len()
    }

    fn borrowed(&self) -> Vec<wisy_protocol::envelope::GenerationLeaf<'_>> {
        self.leaves.iter().map(borrow_leaf).collect()
    }

    /// What this audience's generation **would** be named if its families stood at `marks`.
    ///
    /// ⚡⚡ **This is what makes an ordering honest rather than assumed.** A reader holds the families
    /// (it resolved them) and an envelope holds only a commitment and its marks. Recomputing here and
    /// comparing against the header's commitment establishes that the marks really are the ones the
    /// sealer committed to and that they belong to *these* families — and only then does comparing
    /// them component-wise mean anything.
    fn name_for(&self, marks: &[GenerationMark]) -> Option<String> {
        if marks.len() != self.leaves.len() {
            return None;
        }
        let leaves: Vec<SnapshotLeaf> = self
            .leaves
            .iter()
            .zip(marks)
            .map(|(l, m)| SnapshotLeaf {
                head_id: m.head_id.clone(),
                revision: m.revision,
                ..l.clone()
            })
            .collect();
        let borrowed: Vec<_> = leaves.iter().map(borrow_leaf).collect();
        Some(wisy_protocol::envelope::generation_commitment(
            &self.audience_id,
            self.policy_revision,
            &borrowed,
        ))
    }
}

/// One claim leaf of a signed policy expression: **whose** word, of **what** kind, over **which**
/// scope.
///
/// ## ⛔⛔ Only `kind` was the lookup key, and three different statements shared it
///
/// | | what collapsed onto one key |
/// |---|---|
/// | two issuers both writing `membership` | one of them decided the generation and the other was never asked |
/// | one issuer's `membership` over a Space and over a section | one entry, so narrowing the scope did not re-key |
/// | a leaf naming a custom label from a moderation service | matched by anybody's `label` collection |
///
/// ⇒ the identity is all three, taken from the expression, and never a caller's choice of one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PolicyLeaf {
    issuer: String,
    kind: String,
    scope: Scope,
}

/// Every claim leaf an audience's admission reads, deduplicated on its **whole** identity, plus how
/// many named-account leaves it has.
///
/// ## ⛔⛔ The caller does not get to choose which branch counts
///
/// `AllOf` **and** `AnyOf` contribute every branch, and the difference between them is deliberately
/// not read here. A change in *any* branch of an `AnyOf` can change the recipient set — somebody who
/// qualified through the supporter branch stops qualifying, somebody new qualifies through it — so a
/// generation that followed only the branch a caller nominated would be a re-key that misses whichever
/// branch actually moved.
///
/// ⓘ `Account` contributes no family and is not an error: that leaf's recipient set is written in the
/// policy, so it moves when the **policy revision** moves and never otherwise. ⓘ `Anyone` under an
/// `AllOf` is a vacuous conjunct and is skipped; anywhere it can actually admit, it is
/// [`AuthzRefusal::PublicAudience`].
///
/// ⚡ **Deduplication is on the whole identity and nothing less.** The same leaf written twice in one
/// expression is one statement written twice; two leaves differing in issuer or in scope are two
/// statements, and folding them would be the very collapse this type exists to prevent.
fn admission_leaves(
    p: &Predicate,
    out: &mut Vec<PolicyLeaf>,
    accounts: &mut usize,
) -> Result<(), AuthzRefusal> {
    match p {
        // ⛔⛔ Not an error to be worked around and not an empty set: an audience anybody satisfies has
        // no recipient set to seal to, and the only honest thing to do with one is say so. Enumerating
        // "everybody" is not available and would not be a recipient list if it were.
        Predicate::Anyone => Err(AuthzRefusal::PublicAudience),
        Predicate::Account(_) => {
            *accounts += 1;
            Ok(())
        }
        Predicate::Claim {
            kind,
            issuer,
            scope,
        } => {
            let leaf = PolicyLeaf {
                issuer: issuer.clone(),
                kind: kind.clone(),
                scope: scope.clone(),
            };
            if !out.contains(&leaf) {
                out.push(leaf);
            }
            Ok(())
        }
        Predicate::AnyOf(branches) => {
            for b in branches {
                admission_leaves(b, out, accounts)?;
            }
            Ok(())
        }
        Predicate::AllOf(branches) => {
            for b in branches {
                // ⓘ `AllOf([Anyone, X])` is `X`. Skipping the conjunct here is the derivation, not a
                // special case — it admits nobody extra, so it decides nothing about the recipients.
                if matches!(b, Predicate::Anyone) {
                    continue;
                }
                admission_leaves(b, out, accounts)?;
            }
            Ok(())
        }
    }
}

fn borrow_leaf(l: &SnapshotLeaf) -> wisy_protocol::envelope::GenerationLeaf<'_> {
    wisy_protocol::envelope::GenerationLeaf {
        issuer: &l.issuer,
        kind: &l.kind,
        scope: &l.scope,
        collection: &l.collection,
        head_id: &l.head_id,
        revision: l.revision,
    }
}

/// Derive the current generation of one resolved audience — the **only** producer of
/// [`AudienceSnapshot`].
///
/// The audience's own signed expression says which claim families decide its recipient set; `evidence`
/// supplies a verified head for each. The commitment over all of them **is** the generation: anything
/// added, removed or re-issued in any of those collections moves a head, and a head that moves means
/// the next object draws a new key and is wrapped to a new set of devices.
///
/// ## ⛔⛔ Why a [`VerifiedFamilyHead`] and not just a head, and what it costs today
///
/// The first draft took a bare [`crate::VerifiedCollectionHead`] and checked only that its collection
/// was **inside** what the audience governs. That is not a proof that the head is a membership head —
/// it is a proof that it belongs to the same authority. ⇒ **any** governed collection of the Space
/// could be presented as the audience's generation: an articles head, an attachments head, a
/// collection nobody files anything into.
///
/// ⛔⛔ **And that same containment was, one round later, the thing standing in the way.** A policy
/// leaf names *whose word counts*, and the settled product's audiences read issuers who are not the
/// Space's founder: a payments account's entitlements, a moderation service's labels. Their
/// collections live in **their own** repositories, nowhere under the audience's resource path. ⇒ the
/// containment test is gone and what replaced it is stronger where it matters: the family's issuer is
/// compared against the **signed policy leaf**, and the head is proved to be that issuer's own by
/// [`crate::verified_family_head`], so *whose* collection this is no longer rests on a path at all.
///
/// ⚠⚠ **What that leaves open, stated rather than implied.** *Which* collection of the named issuer's
/// is still the family's word, which is [[Q34]] exactly where it already was — and one case rides
/// inside it that containment used to catch: an issuer who governs two Spaces could have a family
/// declared over the wrong one of them. A concrete record-family adapter derives the collection from
/// the resource and closes it; nothing short of that does.
///
/// A family is a statement about a **record layout**, which is exactly what Q34 has not ruled on, so
/// [`ClaimFamily::declared`](crate::ClaimFamily) is crate-internal and there is no public route to
/// one. ⇒ **this producer is unreachable outside this crate today**, and that is the honest state
/// rather than an oversight. Same ruling, same shape, as [`crate::verified_coverage`].
///
/// ## ⛔ What each refusal closes
///
/// | | |
/// |---|---|
/// | a leaf the audience reads with no family offered | [`AuthzRefusal::MissingEvidence`] — ⛔⛔ **the caller cannot skip one**, which is the whole reason the required set is derived rather than passed |
/// | a family the audience's policy does not read, by issuer **or** by kind | the same sentence, from the other side: it decides nothing here and may not pad the commitment |
/// | two families of one `(issuer, kind)` differing in collection, domain, head name or revision | [`AuthzRefusal::AmbiguousAuthority`] — ⛔⛔ a contest, **and listing order decides nothing** |
/// | ⛔⛔ two heads at the **same** revision with different derived names | the same — a rival a mark could never have separated |
/// | an expression anybody satisfies | [`AuthzRefusal::PublicAudience`] — there is no recipient set, and none can be invented |
///
/// ⓘ The domain and the head-over-the-family's-own-collection checks moved into
/// [`crate::verified_family_head`], where the issuer is checked, so that no path reaches this function
/// without them.
///
/// ⚠⚠ **The honest residual, and it is the one [`crate::HeadObservation`] already names.** A head
/// cannot see its own successor, so a reader on a first sight cannot know it is looking at the newest
/// generation. This function takes verified heads and says nothing about freshness — the caller decides
/// what to do with a `FirstSight`, and the reason it can decide is that the resolver told it.
pub fn audience_snapshot(
    audience: &crate::EffectiveAudience,
    evidence: &[VerifiedFamilyHead],
) -> Result<AudienceSnapshot, AuthzRefusal> {
    // ⛔⛔ **The leaves come from the audience's own signed expression, and one of them used to be a
    // constant.** An earlier cut compared a single family against `Primitive::Audience.claim_kind()` —
    // a token this crate chose, unrelated to what the policy reads — so adding or removing a member
    // would not have moved the head at all. A later cut read the kind from the expression and then
    // threw the issuer and the scope away, which is the same mistake one field narrower.
    let mut required: Vec<PolicyLeaf> = Vec::new();
    let mut accounts = 0usize;
    admission_leaves(audience.expression(), &mut required, &mut accounts)?;
    if required.is_empty() && accounts == 0 {
        return Err(AuthzRefusal::MissingEvidence(
            "an audience whose admission reads at least one account or claim family",
        ));
    }
    // ⛔ Evidence this audience's policy does not read decides nothing and may not enter the
    // commitment. The same sentence as a missing one, because it is the same mistake seen from the
    // other end: the offered set has to be exactly the read set. ⛔⛔ Matched on **issuer and kind**,
    // so one issuer's head cannot be spent on another issuer's leaf.
    for e in evidence {
        if !required
            .iter()
            .any(|l| l.issuer == e.issuer() && l.kind == e.kind())
        {
            return Err(AuthzRefusal::MissingEvidence(
                "a family of an issuer and claim kind this audience's own policy admits on",
            ));
        }
    }

    let mut leaves: Vec<SnapshotLeaf> = Vec::with_capacity(required.len());
    for leaf in &required {
        let mut offered = evidence
            .iter()
            .filter(|e| e.issuer() == leaf.issuer && e.kind() == leaf.kind);
        let Some(first) = offered.next() else {
            return Err(AuthzRefusal::MissingEvidence(
                "a verified head for every claim family this audience's policy admits on",
            ));
        };
        // ⛔⛔ Every rival, not the next one — the fault `88382f7` measured in the policy resolver.
        // ⓘ A duplicate agreeing on all four coordinates is one record served twice and is ordinary;
        //   two that disagree are two statements about who may read, and nothing here picks between
        //   them. ⛔⛔ `head_id` is in the comparison because two rival heads can share a revision, and
        //   a check that omitted it would call a contest a duplicate.
        if offered.any(|rival| {
            rival.collection() != first.collection()
                || rival.revision() != first.revision()
                || rival.head_id() != first.head_id()
                || rival.domain() != first.domain()
        }) {
            return Err(AuthzRefusal::AmbiguousAuthority);
        }
        leaves.push(SnapshotLeaf {
            issuer: leaf.issuer.clone(),
            kind: leaf.kind.clone(),
            scope: leaf.scope.clone(),
            collection: first.collection().to_vec(),
            head_id: first.head_id().to_string(),
            revision: first.revision(),
        });
    }
    // ⚡ Canonical before anything reads it, so two callers that fetched the same heads in different
    // orders hold the same snapshot and not merely the same information.
    leaves.sort_by(SnapshotLeaf::order);

    let mut snapshot = AudienceSnapshot {
        audience_id: audience.identity(),
        policy_revision: audience.revision(),
        resource: audience.resource().to_vec(),
        leaves,
        commitment: String::new(),
    };
    snapshot.commitment = wisy_protocol::envelope::generation_commitment(
        &snapshot.audience_id,
        snapshot.policy_revision,
        &snapshot.borrowed(),
    );
    Ok(snapshot)
}

// ---------------------------------------------------------------------------
// the recipient's devices
// ---------------------------------------------------------------------------

/// One account's device keys, **proved to be that account's** and admissible as a set.
///
/// ⛔ Private fields, one producer. The `identity_record_id` it carries is the snapshot every wrap is
/// bound to, so a caller able to type one could bind a wrap to a device list nobody published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDevices {
    did: String,
    identity_record_id: String,
    packages: Vec<DeviceKeyPackage>,
}

impl VerifiedDevices {
    /// Whose devices.
    pub fn did(&self) -> &str {
        &self.did
    }
    /// The identity record the list was read from — what a wrap is bound to.
    pub fn identity_record_id(&self) -> &str {
        &self.identity_record_id
    }
    /// Every key id a wrap may be addressed to at `now_ms`, sorted.
    pub fn live_key_ids_at(&self, now_ms: u64) -> Vec<String> {
        wisy_protocol::device::live_key_ids_at(&self.packages, now_ms)
    }
}

/// Verify one account's device list against its proved current signer — the **only** producer of
/// [`VerifiedDevices`].
///
/// ⛔⛔ **Current, not merely in the line.** A device list attested by a key the account has retired is
/// history: the account has since re-published, and wrapping to what a superseded record said is how a
/// device the owner meant to drop keeps receiving keys. ⓘ Renewed keys are resolved beside the list
/// rather than found in it — [`wisy_protocol::renewal`] — and a contested device carries no key by
/// construction, so it simply never becomes a recipient.
pub fn verified_devices(
    signer: &VerifiedSigner,
    packages: &[DeviceKeyPackage],
    renewals: &[DeviceRenewal],
) -> Result<VerifiedDevices, RecipientRefusal> {
    if !signer.is_current() {
        return Err(RecipientRefusal::SignerRetired);
    }
    wisy_protocol::device::verify_device_set(packages, signer.did(), signer.signing_public())
        .map_err(RecipientRefusal::Devices)?;
    let resolved = renewal::resolve(packages, renewals).map_err(RecipientRefusal::Renewals)?;
    let mut all = packages.to_vec();
    all.extend(resolved.keys);
    Ok(VerifiedDevices {
        did: signer.did().to_string(),
        identity_record_id: signer.identity_record_id().to_string(),
        packages: all,
    })
}

// ---------------------------------------------------------------------------
// the recipient token
// ---------------------------------------------------------------------------

/// A recipient the audience **admitted**, together with the devices a key may reach.
///
/// ⛔⛔ **Private fields, one producer, and the producer computes the verdict itself.** There is no
/// `AdmittedRecipient::new`, no `From<&str>`, and no constructor taking a boolean, a
/// [`wisy_protocol::authz::Predicate`] or a claim. See the module header for the full list of things
/// that must never become recipient authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedRecipient {
    did: String,
    identity_record_id: String,
    audience: AudienceSnapshot,
    live: Vec<DeviceKeyPackage>,
}

impl AdmittedRecipient {
    /// Who was admitted.
    pub fn did(&self) -> &str {
        &self.did
    }
    /// The identity record their device list was read from.
    pub fn identity_record_id(&self) -> &str {
        &self.identity_record_id
    }
    /// Which audience, at which generation.
    pub fn audience(&self) -> &AudienceSnapshot {
        &self.audience
    }
    /// Every device key a wrap must be addressed to, sorted.
    ///
    /// ⚡ Every one, never one per person. A member reading on their phone and their laptop is two
    /// recipients of one key, and a sealer that addressed *the member* would deliver to whichever
    /// device it happened to pick.
    pub fn key_ids(&self) -> Vec<String> {
        self.live.iter().map(|p| p.key_id.clone()).collect()
    }
}

/// Where one recipient stands with respect to one audience generation.
///
/// ⚠⚠ **Four answers, and the difference between the last three is the whole of §4.** *No* is a
/// decision; *I could not decide* is an outage; *admitted with nowhere to deliver* is a person with no
/// current device. Rendering any of them as another is how an outage becomes an accusation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientStanding {
    /// Admitted, and there are devices to address.
    Admitted(AdmittedRecipient),
    /// Admitted, and no usable device package exists at this instant.
    ///
    /// ⛔ **Not a refusal.** The person is in the audience; they have no live key to receive on, which
    /// is a fact about their devices and says nothing about their standing.
    AdmittedWithoutUsableDevice {
        /// Who.
        did: String,
    },
    /// The audience decided no, with evidence complete enough to say so.
    ///
    /// ⛔⛔ Reachable **only** from [`Verdict::NotAdmitted`]. A missing wrap, an unreachable index and
    /// an empty device list all reach one of the other three.
    NotAdmitted,
    /// It could not be decided, and why.
    Undecided(AuthzRefusal),
}

/// Decide whether a subject may receive one audience generation's keys — the **only** producer of
/// [`AdmittedRecipient`].
///
/// ⛔ Three bindings are checked before the verdict, and each closes a way of asking the wrong
/// question:
///
/// | | |
/// |---|---|
/// | the evidence is about the account whose devices these are | else a claim about one person addresses another's laptop |
/// | the generation was taken over **this** audience | else a stale generation is presented as current |
/// | the devices are that same account's | ⓘ already true by construction, and asserted |
pub fn recipient_standing(
    q: &AudienceQuestion,
    generation: &AudienceSnapshot,
    devices: &VerifiedDevices,
    now_ms: u64,
) -> RecipientStanding {
    if q.evidence.subject() != devices.did() {
        return RecipientStanding::Undecided(AuthzRefusal::WrongSubject);
    }
    if q.audience.identity() != generation.audience_id
        || q.audience.revision() != generation.policy_revision
    {
        return RecipientStanding::Undecided(AuthzRefusal::MissingEvidence(
            "a generation taken over the audience this question was asked under",
        ));
    }
    match audience_verdict(q) {
        Verdict::NotAdmitted => RecipientStanding::NotAdmitted,
        Verdict::Undecided(r) => RecipientStanding::Undecided(r),
        Verdict::Admitted => {
            let mut live: Vec<DeviceKeyPackage> = devices
                .packages
                .iter()
                .filter(|p| p.is_live_at(now_ms))
                .cloned()
                .collect();
            if live.is_empty() {
                return RecipientStanding::AdmittedWithoutUsableDevice {
                    did: devices.did.clone(),
                };
            }
            // ⓘ Sorted so two sealers holding the same list produce the same recipient order, which is
            // what keeps a distribution comparable across machines.
            live.sort_by(|a, b| a.key_id.cmp(&b.key_id));
            RecipientStanding::Admitted(AdmittedRecipient {
                did: devices.did.clone(),
                identity_record_id: devices.identity_record_id.clone(),
                audience: generation.clone(),
                live,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// the sealed object
// ---------------------------------------------------------------------------

/// One sealed object, **as somebody who sealed it or opened it holds it**: the published envelope and
/// the private header that came out of it.
///
/// ## ⛔⛔ Holding one of these is proof of holding the content key
///
/// There is no public constructor and no way to assemble one from parts a caller was handed. Its two
/// producers are [`ObjectDraft::finish`] — reached through [`begin_object`] / [`begin_evidence`] or
/// their [`seal_object`] / [`seal_evidence`] convenience forms, all of which take an authority, a
/// derived generation and a proved author — and [`open_envelope`], which needs the key. ⇒ a relay
/// never holds a
/// `SealedObject` — it holds [`published_bytes`], which is a different and much shorter list.
///
/// ## ⛔⛔ What the relay actually gets, and what it does not
///
/// | in the clear | sealed |
/// |---|---|
/// | format version, cipher suite, a **drawn** per-envelope locator | issuer, resource path, object id and revision |
/// | two nonces and two ciphertexts | audience identity, its policy revision and its generation |
/// | one wrap per addressed device, each under a per-envelope label | representation, author, and the exact target |
///
/// ⚡⚡ **The locator is drawn and derived from nothing**, so two objects of one audience share no
/// value at all in the clear — which is Q40's ruling and the reason none of the right-hand column is
/// on the left. ⓘ The audience was already named by a **commitment** over its policy chain, so the
/// expression itself never leaves even to an opener who is not in it.
///
/// ⛔⛔ **Nothing derived from the plaintext is anywhere either**, which is the stronger rule and the
/// one the first draft broke separately: it carried an unkeyed digest of the body, which is a verifier
/// for guesses in the hands of anybody who can read the published bytes. See
/// [`wisy_protocol::envelope`]'s module header.
///
/// ## ⚠⚠ The residuals, stated rather than implied
///
/// What is left in the clear **of this envelope** is the shape of the traffic: that it exists, roughly
/// how long its body is, and how many devices were addressed. ⇒ a relay counting wraps learns the
/// *size* of an audience without learning a member of it. Padding is the only answer to that and is not
/// built here.
///
/// ⛔⛔ **And the left-hand column above is this envelope's, not the network's.** [`published_bytes`]
/// knows nothing about the record that will carry it, which on AT Protocol names a repository DID, a
/// collection and an rkey. ⇒ *a relay sees only a version, a suite and a random locator* is **not a
/// sentence this layer may say** — the full metadata surface waits on [[Q34]]'s schema and filing rule,
/// and end-to-end traffic privacy is unproved until both exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedObject {
    envelope: SealedEnvelope,
    header: OpenedHeader,
}

impl SealedObject {
    /// The bytes a relay may hold.
    pub fn envelope(&self) -> &SealedEnvelope {
        &self.envelope
    }
    /// The private coordinates — **never** to be published beside the envelope.
    pub fn header(&self) -> &OpenedHeader {
        &self.header
    }
}

/// What a caller says about the object being sealed.
///
/// ⓘ Plain borrowed fields: these are the object's own coordinates, and every one of them is bound
/// into the metadata, so a wrong value produces a ciphertext that opens nowhere rather than one that
/// opens somewhere it should not.
pub struct ObjectRef<'a> {
    /// The exact resource path, outermost segment first.
    pub resource: &'a [String],
    /// The object's immutable identity.
    pub object_id: &'a str,
    /// The object's immutable revision.
    pub revision: u64,
    /// Whether the plaintext is the body or a reference to one.
    pub representation: PayloadRepresentation,
}

/// What a caller says about the statement whose evidence is being sealed.
pub struct EvidenceRef<'a> {
    /// The exact resource path the statement was made inside.
    pub resource: &'a [String],
    /// The statement's own derived identity.
    pub report_id: &'a str,
    /// Its revision.
    pub revision: u64,
    /// The exact thing it is about.
    pub target: TargetRef<'a>,
    /// Whether the evidence is inline or a reference to stored content.
    pub representation: PayloadRepresentation,
}

/// A target, kept whole across the two phases.
///
/// ⚡ Owned rather than borrowed because a draft outlives the call that made it, and because the
/// **whole** target has to survive: an evidence draft whose target could be re-stated at
/// [`finish`](ObjectDraft::finish) would be one ciphertext presented as evidence about two things.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedTarget {
    uri: String,
    cid: String,
    revision: u64,
}

/// One object between `begin` and `finish` — **the key and the locator exist, the body does not
/// yet.**
///
/// ## ⛔⛔ Why the producer had to become two phases
///
/// An attachment's manifest travels inside the object's sealed body and is built from the object's
/// content key and its envelope locator. The old one-shot producer drew both and returned them
/// **after** sealing the body, so the arrangement [`wisy_protocol::attachment`] describes could not
/// actually be reached: a manifest built from the returned pair had nowhere to go, and re-sealing to
/// make room drew a new pair the manifest no longer named.
///
/// ⇒ [`begin_object`] / [`begin_evidence`] check the authority, the audience and the author, then
/// draw the key and the locator; attachments are sealed against them; their
/// [`PrivateManifest`] values are placed in the plaintext the caller assembles; and
/// [`finish`](Self::finish) seals that plaintext and consumes the draft.
///
/// ## ⛔⛔ One-shot, and every part of that is a compile error rather than a rule
///
/// | | |
/// |---|---|
/// | finishing twice | [`finish`](Self::finish) takes `self` by value |
/// | attaching after finishing | the draft is gone |
/// | moving a draft onto another object's coordinates | the coordinates were fixed at `begin` and there is no setter |
/// | sealing a second object under this key | the key is never handed out until `finish`, and what `finish` returns is an **opener's** capability — see [`ContentKey`] |
///
/// ⓘ The whole draft is `#[must_use]`: a draft that is built and dropped has drawn a key and a
/// locator and sealed nothing, which is always a mistake worth a warning.
#[must_use = "a draft that is never finished has drawn a key and sealed nothing"]
pub struct ObjectDraft {
    draft: EnvelopeDraft,
    issuer: String,
    audience: AudienceSnapshot,
    author: String,
    purpose: EnvelopePurpose,
    resource: Vec<String>,
    object_id: String,
    revision: u64,
    representation: PayloadRepresentation,
    target: Option<OwnedTarget>,
}

impl core::fmt::Debug for ObjectDraft {
    /// ⚠⚠ Hand-written, because a derived one reaches the content key inside [`EnvelopeDraft`].
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ObjectDraft")
            .field("envelopeId", &self.draft.envelope_id())
            .field("objectId", &self.object_id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

#[allow(clippy::too_many_arguments)]
fn begin(
    authority: &VerifiedAuthority,
    audience: &AudienceSnapshot,
    author: &VerifiedSigner,
    purpose: EnvelopePurpose,
    resource: &[String],
    object_id: &str,
    revision: u64,
    representation: PayloadRepresentation,
    target: Option<TargetRef<'_>>,
) -> Result<ObjectDraft, RecipientRefusal> {
    // ⛔ The authority has to govern the place the object sits in, or this is somebody signing over a
    // resource they were never given.
    if !authority.governs(resource) {
        return Err(AuthzRefusal::ScopeNotNarrowed.into());
    }
    // ⛔⛔ And the audience has to be the audience **of that place**. Without this a Space's audience
    // could be spent on an object in a section that resolved its own, narrower one.
    if !contains(audience.resource(), resource) {
        return Err(AuthzRefusal::ScopeNotNarrowed.into());
    }
    // ⛔ A retired key may not author a new statement — [`crate::historically_signed`]'s rule, and the
    // same one every producer in [`crate::artefact`] keeps.
    if !author.is_current() {
        return Err(RecipientRefusal::SignerRetired);
    }
    // ⛔⛔ **Every check above happens before a single value is drawn**, so a refusal costs no
    // randomness and — more to the point — a caller that was going to be refused never gets a locator
    // it could go and reserve a filing slot under.
    Ok(ObjectDraft {
        // ⛔⛔ **Drawn here, and there is no argument for either.** A content key or a locator a caller
        // supplied would be a caller's opportunity to reuse one across two objects, two revisions or
        // two audiences — and the whole of *a generation change means a new key* would be a
        // convention.
        draft: EnvelopeDraft::begin()?,
        issuer: authority.did().to_string(),
        audience: audience.clone(),
        author: author.did().to_string(),
        purpose,
        resource: resource.to_vec(),
        object_id: object_id.to_string(),
        revision,
        representation,
        target: target.map(|t| OwnedTarget {
            uri: t.uri.to_string(),
            cid: t.cid.to_string(),
            revision: t.revision,
        }),
    })
}

impl ObjectDraft {
    /// This object's drawn locator — what its attachments are sealed under.
    ///
    /// ⓘ Available before the body exists, which is the whole point of the split.
    pub fn envelope_id(&self) -> &str {
        self.draft.envelope_id()
    }

    /// Which audience, at which generation, this object will be sealed for.
    pub fn audience(&self) -> &AudienceSnapshot {
        &self.audience
    }

    /// Seal a whole file under this object, in one call.
    ///
    /// ⓘ The returned [`SealedAttachment`] carries the chunks to publish and a [`PrivateManifest`] to
    /// place in the body this draft has not taken yet.
    pub fn seal_attachment(
        &self,
        chunk_size: u64,
        descriptor: &AttachmentDescriptor,
        plaintext: &[u8],
    ) -> Result<SealedAttachment, RecipientRefusal> {
        Ok(self
            .draft
            .seal_attachment(chunk_size, descriptor, plaintext)?)
    }

    /// Start sealing a file under this object chunk by chunk — the streaming and resumable form.
    ///
    /// ⚡ Retrying or re-sealing a position is safe **within this draft's life**, because every chunk
    /// nonce is drawn. ⛔ Resume across a process restart is still not offered, and that is an owner
    /// decision rather than an omission — see [`AttachmentSealer`].
    pub fn attachment_sealer(
        &self,
        chunk_size: u64,
        plaintext_len: u64,
        descriptor: &AttachmentDescriptor,
    ) -> Result<AttachmentSealer, RecipientRefusal> {
        Ok(self
            .draft
            .attachment_sealer(chunk_size, plaintext_len, descriptor)?)
    }

    /// Write the manifest for a streaming sealer of **this** draft.
    ///
    /// ⛔⛔ A sealer belonging to another draft is [`AttachmentRefusal::NotThisEnvelope`], refused
    /// before the cipher — so a body can never be sealed over a manifest this object does not own.
    pub fn manifest_of(
        &self,
        sealer: &AttachmentSealer,
    ) -> Result<PrivateManifest, RecipientRefusal> {
        Ok(self.draft.manifest_of(sealer)?)
    }

    /// Seal the assembled body and hand back the object with the key its wraps distribute.
    ///
    /// ⛔ Consuming: this is the one-shot rule, and see the type header for what each half of it
    /// closes.
    pub fn finish(self, plaintext: &[u8]) -> Result<(SealedObject, ContentKey), RecipientRefusal> {
        let audience_id = self.audience.audience_id().to_string();
        let marks = self.audience.marks();
        let target = self.target.as_ref().map(|t| TargetRef {
            uri: &t.uri,
            cid: &t.cid,
            revision: t.revision,
        });
        let binding = EnvelopeBinding {
            v: ENVELOPE_VERSION,
            suite: EnvelopeSuite::AesGcmHybridV1,
            purpose: self.purpose,
            issuer: &self.issuer,
            resource: &self.resource,
            object_id: &self.object_id,
            revision: self.revision,
            audience_id: &audience_id,
            policy_revision: self.audience.policy_revision(),
            generation: self.audience.generation(),
            generation_marks: &marks,
            representation: self.representation,
            author: &self.author,
            target,
        };
        // ⓘ The sealer reads its own header back through the decoder rather than keeping a second copy
        //   of the fields. One field list, one encoding, and the round trip is free — the bytes are
        //   already in hand.
        let header = decode_private_header(&private_header_bytes(&binding)?)?;
        let (envelope, key) = self.draft.finish(&binding, plaintext)?;
        Ok((SealedObject { envelope, header }, key))
    }
}

/// Begin an object — **checks the authority, then draws this object's key and locator.**
///
/// ⇒ attachments sealed on the returned draft belong to the object that has not been sealed yet, and
/// their manifests can therefore go inside its body. See [`ObjectDraft`].
pub fn begin_object(
    authority: &VerifiedAuthority,
    audience: &AudienceSnapshot,
    author: &VerifiedSigner,
    object: &ObjectRef,
) -> Result<ObjectDraft, RecipientRefusal> {
    begin(
        authority,
        audience,
        author,
        EnvelopePurpose::Object,
        object.resource,
        object.object_id,
        object.revision,
        object.representation,
        None,
    )
}

/// Begin evidence attached to a statement, for a **separate** audience.
///
/// ⛔⛔ **The audience is the moderation audience's, and being able to manage a place is not being in
/// it.** Whoever governs the resource still cannot open this unless [`recipient_standing`] admits them
/// under the audience whose generation was used — there is no branch anywhere in this module that lets
/// an issuer, a founder or an authority read past a verdict. ⓘ That is why this function takes an
/// [`AudienceSnapshot`] like every other and has no privileged path.
///
/// ⚡ One primitive, not a second cipher: the only difference from [`begin_object`] is
/// [`EnvelopePurpose::Evidence`] in the authenticated metadata and a bound target. That tag is what
/// stops an evidence ciphertext being presented as an ordinary object of the same place — and both the
/// purpose and the target are fixed **here**, at `begin`, so a draft cannot be finished as something
/// else.
pub fn begin_evidence(
    authority: &VerifiedAuthority,
    audience: &AudienceSnapshot,
    reporter: &VerifiedSigner,
    evidence: &EvidenceRef,
) -> Result<ObjectDraft, RecipientRefusal> {
    begin(
        authority,
        audience,
        reporter,
        EnvelopePurpose::Evidence,
        evidence.resource,
        evidence.report_id,
        evidence.revision,
        evidence.representation,
        Some(evidence.target),
    )
}

/// Seal an object with no attachments — **the convenience form, and it is exactly `begin` then
/// `finish`.**
///
/// ⓘ Not a second path: it has no branch of its own, so the format it produces is the two-phase
/// format by construction rather than by a test that has to be kept honest. ⚠ It is kept because most
/// objects have no attachment and should not have to say so.
pub fn seal_object(
    authority: &VerifiedAuthority,
    audience: &AudienceSnapshot,
    author: &VerifiedSigner,
    object: &ObjectRef,
    plaintext: &[u8],
) -> Result<(SealedObject, ContentKey), RecipientRefusal> {
    begin_object(authority, audience, author, object)?.finish(plaintext)
}

/// Seal evidence with no attachments — the convenience form over [`begin_evidence`].
pub fn seal_evidence(
    authority: &VerifiedAuthority,
    audience: &AudienceSnapshot,
    reporter: &VerifiedSigner,
    evidence: &EvidenceRef,
    plaintext: &[u8],
) -> Result<(SealedObject, ContentKey), RecipientRefusal> {
    begin_evidence(authority, audience, reporter, evidence)?.finish(plaintext)
}

/// Open an envelope's private header — **the first thing a reader does after unwrapping, and the only
/// way to reach any coordinate at all.**
///
/// ⛔⛔ A reader holding the published bytes and no key learns the format version and nothing else. It
/// cannot say which audience this is for, which generation, who wrote it, where it sits or what it is
/// about, and it therefore cannot decide [`EnvelopeStanding`] either — that decision moved behind the
/// key with the fields it is made of.
///
/// ⛔ An envelope written to a rule this build does not implement is refused **here**, as
/// [`EnvelopeRefusal::UnsupportedVersion`], from the public bytes and before the cipher is touched.
/// That is why [`EnvelopeStanding`] has no *unsupported* variant: the sentence belongs where it can be
/// said without a key.
pub fn open_envelope(
    envelope: &SealedEnvelope,
    key: &ContentKey,
) -> Result<SealedObject, RecipientRefusal> {
    let header = open_private_header(key, envelope)?;
    Ok(SealedObject {
        envelope: envelope.clone(),
        header,
    })
}

/// Open a sealed object's body against the header it was sealed beside.
pub fn open_object(sealed: &SealedObject, key: &ContentKey) -> Result<Vec<u8>, RecipientRefusal> {
    Ok(open_body(key, &sealed.envelope, &sealed.header)?)
}

// ---------------------------------------------------------------------------
// wrapping
// ---------------------------------------------------------------------------

/// The wrap context, from what a **recipient** can know before it holds anything.
///
/// ⛔⛔ Every field is either in the published bytes or is the recipient's own proved fact about
/// itself. That is a requirement rather than a description: a recipient derives this *before* it holds
/// the content key, so a private coordinate here would have to be published to be usable — which is
/// the correlation Q40 removed.
fn wrap_binding<'a>(
    envelope: &'a SealedEnvelope,
    digest: &'a str,
    did: &'a str,
    identity_record_id: &'a str,
    key_id: &'a str,
) -> WrapBinding<'a> {
    WrapBinding {
        v: envelope.v,
        suite: envelope.suite,
        envelope_id: &envelope.envelope_id,
        envelope_digest: digest,
        recipient: did,
        identity_record_id,
        key_id,
    }
}

/// Wrap one object's content key to **every** live device of one admitted recipient.
///
/// ⛔⛔ **The recipient argument is the authority, and it cannot be typed out.** See the module header.
///
/// ⛔ Refuses when the sealed object and the recipient were admitted under different audiences or
/// different generations — the one way a caller holding two honest values could produce a wrap that
/// hands a key across a re-key.
///
/// ⚡ A revoked, retired or expired device is simply not in [`AdmittedRecipient`], so it receives
/// nothing here — an absence by construction rather than a filter somebody has to remember. ⚠⚠ What it
/// cannot do is take back a key such a device already received: those wraps are published and
/// permanent, and revocation is *no further wraps*, never *unshared*.
pub fn wrap_for_recipient(
    recipient: &AdmittedRecipient,
    sealed: &SealedObject,
    key: &ContentKey,
) -> Result<Vec<WrappedContentKey>, RecipientRefusal> {
    if sealed.header.audience_id() != recipient.audience.audience_id
        || sealed.header.generation() != recipient.audience.commitment
        || sealed.header.policy_revision() != recipient.audience.policy_revision
    {
        return Err(AuthzRefusal::Superseded {
            by: recipient.audience.commitment.clone(),
        }
        .into());
    }
    let digest = sealed.envelope.digest();
    let mut out = Vec::with_capacity(recipient.live.len());
    for package in &recipient.live {
        out.push(wrap_content_key(
            key,
            &package.ecdh_public,
            &package.mlkem_public,
            &wrap_binding(
                &sealed.envelope,
                &digest,
                &recipient.did,
                &recipient.identity_record_id,
                &package.key_id,
            ),
            &delivery_tag(key, &sealed.envelope.envelope_id, &package.key_id),
        )?);
    }
    Ok(out)
}

/// Take the content key out of the wrap addressed to one of this device's keys.
///
/// ## ⛔⛔ There is no public label to look it up by, and that is the cost Q40 was worth
///
/// A device key id is published in its owner's identity record, so a wrap carrying one let a relay
/// group a Space's envelopes by the set of devices addressed — an audience fingerprint under another
/// name. ⇒ the wraps of one envelope are **tried**, and the binding is the whole test: a wrap opens
/// exactly when it was made for this envelope, this account, this identity record and this key.
///
/// ⚠ The price is real and is stated rather than hidden: a reader does one hybrid unwrap per wrap in
/// the worst case, so finding a key in an audience of *n* devices costs *O(n)*. Every candidate label
/// this layer could publish instead is one a relay could recompute, because everything a label could
/// be made of is public — see [`delivery_tag`] for the one that is not, and why it does not help a
/// device that has opened nothing yet.
///
/// ⛔⛔ **Two wraps that both open are a contest and are never resolved by order.** Byte-identical
/// wraps are one record served twice, which is ordinary; two **different** wraps that both open for
/// this device are two statements about which key it is meant to hold, and nothing here picks — the
/// same sentence [`crate::current_audience_policy`] and [`crate::carriage`] already keep.
pub fn content_key_for_device(
    envelope: &SealedEnvelope,
    wraps: &[WrappedContentKey],
    me: &DeviceKeyPair,
    devices: &VerifiedDevices,
    key_id: &str,
) -> Result<ContentKey, RecipientRefusal> {
    let digest = envelope.digest();
    let binding = wrap_binding(
        envelope,
        &digest,
        &devices.did,
        &devices.identity_record_id,
        key_id,
    );
    let mut mine: Option<(&WrappedContentKey, ContentKey)> = None;
    for wrap in wraps {
        let Ok(opened) = wisy_protocol::envelope::unwrap_content_key(me, wrap, &binding) else {
            continue;
        };
        match &mine {
            None => mine = Some((wrap, opened)),
            Some((seen, _)) if *seen != wrap => return Err(AuthzRefusal::AmbiguousAuthority.into()),
            Some(_) => {}
        }
    }
    mine.map(|(_, key)| key)
        .ok_or_else(|| AuthzRefusal::MissingEvidence("a wrap addressed to this device key").into())
}

// ---------------------------------------------------------------------------
// what a reader can honestly say about a distribution
// ---------------------------------------------------------------------------

/// How far one recipient's keys have actually been written.
///
/// ⚠⚠ **A separate answer from [`RecipientStanding`], because it is a separate fact.** *This person may
/// read* and *this person has been given the means to* are two questions, and a sealer that is halfway
/// through writing wraps has made the second false while the first is true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Distribution {
    /// Every live device of this recipient has a wrap.
    Complete {
        /// The key ids covered, sorted.
        delivered: Vec<String>,
    },
    /// Some devices have a wrap and some do not.
    ///
    /// ⛔ **Not a failure, and it must not block the devices that are covered.** A phone enrolled a
    /// minute ago is exactly this state, and the laptop that already holds its wrap reads normally
    /// throughout.
    Partial {
        /// The key ids covered, sorted.
        delivered: Vec<String>,
        /// The key ids still owed one, sorted.
        awaiting: Vec<String>,
    },
    /// The recipient is admitted and has no live device to deliver to.
    NoUsableDevice,
}

/// What one recipient has actually been given, from the wraps a reader holds.
///
/// ⛔⛔ **It takes the content key, and that is the fix rather than an inconvenience.** The tag used to
/// be an unkeyed hash of the locator, the private header's bytes and the device key id — so anybody
/// who could *guess* the header could confirm the guess by recomputing it, which made the label a
/// verifier for the coordinates it was supposed to be hiding. It is derived from the content key now,
/// so computing one costs what reading the object costs.
///
/// ⚡ Who can still ask: a sealer, which is the case that matters, because a sealer holds no
/// recipient's private key and therefore could never have found its own wraps by trial. And a member
/// that has opened the envelope, auditing *which of my devices were actually delivered to* in one pass
/// instead of *n* hybrid unwraps.
///
/// ⛔ A conflicting pair of wraps for one device is [`AuthzRefusal::AmbiguousAuthority`], in both
/// listing orders.
pub fn distribution(
    recipient: &AdmittedRecipient,
    sealed: &SealedObject,
    key: &ContentKey,
    wraps: &[WrappedContentKey],
) -> Result<Distribution, RecipientRefusal> {
    let wanted = recipient.key_ids();
    if wanted.is_empty() {
        return Ok(Distribution::NoUsableDevice);
    }
    let mut delivered: Vec<String> = Vec::new();
    for key_id in &wanted {
        let tag = delivery_tag(key, &sealed.envelope.envelope_id, key_id);
        let mut addressed = wraps.iter().filter(|w| w.delivery_tag == tag);
        let Some(first) = addressed.next() else {
            continue;
        };
        // ⛔⛔ Every rival, not the next one — the fault `88382f7` measured in the policy resolver,
        // where a duplicate standing in front of a genuine contestant hid it.
        if addressed.any(|rival| rival != first) {
            return Err(AuthzRefusal::AmbiguousAuthority.into());
        }
        delivered.push(key_id.clone());
    }
    let awaiting: Vec<String> = wanted
        .iter()
        .filter(|k| !delivered.contains(k))
        .cloned()
        .collect();
    Ok(if awaiting.is_empty() {
        Distribution::Complete { delivered }
    } else {
        Distribution::Partial {
            delivered,
            awaiting,
        }
    })
}

/// Where one sealed envelope stands against the audience generation in force.
///
/// ⓘ *Corrupt* and *forged* are deliberately **not** variants here: this function holds no key, so it
/// cannot tell them from a wrong key. They are [`EnvelopeRefusal::NotOpenable`], answered by
/// [`open_object`], which is the only place that can honestly say it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeStanding {
    /// Sealed under the generation in force.
    Current,
    /// Sealed under an earlier generation of the same audience — **proved earlier**, not assumed.
    ///
    /// ⚠ **Still readable by whoever holds its key**, and that is not a defect: forward secrecy is a
    /// property of what the *next* generation is wrapped to, never of what an older ciphertext stops
    /// being.
    Superseded {
        /// The generation in force now.
        by_generation: String,
    },
    /// Sealed under a generation of this audience that this reader **cannot place** before or after
    /// the one it holds.
    ///
    /// ⛔⛔ **The honest residual of a many-family generation, and it is not a failure.** With one
    /// membership head there was a total order and *different* meant *older*. With several, two
    /// snapshots can each be ahead on a different family, and a reader whose own heads are behind sees
    /// an envelope from the future. Neither is *superseded*, and calling either one would be this
    /// function inventing an order the evidence does not carry.
    Unordered {
        /// The generation this reader holds.
        current: String,
    },
    /// Sealed for a different audience entirely.
    NotThisAudience,
}

/// Compare an **opened** envelope with the audience generation a reader has established.
///
/// ## ⛔⛔ Four answers, and reaching any of them costs a key
///
/// Every field this decision is made of — the audience identity and the generation — is inside the
/// private header since Q40, so a reader that has not unwrapped cannot say *not for me* any more than
/// it can say *for me*. ⇒ this takes a [`SealedObject`], which only [`open_envelope`] and the sealers
/// produce.
///
/// ## ⚡⚡ How an order survives a generation that is a commitment
///
/// A commitment has no order, and the marks beside it are the sealer's own claim. ⇒ the reader
/// **recomputes** the commitment its own families would have at those marks; if that reproduces the
/// header's, the marks are the ones the sealer committed to and they belong to these families. Only
/// then is a component-wise comparison a fact rather than a hope:
///
/// | | |
/// |---|---|
/// | a different policy revision, lower | [`EnvelopeStanding::Superseded`] — the policy revision is monotonic and both sides carry it |
/// | a different policy revision, higher | [`EnvelopeStanding::Unordered`] — this reader is the stale one |
/// | same revision, same commitment | [`EnvelopeStanding::Current`] |
/// | same revision, a **different number of leaves** | [`EnvelopeStanding::NotThisAudience`] — one expression cannot yield two leaf sets |
/// | same revision, every mark at or below and at least one strictly below | [`EnvelopeStanding::Superseded`] |
/// | anything else — marks that do not reproduce the commitment, a rival head at an equal revision, or two snapshots each ahead on a different family | [`EnvelopeStanding::Unordered`] |
///
/// ⓘ There is no *unsupported* variant. An envelope written to a rule this build does not implement is
/// refused by [`open_envelope`] as [`EnvelopeRefusal::UnsupportedVersion`], from the public bytes and
/// before a key is involved — which is a **stronger** placement of the sentence Q32.4 asked for, not a
/// weaker one: it is now sayable by a reader that holds nothing.
///
/// ⓘ *Corrupt* and *forged* are deliberately not variants either: this function holds no key, so it
/// cannot tell them from a wrong key. They are [`EnvelopeRefusal::NotOpenable`].
pub fn envelope_standing(sealed: &SealedObject, current: &AudienceSnapshot) -> EnvelopeStanding {
    let unordered = || EnvelopeStanding::Unordered {
        current: current.commitment.clone(),
    };
    let superseded = || EnvelopeStanding::Superseded {
        by_generation: current.commitment.clone(),
    };
    if sealed.header.audience_id() != current.audience_id {
        return EnvelopeStanding::NotThisAudience;
    }
    // ⚡ The policy revision is a counter one authority owns, so it *is* totally ordered — and a
    // different revision means a different expression, which means a different family set, which is
    // why the marks below are only compared within one revision.
    match sealed
        .header
        .policy_revision()
        .cmp(&current.policy_revision)
    {
        core::cmp::Ordering::Less => return superseded(),
        core::cmp::Ordering::Greater => return unordered(),
        core::cmp::Ordering::Equal => {}
    }
    if sealed.header.generation() == current.commitment {
        return EnvelopeStanding::Current;
    }
    let marks = sealed.header.generation_marks();
    // ⛔⛔ **A different number of leaves is a different audience, not an older one.** Within one
    // policy revision the expression is the same document, so the leaf set it yields is the same set.
    // Two sides that disagree about how many leaves there are are not looking at one audience, and
    // calling that `Superseded` would order two things that were never comparable.
    if marks.len() != current.leaves.len() {
        return EnvelopeStanding::NotThisAudience;
    }
    // ⛔⛔ **The marks are not believed until they reproduce the name.** Without this a sealer could
    // write a commitment of one generation beside the marks of another and be read as superseded — or
    // as current — on numbers nothing committed to. ⓘ It is also what catches a **rival head**: the
    // recomputation uses this reader's own `head_id`s, so an envelope sealed over a different head at
    // the same revision cannot reproduce the name, and lands in `Unordered` rather than being ordered
    // against a head nobody here has seen.
    match current.name_for(marks) {
        Some(name) if name == sealed.header.generation() => {}
        _ => return unordered(),
    }
    let mine = current.revisions();
    // ⛔⛔ **At or below is not behind — one has to be strictly below.** Every revision equal with a
    // different commitment means the names differ for a reason the revisions do not carry — a rival
    // head at the same position — and that is a contest, not an age. And a single revision above mine
    // makes the pair incomparable however far the rest are behind: each side is ahead on a different
    // family, which is the whole of why this is a partial order.
    let behind = marks.iter().zip(&mine).any(|(a, b)| a.revision < *b);
    let ahead = marks.iter().zip(&mine).any(|(a, b)| a.revision > *b);
    if behind && !ahead {
        superseded()
    } else {
        unordered()
    }
}

/// The **engine envelope's** public fields for one sealed object and its wraps.
///
/// ⛔⛔ **Rendered from the very fields the cipher reads, so this is the set rather than a second
/// description of it.** A test scans what this returns for the body, the audience identity, the
/// generation, the resource path, the author, the reporter, the target and every device key id — and
/// finds none of them.
///
/// ⚠⚠ **And that is a property of the envelope, not of the network.** The record that will carry these
/// bytes names a repository, a collection and a key, all visible to a server that never reads this
/// transcript. What a filing rule exposes is [[Q34]]'s to decide; **end-to-end traffic privacy is
/// unproved**, and padding and the visible wrap count are separate, open owner decisions.
pub fn published_bytes(sealed: &SealedObject, wraps: &[WrappedContentKey]) -> Vec<u8> {
    wisy_protocol::envelope::published_bytes(&sealed.envelope, wraps)
}
