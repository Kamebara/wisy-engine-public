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
//! ## ⚡⚡ The generation is derived, and that is what makes re-keying honest
//!
//! An audience can change in two ways and both have to move the key. The **policy** can change — a new
//! revision, a new expression, a different chain — and the **membership** can change without the policy
//! moving at all. ⇒ [`AudienceGeneration`] takes both from signed material and neither from a caller:
//! the audience's identity is a commitment over the derived names of its whole policy chain, and the
//! generation is the monotonic revision of a **signed collection head** over the audience's own
//! membership collection.
//!
//! ⛔⛔ There is no constructor that takes a number. A caller that could type a generation could seal
//! an object under a stale one, wrap it to the members it preferred, and present it as current.
//!
//! ⛔⛔ **And *which* head is the membership head is not the caller's either.** [`audience_generation`]
//! takes a [`crate::ClaimFamily`], whose only producer is crate-internal until [[Q34]] names a record
//! layout — so this producer is **unreachable outside this crate today**, deliberately, exactly as
//! [`crate::verified_coverage`] is. See that function for what the alternative would have allowed.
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
//! ## ⚠⚠ Missing a wrap is not being refused
//!
//! [`RecipientStanding::NotAdmitted`] is reachable **only** from [`crate::Verdict::NotAdmitted`], and
//! [`Distribution`] is a separate answer to a separate question. A recipient with no wrap yet is
//! `Admitted` and `Partial`; a reader that folded the two would tell somebody they had been excluded
//! because a sealer had not finished writing.

use wisy_protocol::authz::{AuthzRefusal, CoverageDomain, Predicate};
use wisy_protocol::device::{DeviceKeyPackage, DeviceKeyPair, DeviceRefusal};
use wisy_protocol::envelope::{
    decode_private_header, delivery_tag, open_body, open_private_header, private_header_bytes,
    seal_envelope, wrap_content_key, ContentKey, EnvelopeBinding, EnvelopePurpose, EnvelopeRefusal,
    EnvelopeSuite, OpenedHeader, PayloadRepresentation, SealedEnvelope, TargetRef, WrapBinding,
    WrappedContentKey, ENVELOPE_VERSION,
};
use wisy_protocol::renewal::{self, DeviceRenewal, RenewalRefusal};

use crate::authority::VerifiedAuthority;
use crate::coverage::ClaimFamily;
use crate::head::VerifiedCollectionHead;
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

// ---------------------------------------------------------------------------
// the audience generation
// ---------------------------------------------------------------------------

/// Which audience, at which re-keying, a content key belongs to.
///
/// ⛔⛔ **Private fields, one producer, and no field of it is a number a caller chose.** See
/// [`audience_generation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudienceGeneration {
    audience_id: String,
    policy_revision: u64,
    generation: u64,
    resource: Vec<String>,
}

impl AudienceGeneration {
    /// The resolved audience's derived identity.
    pub fn audience_id(&self) -> &str {
        &self.audience_id
    }
    /// The revision of the innermost policy that decided it.
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
    /// The membership head revision this key belongs to.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// What the audience governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
}

/// The one claim kind an audience's admission is decided by.
///
/// ⛔⛔ **An audience that reads two different kinds has no single membership family**, and picking
/// one of them would be this crate deciding which half of a Space's own policy governs its keys. ⇒
/// [`AuthzRefusal::AmbiguousAuthority`], which is the same sentence every other contest in this crate
/// gets. ⓘ `Anyone` and `Account` decide admission with no records at all, so there is nothing for a
/// generation to follow and the honest answer is that this audience does not re-key.
fn audience_claim_kind(p: &Predicate) -> Result<&str, AuthzRefusal> {
    match p {
        Predicate::Claim { kind, .. } => Ok(kind),
        Predicate::AllOf(branches) | Predicate::AnyOf(branches) => {
            let mut seen: Option<&str> = None;
            for branch in branches {
                let kind = audience_claim_kind(branch)?;
                match seen {
                    None => seen = Some(kind),
                    Some(first) if first != kind => return Err(AuthzRefusal::AmbiguousAuthority),
                    Some(_) => {}
                }
            }
            seen.ok_or(AuthzRefusal::MissingEvidence(
                "an audience whose admission reads a claim family",
            ))
        }
        Predicate::Anyone | Predicate::Account(_) => Err(AuthzRefusal::MissingEvidence(
            "an audience whose admission reads a claim family",
        )),
    }
}

/// Derive the current generation of one resolved audience — the **only** producer of
/// [`AudienceGeneration`].
///
/// `family` says which collection files this audience's membership, and `membership` is the signed
/// head over **that** collection. Its revision **is** the generation: a member added or removed moves
/// the head, and a head that moves means the next object draws a new key and is wrapped to a new set
/// of devices.
///
/// ## ⛔⛔ Why a [`ClaimFamily`] and not just a head, and what it costs today
///
/// The first draft took a bare [`VerifiedCollectionHead`] and checked only that its collection was
/// **inside** what the audience governs. That is not a proof that the head is a membership head — it is
/// a proof that it belongs to the same authority. ⇒ **any** governed collection of the Space could be
/// presented as the audience's generation: an articles head, an attachments head, a collection nobody
/// files anything into. The revision that re-keys an audience would then be a number the caller
/// selected by choosing which of the issuer's own heads to hand in — signed, and about something else.
///
/// A family is a statement about a **record layout**, which is exactly what [[Q34]] has not ruled on,
/// so [`ClaimFamily::declared`] is crate-internal and there is no public route to one. ⇒ **this
/// producer is unreachable outside this crate today**, and that is the honest state rather than an
/// oversight: the mechanism is verified and exercised, and it is not authoritative until a real record
/// family can be verified. Same ruling, same shape, as [`crate::verified_coverage`].
///
/// ⛔ Three checks, and each closes a different substitution:
///
/// | | |
/// |---|---|
/// | the family's kind is the kind **this audience's own signed policy admits on** | else the head that moves is not the head membership moves, and a removed member is never re-keyed away from |
/// | its domain is the whole collection | else a slice of the membership decides the generation |
/// | the head is over the family's **own** collection, and that collection is inside what the audience governs | else somebody else's head, or somebody else's Space |
///
/// ⚠⚠ **The honest residual, and it is the one [`crate::HeadObservation`] already names.** A head
/// cannot see its own successor, so a reader on a first sight cannot know it is looking at the newest
/// generation. This function takes a [`VerifiedCollectionHead`] and says nothing about freshness — the
/// caller decides what to do with a `FirstSight`, and the reason it can decide is that the resolver
/// told it.
pub fn audience_generation(
    audience: &crate::EffectiveAudience,
    family: &ClaimFamily,
    membership: &VerifiedCollectionHead,
) -> Result<AudienceGeneration, AuthzRefusal> {
    // ⛔⛔ **The kind comes from the audience's own signed expression, and it used to be a constant.**
    // The first draft compared it against `Primitive::Audience.claim_kind()` — a token this crate
    // chose, unrelated to what the policy reads. So a Space whose audience admits on a `membership`
    // claim could have its generation moved by a collection of `audience`-kind claims: the two sets
    // are different, and **adding or removing a member would then not move the head at all**. A
    // re-key that does not follow the membership is a removed member keeping their key, which is the
    // whole property the generation exists for.
    if family.kind() != audience_claim_kind(audience.expression())? {
        return Err(AuthzRefusal::MissingEvidence(
            "a family of the claim kind this audience's own policy admits on",
        ));
    }
    if !matches!(family.domain(), CoverageDomain::WholeCollection) {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    // ⛔⛔ Equality against the family, containment against the audience. A head merely *inside* the
    // family's collection is a narrower collection wearing the family's name.
    if membership.collection() != family.collection() {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    if !contains(audience.resource(), family.collection()) {
        return Err(AuthzRefusal::ScopeNotNarrowed);
    }
    Ok(AudienceGeneration {
        audience_id: audience.identity(),
        policy_revision: audience.revision(),
        generation: membership.revision(),
        resource: audience.resource().to_vec(),
    })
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
    audience: AudienceGeneration,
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
    pub fn audience(&self) -> &AudienceGeneration {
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
    generation: &AudienceGeneration,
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
/// producers are [`seal_object`] / [`seal_evidence`], which take an authority, a derived generation
/// and a proved author, and [`open_envelope`], which needs the key. ⇒ a relay never holds a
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
/// ## ⚠⚠ The residual, stated rather than implied
///
/// What is left in the clear is the **shape of the traffic**: that an envelope exists, roughly how
/// long its body is, and how many devices were addressed. ⇒ a relay counting wraps learns the *size*
/// of an audience without learning a member of it. Padding is the only answer to that and is not built
/// here.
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

#[allow(clippy::too_many_arguments)]
fn seal(
    authority: &VerifiedAuthority,
    audience: &AudienceGeneration,
    author: &VerifiedSigner,
    purpose: EnvelopePurpose,
    resource: &[String],
    object_id: &str,
    revision: u64,
    representation: PayloadRepresentation,
    target: Option<TargetRef<'_>>,
    plaintext: &[u8],
) -> Result<(SealedObject, ContentKey), RecipientRefusal> {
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

    let audience_id = audience.audience_id().to_string();
    let issuer = authority.did().to_string();
    let author_did = author.did().to_string();
    let binding = EnvelopeBinding {
        v: ENVELOPE_VERSION,
        suite: EnvelopeSuite::AesGcmHybridV1,
        purpose,
        issuer: &issuer,
        resource,
        object_id,
        revision,
        audience_id: &audience_id,
        policy_revision: audience.policy_revision(),
        generation: audience.generation(),
        representation,
        author: &author_did,
        target,
    };
    // ⛔⛔ **Drawn here, and there is no argument for it.** A content key a caller supplied would be a
    // caller's opportunity to reuse one across two objects, two revisions or two audiences — and the
    // whole of *a generation change means a new key* would be a convention.
    let key = ContentKey::draw()?;
    let envelope = seal_envelope(&key, &binding, plaintext)?;
    // ⓘ The sealer reads its own header back through the decoder rather than keeping a second copy of
    //   the fields. One field list, one encoding, and the round trip is free — the bytes are already
    //   in hand.
    let header = decode_private_header(&private_header_bytes(&binding)?)?;
    Ok((SealedObject { envelope, header }, key))
}

/// Seal an object's own content for an audience.
pub fn seal_object(
    authority: &VerifiedAuthority,
    audience: &AudienceGeneration,
    author: &VerifiedSigner,
    object: &ObjectRef,
    plaintext: &[u8],
) -> Result<(SealedObject, ContentKey), RecipientRefusal> {
    seal(
        authority,
        audience,
        author,
        EnvelopePurpose::Object,
        object.resource,
        object.object_id,
        object.revision,
        object.representation,
        None,
        plaintext,
    )
}

/// Seal evidence attached to a statement, for a **separate** audience.
///
/// ⛔⛔ **The audience is the moderation audience's, and being able to manage a place is not being in
/// it.** Whoever governs the resource still cannot open this unless
/// [`recipient_standing`] admits them under the audience whose generation was used — there is no branch
/// anywhere in this module that lets an issuer, a founder or an authority read past a verdict. ⓘ That
/// is why this function takes an [`AudienceGeneration`] like every other and has no privileged path.
///
/// ⚡ One primitive, not a second cipher: the only difference from [`seal_object`] is
/// [`EnvelopePurpose::Evidence`] in the authenticated metadata and a bound target. That tag is what
/// stops an evidence ciphertext being presented as an ordinary object of the same place.
pub fn seal_evidence(
    authority: &VerifiedAuthority,
    audience: &AudienceGeneration,
    reporter: &VerifiedSigner,
    evidence: &EvidenceRef,
    plaintext: &[u8],
) -> Result<(SealedObject, ContentKey), RecipientRefusal> {
    seal(
        authority,
        audience,
        reporter,
        EnvelopePurpose::Evidence,
        evidence.resource,
        evidence.report_id,
        evidence.revision,
        evidence.representation,
        Some(evidence.target),
        plaintext,
    )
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
        || sealed.header.generation() != recipient.audience.generation
        || sealed.header.policy_revision() != recipient.audience.policy_revision
    {
        return Err(AuthzRefusal::Superseded {
            by: recipient.audience.generation.to_string(),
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
            &delivery_tag(
                &sealed.header,
                &sealed.envelope.envelope_id,
                &package.key_id,
            ),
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
/// ⚡⚡ **Answerable by somebody who has opened the envelope, and by nobody else.** The wraps carry a
/// [`delivery_tag`] taken over the private header's own bytes, so a caller that can compute the tags
/// can audit delivery in one pass — and a relay holding the published bytes and every published device
/// key can compute nothing. ⇒ this takes the whole [`SealedObject`], not a bag of wraps.
///
/// ⛔ A conflicting pair of wraps for one device is [`AuthzRefusal::AmbiguousAuthority`], in both
/// listing orders.
pub fn distribution(
    recipient: &AdmittedRecipient,
    sealed: &SealedObject,
    wraps: &[WrappedContentKey],
) -> Result<Distribution, RecipientRefusal> {
    let wanted = recipient.key_ids();
    if wanted.is_empty() {
        return Ok(Distribution::NoUsableDevice);
    }
    let mut delivered: Vec<String> = Vec::new();
    for key_id in &wanted {
        let tag = delivery_tag(&sealed.header, &sealed.envelope.envelope_id, key_id);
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
    /// Sealed under an earlier generation of the same audience.
    ///
    /// ⚠ **Still readable by whoever holds its key**, and that is not a defect: forward secrecy is a
    /// property of what the *next* generation is wrapped to, never of what an older ciphertext stops
    /// being.
    Superseded {
        /// The generation in force now.
        by_generation: u64,
    },
    /// Sealed for a different audience entirely.
    NotThisAudience,
}

/// Compare an **opened** envelope with the audience generation a reader has established.
///
/// ## ⛔⛔ Three answers, and reaching any of them costs a key
///
/// Every field this decision is made of — the audience identity and the generation — is inside the
/// private header since Q40, so a reader that has not unwrapped cannot say *not for me* any more than
/// it can say *for me*. ⇒ this takes a [`SealedObject`], which only [`open_envelope`] and the sealers
/// produce.
///
/// ⓘ There is no *unsupported* variant. An envelope written to a rule this build does not implement is
/// refused by [`open_envelope`] as [`EnvelopeRefusal::UnsupportedVersion`], from the public bytes and
/// before a key is involved — which is a **stronger** placement of the sentence Q32.4 asked for, not a
/// weaker one: it is now sayable by a reader that holds nothing.
///
/// ⓘ *Corrupt* and *forged* are deliberately not variants either: this function holds no key, so it
/// cannot tell them from a wrong key. They are [`EnvelopeRefusal::NotOpenable`].
pub fn envelope_standing(sealed: &SealedObject, current: &AudienceGeneration) -> EnvelopeStanding {
    if sealed.header.audience_id() != current.audience_id {
        return EnvelopeStanding::NotThisAudience;
    }
    if sealed.header.generation() < current.generation {
        return EnvelopeStanding::Superseded {
            by_generation: current.generation,
        };
    }
    EnvelopeStanding::Current
}

/// The exact bytes a relay may hold for one sealed object and its wraps.
///
/// ⛔⛔ **The complete published set, rendered from the very fields the cipher reads.** A test scans
/// what this returns for the body, the audience identity, the generation, the resource path, the
/// author, the reporter, the target and every device key id — and finds none of them.
pub fn published_bytes(sealed: &SealedObject, wraps: &[WrappedContentKey]) -> Vec<u8> {
    wisy_protocol::envelope::published_bytes(&sealed.envelope, wraps)
}
