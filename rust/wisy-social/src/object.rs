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

use wisy_protocol::authz::{AuthzRefusal, CoverageDomain};
use wisy_protocol::device::{DeviceKeyPackage, DeviceKeyPair, DeviceRefusal};
use wisy_protocol::envelope::{
    envelope_aad, open_payload, seal_payload, wrap_content_key, ContentKey, EnvelopeBinding,
    EnvelopePurpose, EnvelopeRefusal, EnvelopeSuite, PayloadRepresentation, SealedPayload,
    TargetRef, WrapBinding, WrappedContentKey, ENVELOPE_VERSION, SUPPORTED_ENVELOPE_VERSIONS,
};
use wisy_protocol::renewal::{self, DeviceRenewal, RenewalRefusal};

use crate::authority::VerifiedAuthority;
use crate::coverage::ClaimFamily;
use crate::head::VerifiedCollectionHead;
use crate::kinds::Primitive;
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
/// | the family is a membership family | else *any* claim kind's collection re-keys the audience |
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
    if family.kind() != Primitive::Audience.claim_kind() {
        return Err(AuthzRefusal::MissingEvidence(
            "a family that files this audience's own membership",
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

/// The **only** fields of a sealed object that leave in the clear.
///
/// ⚡⚡ **This type is the authenticated metadata, not a summary of it.** [`PublicHeader::binding`]
/// renders the very bytes AES-GCM authenticates, so there is no second list of fields to drift from the
/// first — the fault a table beside a registry has, one layer down.
///
/// ⛔⛔ **And therefore what is *not* here is the privacy decision.** The body, its comment, its
/// attachments, their names, their types, the content key and the audience's member list have no field
/// in this struct and cannot acquire one without changing what a relay can see. The audience is named
/// by a **commitment** over its policy chain, so the expression itself never leaves either.
///
/// ⛔⛔ **Nothing derived from the plaintext is here either**, which is the stronger rule and the one
/// this struct broke on `620e700`: it carried an unkeyed digest of the body, which is a verifier for
/// guesses in the hands of anybody who can read the header. See
/// [`wisy_protocol::envelope`]'s module header.
///
/// ## ⚠⚠ Two residuals this layer does **not** close, stated rather than implied
///
/// Neither is a decision this code is entitled to take on its own, and both are open as **Q40**:
///
/// | | |
/// |---|---|
/// | `audience_id` is stable across every object of one audience | ⇒ a relay can group a Space's ciphertexts into audience-shaped sets, count them and watch them move, without opening any of them. It cannot learn *who* is in the audience; it can learn that these things are for the same people. |
/// | an evidence envelope's `author` is the **reporter** and its `target` is exactly what was reported | ⇒ what this hides is the **evidence**, never the fact that a report exists. A report record names its target in the open anyway. |
///
/// ⛔ So the claim this file may make is *the private comment, the attachments, their names and types,
/// the keys and the audience's membership never leave in the clear* — and **not** *the report graph
/// does not leak*, which was a broader sentence than the bytes support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicHeader {
    v: u16,
    suite: EnvelopeSuite,
    purpose: EnvelopePurpose,
    issuer: String,
    resource: Vec<String>,
    object_id: String,
    revision: u64,
    audience_id: String,
    policy_revision: u64,
    generation: u64,
    representation: PayloadRepresentation,
    author: String,
    target: Option<(String, String, u64)>,
}

impl PublicHeader {
    /// Format version.
    pub fn v(&self) -> u16 {
        self.v
    }
    /// What kind of envelope this is.
    pub fn purpose(&self) -> EnvelopePurpose {
        self.purpose
    }
    /// Whose authority the object sits under.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The exact resource path.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
    /// The object's immutable identity.
    pub fn object_id(&self) -> &str {
        &self.object_id
    }
    /// Its immutable revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// The audience's derived identity.
    pub fn audience_id(&self) -> &str {
        &self.audience_id
    }
    /// The audience generation this ciphertext belongs to.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Who sealed it.
    pub fn author(&self) -> &str {
        &self.author
    }
    /// The exact thing it is about, where that is something other than itself.
    pub fn target(&self) -> Option<(&str, &str, u64)> {
        self.target
            .as_ref()
            .map(|(uri, cid, rev)| (uri.as_str(), cid.as_str(), *rev))
    }

    /// The authenticated metadata, in the shape the cipher reads.
    pub fn binding(&self) -> EnvelopeBinding<'_> {
        EnvelopeBinding {
            v: self.v,
            suite: self.suite,
            purpose: self.purpose,
            issuer: &self.issuer,
            resource: &self.resource,
            object_id: &self.object_id,
            revision: self.revision,
            audience_id: &self.audience_id,
            policy_revision: self.policy_revision,
            generation: self.generation,
            representation: self.representation,
            author: &self.author,
            target: self.target.as_ref().map(|(uri, cid, revision)| TargetRef {
                uri,
                cid,
                revision: *revision,
            }),
        }
    }
}

/// One sealed object: its authenticated metadata and its ciphertext, and nothing else.
///
/// ⛔ **No public constructor.** Both producers ([`seal_object`], [`seal_evidence`]) take an authority,
/// a derived generation and a proved author, and there is no way to assemble one from a header and a
/// payload a caller was handed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedObject {
    header: PublicHeader,
    payload: SealedPayload,
}

impl SealedObject {
    /// The authenticated metadata.
    pub fn header(&self) -> &PublicHeader {
        &self.header
    }
    /// The ciphertext.
    pub fn payload(&self) -> &SealedPayload {
        &self.payload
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

    let header = PublicHeader {
        v: ENVELOPE_VERSION,
        suite: EnvelopeSuite::AesGcmHybridV1,
        purpose,
        issuer: authority.did().to_string(),
        resource: resource.to_vec(),
        object_id: object_id.to_string(),
        revision,
        audience_id: audience.audience_id().to_string(),
        policy_revision: audience.policy_revision(),
        generation: audience.generation(),
        representation,
        author: author.did().to_string(),
        target: target.map(|t| (t.uri.to_string(), t.cid.to_string(), t.revision)),
    };
    // ⛔⛔ **Drawn here, and there is no argument for it.** A content key a caller supplied would be a
    // caller's opportunity to reuse one across two objects, two revisions or two audiences — and the
    // whole of *a generation change means a new key* would be a convention.
    let key = ContentKey::draw()?;
    let payload = seal_payload(&key, &header.binding(), plaintext)?;
    Ok((SealedObject { header, payload }, key))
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

/// Open a sealed object against its own metadata.
pub fn open_object(sealed: &SealedObject, key: &ContentKey) -> Result<Vec<u8>, RecipientRefusal> {
    Ok(open_payload(
        key,
        &sealed.header.binding(),
        &sealed.payload,
    )?)
}

// ---------------------------------------------------------------------------
// wrapping
// ---------------------------------------------------------------------------

fn wrap_binding<'a>(
    header: &'a PublicHeader,
    recipient: &'a AdmittedRecipient,
    key_id: &'a str,
) -> WrapBinding<'a> {
    WrapBinding {
        v: header.v,
        suite: header.suite,
        purpose: header.purpose,
        object_id: &header.object_id,
        revision: header.revision,
        audience_id: &header.audience_id,
        generation: header.generation,
        recipient: &recipient.did,
        identity_record_id: &recipient.identity_record_id,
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
    if sealed.header.audience_id != recipient.audience.audience_id
        || sealed.header.generation != recipient.audience.generation
        || sealed.header.policy_revision != recipient.audience.policy_revision
    {
        return Err(AuthzRefusal::Superseded {
            by: recipient.audience.generation.to_string(),
        }
        .into());
    }
    let mut out = Vec::with_capacity(recipient.live.len());
    for package in &recipient.live {
        out.push(wrap_content_key(
            key,
            &package.ecdh_public,
            &package.mlkem_public,
            &wrap_binding(&sealed.header, recipient, &package.key_id),
        )?);
    }
    Ok(out)
}

/// Take the content key out of the wrap addressed to one of this device's keys.
///
/// ⛔⛔ **Duplicate wraps for one device are read as a contest and never resolved by order.** Two
/// byte-identical wraps are one record served twice, which is ordinary. Two **different** wraps for one
/// key id are two statements about which key this device is meant to hold, and nothing here picks —
/// the same sentence [`crate::current_audience_policy`] and [`crate::carriage`] already keep.
pub fn content_key_for_device(
    sealed: &SealedObject,
    wraps: &[WrappedContentKey],
    me: &DeviceKeyPair,
    recipient: &AdmittedRecipient,
    key_id: &str,
) -> Result<ContentKey, RecipientRefusal> {
    let mut addressed = wraps.iter().filter(|w| w.key_id == key_id);
    let first = addressed.next().ok_or(AuthzRefusal::MissingEvidence(
        "a wrap addressed to this device key",
    ))?;
    if addressed.any(|rival| rival != first) {
        return Err(AuthzRefusal::AmbiguousAuthority.into());
    }
    Ok(wisy_protocol::envelope::unwrap_content_key(
        me,
        first,
        &wrap_binding(&sealed.header, recipient, key_id),
    )?)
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
/// ⛔ A conflicting pair of wraps for one device is [`AuthzRefusal::AmbiguousAuthority`], in both
/// listing orders.
pub fn distribution(
    recipient: &AdmittedRecipient,
    wraps: &[WrappedContentKey],
) -> Result<Distribution, RecipientRefusal> {
    let wanted = recipient.key_ids();
    if wanted.is_empty() {
        return Ok(Distribution::NoUsableDevice);
    }
    let mut delivered: Vec<String> = Vec::new();
    for key_id in &wanted {
        let mut addressed = wraps.iter().filter(|w| &w.key_id == key_id);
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
    /// Written to a format this build does not implement.
    ///
    /// ⛔⛔ Its own sentence rather than a decryption failure. Reporting *I cannot read this rule* as
    /// *this is tampered with* is the fault Q32.4 measured against a published artefact.
    Unsupported {
        /// The version it declares.
        version: u16,
    },
}

/// Compare a sealed envelope with the audience generation a reader has established.
pub fn envelope_standing(sealed: &SealedObject, current: &AudienceGeneration) -> EnvelopeStanding {
    if !SUPPORTED_ENVELOPE_VERSIONS.contains(&sealed.header.v) {
        return EnvelopeStanding::Unsupported {
            version: sealed.header.v,
        };
    }
    if sealed.header.audience_id != current.audience_id {
        return EnvelopeStanding::NotThisAudience;
    }
    if sealed.header.generation < current.generation {
        return EnvelopeStanding::Superseded {
            by_generation: current.generation,
        };
    }
    EnvelopeStanding::Current
}

/// The exact bytes a relay may see for one sealed object: its metadata and its ciphertext.
///
/// ⓘ Rendered from [`PublicHeader::binding`], so it **is** the authenticated metadata rather than a
/// second rendering of it. A test asserts that the plaintext, the audience expression and the content
/// key appear nowhere in what this returns.
pub fn published_bytes(sealed: &SealedObject) -> Result<Vec<u8>, RecipientRefusal> {
    let mut out = envelope_aad(&sealed.header.binding())?;
    out.extend_from_slice(&sealed.payload.iv);
    out.extend_from_slice(&sealed.payload.ciphertext);
    Ok(out)
}
