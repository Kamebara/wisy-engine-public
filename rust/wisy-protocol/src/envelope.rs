//! A versioned sealed envelope, and the per-device wrap that carries its key — **the mechanism, with
//! no product word in it.**
//!
//! ⚡⚡ **This module holds the cryptography and knows nothing about who is allowed to read.** It can
//! bind a ciphertext to an exact place, an exact revision and an exact audience; it cannot say whether
//! a person is in that audience, and it must not be able to — that answer needs a verdict over
//! verified evidence, which is `wisy-social`'s and arrives here as an already-established fact.
//!
//! ⇒ the split is the same one [`crate::authz`] keeps one layer over: *is this intact and bound to
//! what it names* here, *does it mean somebody may read it* there.
//!
//! ## ⛔⛔ Two layers, because authenticated and public are not the same requirement
//!
//! An opener must reconstruct whatever the cipher authenticates before AES-GCM will produce a
//! plaintext. The first draft read that as *therefore the coordinates must be public*, and put all of
//! them in the clear: issuer, resource path, object id, revision, audience identity, policy revision,
//! generation, author, target. Every one of them is a **binding** anybody needs and a **fact** nobody
//! outside the audience is entitled to, and publishing them handed a relay an audience-shaped index of
//! a Space it cannot read a word of — Q40, ruled 2026-08-23.
//!
//! ⇒ **the authenticated bytes and the public bytes are now two different transcripts.**
//!
//! | | carries | who reads it |
//! |---|---|---|
//! | [`routing_aad`] — public | format version, cipher suite, and a locator **drawn** for this one envelope | anybody |
//! | [`private_header_bytes`] — sealed | every coordinate above | whoever holds the content key |
//!
//! ⚡⚡ **The locator is drawn and derived from nothing**, which is the property the whole layer rests
//! on: two objects of one audience, one author and one place share **no value at all** in the clear,
//! so there is nothing for a relay to group them by. A locator computed from the audience, the object
//! or the resource would have been the same correlation wearing a hash.
//!
//! ⛔⛔ **The private header is authenticated *against* the routing bytes and the body against both**,
//! so nothing can be recombined: a header cannot be moved to another envelope (its AAD names the
//! locator), and a body cannot be moved to another header (its AAD contains the header's exact bytes).
//! ⓘ The body's AAD holds the header **bytes**, not a digest of them — a digest would be one more
//! thing to argue about, and the bytes are already in hand on both sides.
//!
//! ⛔⛔ **And *nothing derived from the plaintext* may be in either transcript**, which is the rule the
//! first draft broke a second way. It carried an unkeyed `SHA-256` of the body, for the honest reason
//! that a sealer should not be able to name one body and carry another. But a digest anybody can
//! recompute is a **verifier for guesses**: a relay holding a short or guessable body — *approved* /
//! *rejected*, a DID, a price, a one-line report — hashes its candidates and reads the answer off the
//! header without touching the key. ⇒ the field is gone; the AES-GCM tag already binds the plaintext to
//! the whole of the metadata, which is the property it was there for. ⓘ Registry row `social-payload`
//! is **retired** rather than deleted, so the name stays taken — see [`crate::info::LABELS`].
//!
//! ⚡⚡ **What the binding buys, one row per attack it ends:**
//!
//! | bound | so a ciphertext cannot be moved to |
//! |---|---|
//! | format version and suite | a reader judging it under a rule it was not written to |
//! | the drawn locator | another envelope entirely — and it names nothing while doing it |
//! | purpose | an envelope of another kind — an evidence body read as an ordinary object |
//! | proved issuer | somebody else's authority |
//! | the exact resource path | a sibling place, or the place above it |
//! | object id **and** revision | another object, or another revision of the same one |
//! | audience identity **and** generation | another audience, or the same audience before it was re-keyed |
//! | representation | a detached manifest read as an inline body |
//! | author, and the exact target | another author's statement, or the same statement about another thing |
//!
//! ## ⚠⚠ What is still in the clear — and ⛔⛔ what this module is **not** entitled to say
//!
//! This module's public fields are the routing transcript, two nonces and two ciphertexts, plus one
//! wrap per addressed device. ⇒ what an observer learns from **these bytes** is the shape of the
//! traffic: that an envelope exists, roughly how long its body is, and how many devices were
//! addressed. A relay counting wraps learns the **size** of an audience without learning a member.
//!
//! ⛔⛔ **The broad sentence — *a relay sees only a version, a suite and a random locator* — is
//! withdrawn, and it was wrong the moment it was written.** [`published_bytes`] is this **engine
//! envelope's** own fields and nothing else. Whatever carries it has its own outside: on AT Protocol
//! that is a repository DID, a collection, an rkey and a record envelope, and every one of those is
//! visible to a server that never touches this transcript. ⇒ what a filing rule exposes is [[Q34]]'s to
//! decide and this module's to stay quiet about.
//!
//! | | |
//! |---|---|
//! | this module can state | the engine envelope's public fields, in full, and that none of the private coordinates is among them |
//! | this module cannot state | end-to-end traffic privacy — that is the engine envelope **plus** the record schema and filing rule, and the second half does not exist yet |
//! | separately open | padding, and the wrap count. Both are owner decisions and neither is built. |
//!
//! ## ⛔⛔ An unknown version stops before anything is judged under the old rule
//!
//! [`routing_aad`] checks the declared version and the suite **first** and returns
//! [`EnvelopeRefusal::UnsupportedVersion`] or [`EnvelopeRefusal::UnsupportedSuite`] before it renders
//! a byte — and it is reachable from the **public** bytes, so a reader holding no key at all still
//! gets that sentence rather than *this did not open*. A reader that decrypted first and complained
//! afterwards would be judging a document written to a rule it does not implement, and reporting the
//! failure as tampering — the fault Q32.4 measured against a published artefact, on a third surface.
//!
//! ## ⚠⚠ No clock, no timestamp, no expiry
//!
//! Same rule as everywhere else in this crate: a window is somebody's assertion about their own
//! authority. What ends access here is the **generation** — a later one is wrapped to a different set
//! of devices, and that is the whole of revocation. See [`EnvelopeRefusal`] for what this cannot do.
//!
//! ## ⛔⛔ What revocation is and is not, stated where a caller reads it
//!
//! Wrapping the next generation to a smaller set of devices ends **future** access. It reaches nothing
//! already opened: a plaintext somebody lawfully decrypted has been decrypted, and a content key they
//! hold stays held. ⇒ there is no function in this module that takes access back, and there cannot be
//! one. Any surface that renders a re-key as *unshared* is lying on this module's behalf — the same
//! sentence [`crate::channel`]'s leave semantics and [`crate::authz`]'s revocation already carry.

use crate::authz::Scope;
use crate::device::DeviceKeyPair;
use crate::framing::{transcript, Reader};
use crate::info::{
    social_audience_domain, social_delivery_domain, social_envelope_domain,
    social_generation_domain, social_routing_domain, social_wrap_info, SocialWrapCtx,
};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::b64;
use wisy_crypto::hash::sha256;
use wisy_crypto::kdf;
use wisy_crypto::mlkem;
use wisy_crypto::random;
use zeroize::Zeroizing;

pub mod capsule;

/// The only sealed-envelope format this build reads.
///
/// ⚡ Its **own** number, deliberately not [`crate::PROTOCOL_VERSION`] and not
/// [`crate::authz::AUTHZ_VERSION`]. Those say which bytes a Channel epoch signature and an
/// authorisation record cover; folding any two of them together means every change to either moves the
/// other, which is the fault Q32.4 corrected one axis over.
pub const ENVELOPE_VERSION: u16 = 1;

/// Every sealed-envelope format this build can open.
///
/// ⓘ A list rather than a ceiling, for [`crate::authz::SUPPORTED_AUTHZ_VERSIONS`]' reason: *newer* and
/// *understood* are different relations, and a `>=` test is how a build ends up claiming to implement a
/// rule written after it.
pub const SUPPORTED_ENVELOPE_VERSIONS: &[u16] = &[ENVELOPE_VERSION];

/// The longest text this module will hash into a binding.
///
/// ⓘ The same bound [`crate::authz::MAX_TEXT_LEN`] uses, and for the same reason: these are strings
/// somebody else wrote, hashed and compared across a wire.
pub const MAX_TEXT_LEN: usize = 512;

/// The deepest a resource path may be, matching [`crate::authz::MAX_SCOPE_DEPTH`].
pub const MAX_RESOURCE_DEPTH: usize = 8;

/// How many bytes are drawn for an envelope's public locator.
///
/// ⚡ Full width rather than a short id: this is the one value a relay is given, and a short one would
/// collide across a busy Space — two envelopes sharing a locator is exactly the correlation the draw
/// exists to prevent.
pub const ENVELOPE_ID_LEN: usize = 32;

/// How many claim families one audience generation may be made of.
///
/// ⓘ A bound because the marks arrive off a wire, and a length a decoder trusts is a length an
/// attacker chooses. The number is deliberately generous — a policy expression is already bounded by
/// [`crate::authz::MAX_PREDICATE_NODES`], and this only has to be larger than any expression that
/// bound admits.
pub const MAX_GENERATION_MARKS: usize = 64;

/// Which cipher composition sealed an envelope.
///
/// ⚡ A closed enum in the transcript rather than a free integer. A marker a caller can invent is a
/// marker that means whatever the caller needed it to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeSuite {
    /// AES-256-GCM over the payload; ECDH P-256 + ML-KEM-768 through HKDF-SHA256 for the key wrap.
    ///
    /// ⓘ The same composition every other wrap in this protocol uses, deliberately. A second cipher
    /// is a second thing to get wrong and a second thing to audit, and there is no property here that
    /// the epoch wrap does not already have.
    AesGcmHybridV1,
}

impl EnvelopeSuite {
    /// The tag this suite is written as. ⓘ Never `0`: a zeroed buffer must not decode as a suite.
    pub fn tag(self) -> u64 {
        match self {
            EnvelopeSuite::AesGcmHybridV1 => 1,
        }
    }
    /// Read a suite back off the wire.
    ///
    /// ⛔ An unknown tag is [`EnvelopeRefusal::UnsupportedSuite`] and never a default. A decoder that
    /// fell back to the one suite it knows would open a document written under a cipher it does not
    /// implement, and report the difference as tampering.
    pub fn from_tag(tag: u64) -> Result<Self, EnvelopeRefusal> {
        match tag {
            1 => Ok(EnvelopeSuite::AesGcmHybridV1),
            other => Err(EnvelopeRefusal::UnsupportedSuite(other)),
        }
    }
}

/// What kind of thing an envelope carries.
///
/// ⛔⛔ **Domain separation, and it is the only thing standing between two bodies that are otherwise
/// identical.** A private moderation-evidence envelope and an ordinary sealed object are the same
/// bytes under the same cipher; without a purpose in the authenticated metadata, evidence sealed for a
/// moderation audience could be presented as an ordinary object of the Space and opened by whoever
/// that audience admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopePurpose {
    /// The object's own content.
    Object,
    /// Evidence attached to a statement about something else, sealed for a separate audience.
    Evidence,
}

impl EnvelopePurpose {
    /// The tag this purpose is written as. ⓘ Never `0`, for [`EnvelopeSuite::tag`]'s reason.
    pub fn tag(self) -> u64 {
        match self {
            EnvelopePurpose::Object => 1,
            EnvelopePurpose::Evidence => 2,
        }
    }
    /// Read a purpose back off the wire. ⛔ An unknown tag is a document this build does not read.
    pub fn from_tag(tag: u64) -> Result<Self, EnvelopeRefusal> {
        match tag {
            1 => Ok(EnvelopePurpose::Object),
            2 => Ok(EnvelopePurpose::Evidence),
            _ => Err(EnvelopeRefusal::Malformed("purpose")),
        }
    }
}

/// Whether the ciphertext is the body itself or a reference to one held elsewhere.
///
/// ⚠ In the transcript so the two can never be silently compared. ⓘ File and chunk manifests are a
/// separate layer and are not built here; the marker is what keeps that layer from having to change
/// these bytes when it arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PayloadRepresentation {
    /// The plaintext is the object's whole body.
    Inline,
    /// The plaintext is a reference or manifest for content stored elsewhere.
    Detached,
}

impl PayloadRepresentation {
    /// The tag this representation is written as.
    pub fn tag(self) -> u64 {
        match self {
            PayloadRepresentation::Inline => 1,
            PayloadRepresentation::Detached => 2,
        }
    }
    /// Read a representation back off the wire.
    pub fn from_tag(tag: u64) -> Result<Self, EnvelopeRefusal> {
        match tag {
            1 => Ok(PayloadRepresentation::Inline),
            2 => Ok(PayloadRepresentation::Detached),
            _ => Err(EnvelopeRefusal::Malformed("representation")),
        }
    }
}

/// Why a sealed envelope cannot be produced or opened — **and each variant is a different sentence.**
///
/// ⚡⚡ The separation is the feature, for [`crate::authz::AuthzRefusal`]'s reason: *I do not implement
/// this rule*, *this is not a shape I read*, *the platform could not give me randomness* and *this did
/// not open* are four different facts, and a reader that collapses any two of them tells somebody
/// their record is forged when it is simply newer than the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeRefusal {
    /// Declared as `0`, which is the rule that absence already spells.
    RedundantVersion,
    /// A format version this build does not implement.
    UnsupportedVersion(u16),
    /// A suite tag this build does not implement.
    UnsupportedSuite(u64),
    /// A field is absent, empty, over [`MAX_TEXT_LEN`], or otherwise not a document this build reads.
    Malformed(&'static str),
    /// The platform could not supply randomness.
    ///
    /// ⛔⛔ **A refusal and never a fallback.** A content key is drawn, so a failed draw has exactly
    /// one honest answer; deriving one from anything at hand would make every object sealed on that
    /// machine openable by whoever else can compute the same thing.
    RandomnessUnavailable,
    /// The authenticated decryption failed — wrong key, wrong metadata, or tampered bytes.
    ///
    /// ⚠ Indistinguishable between those by design, exactly as [`wisy_crypto::CryptoError::Decryption`]
    /// is: a reader that could tell *wrong key* from *tampered* would be an oracle.
    NotOpenable,
    /// A public key on the recipient's device package is not one anybody can wrap to.
    UnusableRecipientKey,
}

impl EnvelopeRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    ///
    /// ⚠ Fixed text, never the envelope's own strings — interpolating a caller's field is how
    /// somebody else's chosen text ends up rendered as this engine's verdict.
    pub fn reason(&self) -> &'static str {
        match self {
            EnvelopeRefusal::RedundantVersion => {
                "this envelope declares version 0, which is the same rule as declaring none"
            }
            EnvelopeRefusal::UnsupportedVersion(_) => {
                "this envelope is written to a rule this build does not implement"
            }
            EnvelopeRefusal::UnsupportedSuite(_) => {
                "this envelope names a cipher suite this build does not implement"
            }
            EnvelopeRefusal::Malformed(_) => "this envelope is not a shape this build reads",
            EnvelopeRefusal::RandomnessUnavailable => {
                "the platform could not supply the randomness a fresh key needs"
            }
            EnvelopeRefusal::NotOpenable => {
                "this envelope did not open under the key and metadata it was checked against"
            }
            EnvelopeRefusal::UnusableRecipientKey => {
                "this recipient publishes a device key nobody can wrap to"
            }
        }
    }
}

impl core::fmt::Display for EnvelopeRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

/// The exact thing a statement is about — a content address and the revision it names.
///
/// ⓘ Two values rather than one, because they answer two questions: `cid` says *these exact bytes* and
/// `revision` says *this position in the object's history*. A statement bound to only the first cannot
/// be ordered; one bound to only the second is not about any particular bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetRef<'a> {
    /// The target's address.
    pub uri: &'a str,
    /// The exact content address at that address.
    pub cid: &'a str,
    /// The revision those bytes are.
    pub revision: u64,
}

/// Everything a sealed envelope's **private header** authenticates.
///
/// ⛔ Plain borrowed fields, deliberately: this is the *shape* a caller assembles, and it proves
/// nothing on its own. What makes it authoritative is that `wisy-social` is the only thing that
/// assembles one from established facts — the same division as [`crate::authz::Claim`], which is a
/// struct anybody can type and which reaches no verdict until a proved signer has been compared
/// against it.
///
/// ⛔⛔ **Every field here is sealed.** None of it appears in [`routing_aad`], which is the list a relay
/// gets — see the module header.
pub struct EnvelopeBinding<'a> {
    /// Format version — see [`ENVELOPE_VERSION`].
    pub v: u16,
    /// Which cipher composition sealed it.
    pub suite: EnvelopeSuite,
    /// What kind of thing it carries.
    pub purpose: EnvelopePurpose,
    /// The account whose authority the object sits under.
    pub issuer: &'a str,
    /// The exact resource path, outermost segment first.
    pub resource: &'a [String],
    /// The object's immutable identity.
    pub object_id: &'a str,
    /// The object's immutable revision.
    pub revision: u64,
    /// The resolved audience's derived identity — see [`audience_identity`].
    pub audience_id: &'a str,
    /// The revision of the innermost policy in that audience.
    pub policy_revision: u64,
    /// The audience generation this content key belongs to — see [`generation_commitment`].
    ///
    /// ⛔⛔ **A commitment and not a counter.** It was the revision of one membership head, which is
    /// only the whole answer for an audience whose admission reads exactly one claim family. Anything
    /// real reads several, and a number taken from one of them is a re-key that ignores the rest.
    pub generation: &'a str,
    /// The head each leaf of that commitment stood at, in the same canonical order.
    ///
    /// ⚡ Carried **beside** the commitment because the commitment answers *which generation* and
    /// these answer *which came first*. A reader recomputes the commitment from its own leaf
    /// identities and these marks: if it reproduces the header's, the marks are the ones the sealer
    /// committed to and a component-wise comparison is honest. See [`crate::envelope`]'s header.
    ///
    /// ⛔⛔ **A mark is a head, not a number, and that is not decoration.** The commitment covers each
    /// leaf's `head_id`, so marks made only of revisions could never reproduce an *earlier*
    /// generation's name — the earlier head has a different derived name, and a reader substituting
    /// its own would compute something the sealer never wrote. Carrying the head name makes
    /// [`GenerationMark`] exactly the evidence half of a leaf, and everything else in the commitment
    /// is the reader's own.
    pub generation_marks: &'a [GenerationMark],
    /// Whether the plaintext is the body or a reference to one.
    pub representation: PayloadRepresentation,
    /// Who sealed it.
    pub author: &'a str,
    /// The exact thing it is about, where it is about something other than itself.
    ///
    /// ⓘ `None` for an object's own content: the object *is* the subject, and naming it twice would be
    /// two fields that can disagree.
    pub target: Option<TargetRef<'a>>,
}

fn check_text(field: &'static str, s: &str) -> Result<(), EnvelopeRefusal> {
    if s.is_empty() || s.len() > MAX_TEXT_LEN {
        return Err(EnvelopeRefusal::Malformed(field));
    }
    Ok(())
}

/// The version and suite check both transcripts start with.
///
/// ⛔⛔ **Before a byte is rendered or read**, so a document written to a rule this build does not
/// implement is refused as *unimplemented* rather than decrypted and reported as tampering. See the
/// module header.
fn check_format(v: u16, suite: EnvelopeSuite) -> Result<(), EnvelopeRefusal> {
    match v {
        0 => return Err(EnvelopeRefusal::RedundantVersion),
        v if !SUPPORTED_ENVELOPE_VERSIONS.contains(&v) => {
            return Err(EnvelopeRefusal::UnsupportedVersion(v))
        }
        _ => {}
    }
    // ⓘ A closed enum cannot carry an unimplemented tag in this build, so this arm is unreachable from
    // Rust. It is written anyway because the tag is **on the wire**: a binding decoding an integer
    // from a host is exactly where an unknown suite arrives, and the refusal has to exist for that
    // decoder to return.
    if !matches!(suite, EnvelopeSuite::AesGcmHybridV1) {
        return Err(EnvelopeRefusal::UnsupportedSuite(suite.tag()));
    }
    Ok(())
}

/// The **public** routing bytes of one envelope — the complete list of what a relay is given.
///
/// ⛔⛔ **Adding a field here is a privacy decision and nothing else.** The integrity of every
/// coordinate is already carried by [`private_header_bytes`], which is sealed; anything moved into
/// this transcript buys no binding and hands a relay something to correlate on.
pub struct RoutingBinding<'a> {
    /// Format version — see [`ENVELOPE_VERSION`].
    pub v: u16,
    /// Which cipher composition sealed it.
    pub suite: EnvelopeSuite,
    /// The locator drawn for this one envelope. ⚠ Derived from nothing — see the module header.
    pub envelope_id: &'a str,
}

/// The public routing bytes, as the cipher authenticates them.
pub fn routing_aad(r: &RoutingBinding) -> Result<Vec<u8>, EnvelopeRefusal> {
    check_format(r.v, r.suite)?;
    check_text("envelopeId", r.envelope_id)?;
    Ok(transcript(social_routing_domain())
        .u64(r.v as u64)
        .u64(r.suite.tag())
        .text(r.envelope_id)
        .into_bytes())
}

/// The **sealed** private header of an envelope, as bytes.
///
/// ⛔⛔ **These bytes never leave unencrypted.** They are what [`EnvelopeDraft::finish`] puts under the content
/// key, and what a reader gets back only after unwrapping. Handing them to a host is handing over the
/// whole of the object's coordinates.
pub fn private_header_bytes(b: &EnvelopeBinding) -> Result<Vec<u8>, EnvelopeRefusal> {
    check_format(b.v, b.suite)?;
    check_text("issuer", b.issuer)?;
    check_text("author", b.author)?;
    check_text("objectId", b.object_id)?;
    check_text("audienceId", b.audience_id)?;
    check_text("generation", b.generation)?;
    if b.generation_marks.len() > MAX_GENERATION_MARKS {
        return Err(EnvelopeRefusal::Malformed("generationMarks"));
    }
    for mark in b.generation_marks {
        check_text("generationMarks.headId", &mark.head_id)?;
    }
    if b.resource.is_empty() || b.resource.len() > MAX_RESOURCE_DEPTH {
        return Err(EnvelopeRefusal::Malformed("resource"));
    }
    for segment in b.resource {
        check_text("resource", segment)?;
    }
    if let Some(t) = b.target {
        check_text("target.uri", t.uri)?;
        check_text("target.cid", t.cid)?;
    }

    let mut w = transcript(social_envelope_domain())
        .u64(b.v as u64)
        .u64(b.suite.tag())
        .u64(b.purpose.tag())
        .text(b.issuer)
        .texts(b.resource)
        .text(b.object_id)
        .u64(b.revision)
        .text(b.audience_id)
        .u64(b.policy_revision)
        .text(b.generation)
        .u64(b.generation_marks.len() as u64);
    for mark in b.generation_marks {
        w = w.text(&mark.head_id).u64(mark.revision);
    }
    let w = w.u64(b.representation.tag()).text(b.author);
    // ⓘ The optional is a tag byte and then two fields plus a number, so *absent* and *present with
    // empty strings* are different bytes — [`crate::framing`]'s rule, not a convention here.
    let w = match b.target {
        None => w.flag(false),
        Some(t) => w.flag(true).text(t.uri).text(t.cid).u64(t.revision),
    };
    Ok(w.into_bytes())
}

/// One envelope's private header, as a reader gets it back.
///
/// ⛔ **No public constructor and no public fields.** Its only producer is [`decode_private_header`],
/// which reads bytes that came out of an authenticated decryption — so holding one of these is proof
/// of having held the content key, and a caller cannot assert an object's coordinates by typing them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedHeader {
    v: u16,
    suite: EnvelopeSuite,
    purpose: EnvelopePurpose,
    issuer: String,
    resource: Vec<String>,
    object_id: String,
    revision: u64,
    audience_id: String,
    policy_revision: u64,
    generation: String,
    generation_marks: Vec<GenerationMark>,
    representation: PayloadRepresentation,
    author: String,
    target: Option<(String, String, u64)>,
    raw: Vec<u8>,
}

impl OpenedHeader {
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
    /// The revision of the innermost policy that decided that audience.
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
    /// The audience generation this ciphertext belongs to — see [`generation_commitment`].
    pub fn generation(&self) -> &str {
        &self.generation
    }
    /// The head each leaf of that generation stood at, in canonical order.
    ///
    /// ⚠ Meaningless on their own: they are only the marks of *this header's* claim, and a reader
    /// that has not reproduced the commitment from them has not established that they are the marks
    /// the sealer committed to.
    pub fn generation_marks(&self) -> &[GenerationMark] {
        &self.generation_marks
    }
    /// Whether the plaintext is the body or a reference to one.
    pub fn representation(&self) -> PayloadRepresentation {
        self.representation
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
    /// The exact bytes this header decoded from.
    ///
    /// ⚡ Needed because the body is authenticated against **these bytes**, and because
    /// [`delivery_tag`] is taken over them. ⓘ Canonical by construction — see
    /// [`decode_private_header`].
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    /// The header in the shape a sealer assembles, so the two lists cannot drift.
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
            generation: &self.generation,
            generation_marks: &self.generation_marks,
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

/// Read a private header back from the bytes an authenticated decryption produced.
///
/// ⛔⛔ **Decoded and then re-encoded and compared, byte for byte.** A length-prefixed transcript can
/// be written more than one way by a hostile encoder — an over-long resource list, a text that is not
/// the text the field claims — and a decoder that merely *parsed* would accept a header whose bytes
/// nobody else reproduces. ⇒ the round trip is the canonicality check, and it costs one encode.
///
/// ⓘ It also means every bound in [`private_header_bytes`] applies on the way in as well as on the way
/// out, without a second copy of the list.
pub fn decode_private_header(bytes: &[u8]) -> Result<OpenedHeader, EnvelopeRefusal> {
    let malformed = |_| EnvelopeRefusal::Malformed("private header");
    let mut r = Reader::new(bytes);
    if r.text().map_err(malformed)? != social_envelope_domain() {
        return Err(EnvelopeRefusal::Malformed("private header"));
    }
    let v = u16::try_from(r.u64().map_err(malformed)?)
        .map_err(|_| EnvelopeRefusal::Malformed("private header"))?;
    let suite = EnvelopeSuite::from_tag(r.u64().map_err(malformed)?)?;
    // ⛔ The format check before anything else is read, exactly as on the sealing side.
    check_format(v, suite)?;
    let purpose = EnvelopePurpose::from_tag(r.u64().map_err(malformed)?)?;
    let issuer = r.text().map_err(malformed)?;
    let resource = r.texts().map_err(malformed)?;
    let object_id = r.text().map_err(malformed)?;
    let revision = r.u64().map_err(malformed)?;
    let audience_id = r.text().map_err(malformed)?;
    let policy_revision = r.u64().map_err(malformed)?;
    let generation = r.text().map_err(malformed)?;
    let mark_count = r.u64().map_err(malformed)?;
    if mark_count > MAX_GENERATION_MARKS as u64 {
        return Err(EnvelopeRefusal::Malformed("generationMarks"));
    }
    let mut generation_marks = Vec::with_capacity(mark_count as usize);
    for _ in 0..mark_count {
        generation_marks.push(GenerationMark {
            head_id: r.text().map_err(malformed)?,
            revision: r.u64().map_err(malformed)?,
        });
    }
    let representation = PayloadRepresentation::from_tag(r.u64().map_err(malformed)?)?;
    let author = r.text().map_err(malformed)?;
    let target = if r.flag().map_err(malformed)? {
        Some((
            r.text().map_err(malformed)?,
            r.text().map_err(malformed)?,
            r.u64().map_err(malformed)?,
        ))
    } else {
        None
    };
    r.end().map_err(malformed)?;

    let opened = OpenedHeader {
        v,
        suite,
        purpose,
        issuer,
        resource,
        object_id,
        revision,
        audience_id,
        policy_revision,
        generation,
        generation_marks,
        representation,
        author,
        target,
        raw: bytes.to_vec(),
    };
    if private_header_bytes(&opened.binding())? != bytes {
        return Err(EnvelopeRefusal::Malformed("private header"));
    }
    Ok(opened)
}

/// The derived identity of a resolved audience: a commitment over the ordered names of every policy
/// in its inheritance chain, outermost first.
///
/// ⚠⚠ **Ordered and not sorted.** The chain is a containment order — a Space, then a section, then a
/// topic — and two chains over the same policies in different orders are two different audiences.
/// Canonicalising here would make them one name, which is the opposite of what a commitment is for.
/// ⓘ [`crate::authz::live_set_commitment`] sorts for exactly the opposite reason: it commits to a
/// *set*, and this commits to a *path*.
pub fn audience_identity(policy_ids: &[String]) -> String {
    b64(&sha256(
        &transcript(social_audience_domain())
            .texts(policy_ids)
            .into_bytes(),
    ))
}

/// One claim leaf an audience's admission reads, and the verified head that answers it.
///
/// ## ⛔⛔ Six coordinates, and `kind` alone was never one of them
///
/// The first cut identified a leaf by its **claim kind**. Every one of the following is a different
/// statement about who may read, and all of them collapse onto one lookup key under that model:
///
/// | | |
/// |---|---|
/// | two issuers, both `membership` | two different people's word, and a policy that reads both reads **two** families |
/// | one issuer, one kind, two scopes | `membership` over the Space and `membership` over one section are two admissions |
/// | one collection, two heads at one revision | a **contest** — two signed statements about the same set, and neither wins by being listed first |
///
/// ⇒ the identity is `(issuer, kind, scope)`, the evidence is `(collection, head_id, revision)`, and
/// all six enter the commitment. ⓘ `head_id` is in there for the third row: revisions collide, derived
/// head names do not, so two rival heads at one revision cannot produce one generation.
///
/// ⓘ Borrowed and public, like [`EnvelopeBinding`]: it is the *shape* of a coordinate and proves
/// nothing. What makes a generation authoritative is that `wisy-social` builds these out of heads
/// verified against the leaf's **own** issuer, and derives the **set** from the audience's signed
/// policy rather than accepting a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationLeaf<'a> {
    /// Whose word this leaf reads — the `issuer` of the policy's own [`crate::authz::Predicate::Claim`].
    pub issuer: &'a str,
    /// The claim kind this family holds.
    pub kind: &'a str,
    /// The exact scope the policy leaf demands the claim cover.
    pub scope: &'a Scope,
    /// The collection it is filed in.
    pub collection: &'a [String],
    /// The derived name of the verified head over that collection.
    pub head_id: &'a str,
    /// The revision of that head.
    pub revision: u64,
}

/// The evidence half of one generation leaf, as a header carries it beside the commitment.
///
/// ⛔⛔ **The identity half is deliberately absent.** A mark says *which head this leaf stood at* and
/// nothing about whose word it was, which kind, or at what scope — those come from the **reader's**
/// own resolved families, and a header that carried them would be publishing an audience's shape to
/// anybody who could open one object of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationMark {
    /// The derived name of the head that leaf stood at.
    pub head_id: String,
    /// Its revision.
    pub revision: u64,
}

/// The canonical order leaves are committed to and marked in — **one function, so the two cannot
/// drift.**
fn leaf_order(a: &GenerationLeaf, b: &GenerationLeaf) -> core::cmp::Ordering {
    a.issuer
        .cmp(b.issuer)
        .then_with(|| a.kind.cmp(b.kind))
        .then_with(|| a.scope.path.cmp(&b.scope.path))
        .then_with(|| a.scope.actions.cmp(&b.scope.actions))
        .then_with(|| a.collection.cmp(b.collection))
        .then_with(|| a.head_id.cmp(b.head_id))
}

/// The derived name of one audience generation: a commitment over the audience's identity, its policy
/// revision, and **every** claim family its admission reads.
///
/// ## ⛔⛔ Why a commitment and not the revision of one head
///
/// The first cut made a generation the revision of a single membership head. That is the whole answer
/// only for an audience whose expression reads exactly one claim family, and the product this engine
/// is being built for reads several at once — membership **and** supporter, a role, a label. Any one of
/// them moving changes who the next key may reach, so a number taken from one of them is a re-key that
/// silently ignores the others: a supporter whose entitlement lapsed keeps receiving keys because the
/// membership head never moved.
///
/// ⇒ every family is inside the value, so **a change anywhere in the set changes the name of the
/// generation**, and there is no branch that decides which family counts.
///
/// ## ⚡ Canonical here rather than in the caller
///
/// The leaves are sorted on their full identity — issuer, kind, scope, collection, head name — inside
/// this function, by [`leaf_order`], which is the same comparison [`generation_marks`] uses. Two
/// readers that fetched the
/// same heads in different orders must commit to the same value, and *the caller sorts first* is a rule
/// somebody eventually does not follow. ⓘ Duplicate coordinates are **not** collapsed: two families of
/// one kind over one collection at two revisions is a contest, and this layer holds no authority to
/// resolve it — `wisy-social` refuses before it gets here.
pub fn generation_commitment(
    audience_id: &str,
    policy_revision: u64,
    leaves: &[GenerationLeaf],
) -> String {
    let mut ordered: Vec<&GenerationLeaf> = leaves.iter().collect();
    ordered.sort_by(|a, b| leaf_order(a, b));
    let mut w = transcript(social_generation_domain())
        .text(audience_id)
        .u64(policy_revision)
        .u64(ordered.len() as u64);
    for leaf in ordered {
        w = w
            .text(leaf.issuer)
            .text(leaf.kind)
            .texts(&leaf.scope.path)
            .texts(&leaf.scope.actions)
            .texts(leaf.collection)
            .text(leaf.head_id)
            .u64(leaf.revision);
    }
    b64(&sha256(&w.into_bytes()))
}

/// The evidence half of the same leaves, in the same canonical order.
///
/// ⚡ One function beside the other so the order the marks are written in and the order the commitment
/// is taken in cannot drift apart — they are the same sort, in the same module, and a reader comparing
/// marks is comparing the things the commitment covered.
pub fn generation_marks(leaves: &[GenerationLeaf]) -> Vec<GenerationMark> {
    let mut ordered: Vec<&GenerationLeaf> = leaves.iter().collect();
    ordered.sort_by(|a, b| leaf_order(a, b));
    ordered
        .iter()
        .map(|l| GenerationMark {
            head_id: l.head_id.to_string(),
            revision: l.revision,
        })
        .collect()
}

/// One object's content key.
///
/// ⛔⛔ **Drawn, never derived, and there is no way to read its bytes.** The two rules are one rule: a
/// key a caller could take out is a key a caller could put into another envelope, and a key derived
/// from anything at hand is a key somebody else can recompute. ⇒ two producers, [`EnvelopeDraft`]
/// and [`unwrap_content_key`], and no accessor at all.
///
/// ## ⛔⛔ It is an **opener's** capability, and the sealer's is [`EnvelopeDraft`]
///
/// Both producers hand back this same type, and for one round that meant a reader who unwrapped a key
/// held everything a sealer holds: it could seal a fresh envelope under a key the whole audience
/// already had, and derive an attachment's wrapping key under it. ⇒ every sealing door is now shut on
/// this side — `draw` is crate-private, `lend` is gone, and the only public seal is
/// [`EnvelopeDraft::finish`], which draws its own key. What is left here is exactly what a reader
/// needs: [`open_private_header`], [`open_body`] and [`crate::attachment::open_manifest`].
pub struct ContentKey(Zeroizing<[u8; KEY_LEN]>);

impl ContentKey {
    /// Draw a fresh content key from the platform's randomness.
    ///
    /// ⛔ [`EnvelopeRefusal::RandomnessUnavailable`] on failure, and there is no second path. See the
    /// variant.
    ///
    /// ⛔⛔ **Crate-private, and that is the sealer/opener split.** A [`ContentKey`] a caller holds
    /// came out of [`unwrap_content_key`] — it is an **opener's** capability, and the one thing it
    /// must not become is the key a fresh object is sealed under. ⇒ the only public way to reach a
    /// drawn key is [`EnvelopeDraft::begin`], which draws it *and* the locator together and never
    /// hands either back until its body is sealed.
    pub(crate) fn draw() -> Result<Self, EnvelopeRefusal> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        random::fill(key.as_mut_slice()).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
        Ok(ContentKey(key))
    }

    /// The raw material, for the derivations in this crate and nothing else.
    ///
    /// ⛔⛔ **The public `lend()` that used to sit here is gone.** It handed out a borrowed wrapper so
    /// [`crate::attachment`] could derive under the key — which read as narrow and was not: it made
    /// *derive an attachment key under this content key* a capability of **anybody holding a content
    /// key**, including a reader that had just unwrapped one. Attachment sealing is now reached only
    /// through [`EnvelopeDraft`], and the opener-side half ([`crate::attachment::open_manifest`])
    /// takes the key type directly.
    pub(crate) fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for ContentKey {
    /// ⚠⚠ Hand-written, because `derive(Debug)` on a key is one `dbg!` away from a key in a log.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ContentKey(<redacted>)")
    }
}

/// A sealed payload, as it sits beside its metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedPayload {
    /// AES-GCM nonce. ⚠ Fresh per call, never derived and never reused.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
}

/// One whole sealed envelope, as it is carried.
///
/// ⛔⛔ **This is the complete list of the *engine envelope's* public fields**, and it is deliberately
/// not a claim about what a server sees. A version, a suite tag, a drawn locator, two nonces and two
/// ciphertexts. No issuer, no place, no object, no audience, no author and no target — every one of
/// those is inside `header`.
///
/// ⚠⚠ **Whatever files this has its own outside.** A record carrying it names a repository, a
/// collection and a key, and those are visible without any of this. See the module header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEnvelope {
    /// Format version.
    pub v: u16,
    /// Which cipher composition sealed it.
    pub suite: EnvelopeSuite,
    /// The locator drawn for this one envelope.
    pub envelope_id: String,
    /// The sealed private header.
    pub header: SealedPayload,
    /// The sealed body.
    pub payload: SealedPayload,
}

impl SealedEnvelope {
    /// The routing bytes this envelope is authenticated against.
    pub fn routing(&self) -> RoutingBinding<'_> {
        RoutingBinding {
            v: self.v,
            suite: self.suite,
            envelope_id: &self.envelope_id,
        }
    }

    /// A commitment to this envelope's public bytes and its sealed header.
    ///
    /// ⚡⚡ **What a wrap is bound to, and it is computable by a recipient before it holds anything.**
    /// The locator alone would leave one hole: a sealer reusing a locator across two of its own
    /// envelopes could cross-wire their wraps. The digest closes it, and costs a recipient one hash.
    ///
    /// ⓘ Not an oracle for anything: it commits to a **ciphertext**, drawn nonce and all, so a guess
    /// at the coordinates cannot be tested against it without the key.
    pub fn digest(&self) -> String {
        b64(&sha256(
            &transcript(social_routing_domain())
                .u64(self.v as u64)
                .u64(self.suite.tag())
                .text(&self.envelope_id)
                .field(&self.header.iv)
                .field(&self.header.ciphertext)
                .into_bytes(),
        ))
    }
}

/// An object being sealed — **the two-phase, one-shot producer, and the only way to seal anything.**
///
/// ## ⛔⛔ The composition the attachment module described was unreachable
///
/// An attachment's manifest has to travel **inside** the object's sealed body, and building one needs
/// the object's content key and its envelope locator. The old producer drew both and returned them
/// *after* the body was already sealed. ⇒ every ordering failed:
///
/// | | |
/// |---|---|
/// | seal the body, then the attachments | the manifests exist and there is no body left to put them in |
/// | seal the body twice | the second draws a new key and a new locator, so the manifests name an envelope that was thrown away |
/// | hand the key in | the fault [[Q41.1]] closed one commit earlier, one layer up |
///
/// ⇒ the key and the locator are drawn **first**, at [`begin`](Self::begin); attachments are sealed
/// against them; their [`crate::attachment::PrivateManifest`] values go into the plaintext the caller
/// assembles; and [`finish`](Self::finish) takes that plaintext and consumes the draft.
///
/// ## ⛔⛔ One-shot, by consuming `self`
///
/// [`finish`](Self::finish) takes `self` by value. ⇒ there is no second finish, no attachment after a
/// finish, and no way to carry one draft's key onto another object's coordinates — each of those is a
/// compile error rather than a rule in a comment. ⓘ And the binding is supplied *at* finish, so a
/// draft is not yet an object: what it is, is a key and a locator that nothing else can name.
///
/// ## ⚡ Randomness
///
/// Two draws at [`begin`](Self::begin) — the content key and the locator — and two at
/// [`finish`](Self::finish), one nonce per sealed layer. Attachments cost their own on top; see
/// [`crate::attachment`]. A failure at any of them is [`EnvelopeRefusal::RandomnessUnavailable`] and
/// **nothing publishable comes back with it**: `begin` returns no draft, and a failed `finish` has
/// already consumed the draft, so there is no key-and-object pair for a caller to half-publish.
pub struct EnvelopeDraft {
    key: ContentKey,
    envelope_id: String,
}

impl core::fmt::Debug for EnvelopeDraft {
    /// ⚠⚠ Hand-written, because a derived one prints a content key.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EnvelopeDraft")
            .field("envelopeId", &self.envelope_id)
            .finish_non_exhaustive()
    }
}

impl EnvelopeDraft {
    /// Draw this object's content key and its locator — **both, here, and neither from a caller.**
    pub fn begin() -> Result<Self, EnvelopeRefusal> {
        let key = ContentKey::draw()?;
        let mut id = [0u8; ENVELOPE_ID_LEN];
        random::fill(&mut id).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
        Ok(EnvelopeDraft {
            key,
            envelope_id: b64(&id),
        })
    }

    /// The locator this object will carry. ⓘ Drawn, and derived from nothing.
    pub fn envelope_id(&self) -> &str {
        &self.envelope_id
    }

    /// Seal a whole file under this object, in one call.
    ///
    /// ⓘ The returned [`crate::attachment::SealedAttachment`] carries the chunks to publish and a
    /// [`crate::attachment::PrivateManifest`] to place in the body this draft has not taken yet.
    pub fn seal_attachment(
        &self,
        chunk_size: u64,
        descriptor: &crate::attachment::AttachmentDescriptor,
        plaintext: &[u8],
    ) -> Result<crate::attachment::SealedAttachment, crate::attachment::AttachmentRefusal> {
        crate::attachment::seal_attachment(
            &self.key,
            &self.envelope_id,
            chunk_size,
            descriptor,
            plaintext,
        )
    }

    /// Start sealing a file under this object chunk by chunk — **the streaming and resumable form.**
    ///
    /// ⚡ Safe to retry and re-seal any position within this draft's life, because every chunk nonce
    /// is drawn. ⛔ Resume across a process restart is still not offered: it would need the file key
    /// persisted, and there is no way to take one out. See [`crate::attachment::AttachmentSealer`].
    pub fn attachment_sealer(
        &self,
        chunk_size: u64,
        plaintext_len: u64,
        descriptor: &crate::attachment::AttachmentDescriptor,
    ) -> Result<crate::attachment::AttachmentSealer, crate::attachment::AttachmentRefusal> {
        crate::attachment::AttachmentSealer::begin(
            &self.envelope_id,
            chunk_size,
            plaintext_len,
            descriptor,
        )
    }

    /// Write the manifest for a streaming sealer of **this** draft.
    ///
    /// ⛔⛔ Refuses a sealer belonging to another draft with
    /// [`crate::attachment::AttachmentRefusal::NotThisEnvelope`], before the cipher. The manifest
    /// would name the other envelope and [`crate::attachment::open_manifest`] would refuse it later —
    /// but a producer that only finds out at opening time is a producer that publishes something
    /// unopenable.
    pub fn manifest_of(
        &self,
        sealer: &crate::attachment::AttachmentSealer,
    ) -> Result<crate::attachment::PrivateManifest, crate::attachment::AttachmentRefusal> {
        if sealer.envelope_id() != self.envelope_id {
            return Err(crate::attachment::AttachmentRefusal::NotThisEnvelope);
        }
        sealer.manifest(&self.key)
    }

    /// Seal the assembled body and hand back the object with the key its wraps distribute.
    ///
    /// ⛔ Consuming, which is the one-shot rule; see the type header.
    ///
    /// ⛔ The body's AAD is the routing bytes **followed by the header's exact bytes**, so a body
    /// cannot be moved onto another header even inside the same envelope, and a header cannot be moved
    /// to another envelope because its own AAD names that envelope's locator.
    pub fn finish(
        self,
        binding: &EnvelopeBinding,
        plaintext: &[u8],
    ) -> Result<(SealedEnvelope, ContentKey), EnvelopeRefusal> {
        let envelope = seal_with_locator(&self.key, &self.envelope_id, binding, plaintext)?;
        Ok((envelope, self.key))
    }
}

/// Seal a private header and a body under one content key and one already-drawn locator.
///
/// ⛔⛔ **Private, and the locator argument is exactly why.** A public function taking a locator is
/// [[Q41.1]]'s shape: the envelope's locator names the header's AAD and every attachment's wrapping
/// key, and a caller able to restate it could cross-wire two objects. Its one caller is
/// [`EnvelopeDraft::finish`], which passes the locator that draft drew for itself.
fn seal_with_locator(
    key: &ContentKey,
    envelope_id: &str,
    binding: &EnvelopeBinding,
    plaintext: &[u8],
) -> Result<SealedEnvelope, EnvelopeRefusal> {
    let private = private_header_bytes(binding)?;
    let envelope_id = envelope_id.to_owned();
    let routing = routing_aad(&RoutingBinding {
        v: binding.v,
        suite: binding.suite,
        envelope_id: &envelope_id,
    })?;

    let mut header_iv = [0u8; NONCE_LEN];
    random::fill(&mut header_iv).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;

    let mut body_aad = routing.clone();
    body_aad.extend_from_slice(&private);
    Ok(SealedEnvelope {
        v: binding.v,
        suite: binding.suite,
        envelope_id,
        header: SealedPayload {
            iv: header_iv,
            ciphertext: aead::seal(key.bytes(), &header_iv, &private, &routing),
        },
        payload: SealedPayload {
            iv,
            ciphertext: aead::seal(key.bytes(), &iv, plaintext, &body_aad),
        },
    })
}

/// Open an envelope's private header under `key`.
///
/// ⛔ The version and the suite are checked from the **public** bytes first, so a reader holding a key
/// and an envelope written to a rule it does not implement is told exactly that rather than *this did
/// not open*.
pub fn open_private_header(
    key: &ContentKey,
    sealed: &SealedEnvelope,
) -> Result<OpenedHeader, EnvelopeRefusal> {
    let routing = routing_aad(&sealed.routing())?;
    let bytes = aead::open(
        key.bytes(),
        &sealed.header.iv,
        &sealed.header.ciphertext,
        &routing,
    )
    .map_err(|_| EnvelopeRefusal::NotOpenable)?;
    let opened = decode_private_header(&bytes)?;
    // ⛔⛔ The header declares its own version and suite, and so do the public bytes. A mismatch is a
    // document whose two halves disagree about what rule it is written to, and picking either would be
    // choosing which of two statements to believe.
    if opened.v != sealed.v || opened.suite != sealed.suite {
        return Err(EnvelopeRefusal::Malformed("private header"));
    }
    Ok(opened)
}

/// Open an envelope's body under `key`, against the header it was sealed beside.
///
/// ⛔ The tag is the whole check. A plaintext comes back only if these exact bytes were sealed under
/// this exact key, this exact envelope **and** this exact header; there is no second, recomputable
/// comparison beside it, because a comparison a reader can make without the key is a comparison an
/// attacker can make without the key.
pub fn open_body(
    key: &ContentKey,
    sealed: &SealedEnvelope,
    header: &OpenedHeader,
) -> Result<Vec<u8>, EnvelopeRefusal> {
    let mut aad = routing_aad(&sealed.routing())?;
    aad.extend_from_slice(header.bytes());
    aead::open(
        key.bytes(),
        &sealed.payload.iv,
        &sealed.payload.ciphertext,
        &aad,
    )
    .map_err(|_| EnvelopeRefusal::NotOpenable)
}

/// The label one wrap is filed under, for one envelope and one device key.
///
/// ## ⛔⛔ Keyed, because the first cut was a verifier for guesses
///
/// It was `SHA-256(envelopeId ‖ privateHeaderBytes ‖ keyId)`, and it read as private because the
/// header is sealed. It was not. A hash is a **test**, and two of its three inputs are published
/// outright — the locator beside the ciphertext, and the device key id in its owner's identity record.
/// The third is exactly the thing an observer wants to confirm:
///
/// > ⇒ a relay proposes a header — a policy chain it can see, a resource path, an object and a
/// > revision, a reporter, a target — recomputes the tag against every published device key, and a
/// > single hit confirms **the whole coordinate set at once**. The same dictionary oracle
/// > `social-payload` was retired for, moved one layer down and pointed at the metadata rather than
/// > the body.
///
/// ⇒ the transcript is now an **HKDF info under the content key**. Computing a tag costs the key;
/// checking a guess costs the key; and the header's bytes are no longer an input at all, because with
/// a key in the schedule they bought nothing the key does not already give.
///
/// ⚡ **Who can still use it, which is the point of keeping it.** A sealer holds the key and can label
/// what it wrote; a member who has opened the envelope holds the key and can audit *which of my
/// devices were actually delivered to* in one pass. Neither could do that by trial-unwrapping — a
/// sealer does not hold the recipients' private keys, so without a label `distribution()` could not
/// answer at all.
///
/// ⛔⛔ **A label, never a binding.** It is not in the wrap's key schedule, exactly as the key id was
/// not: editing it does not move a wrap anywhere, it only makes the wrap unfindable under the name it
/// now claims. ⓘ Which is why a device that has opened nothing does not need it — see
/// [`unwrap_content_key`].
pub fn delivery_tag(key: &ContentKey, envelope_id: &str, key_id: &str) -> String {
    b64(&kdf::hkdf_sha256(
        key.bytes(),
        social_delivery_domain().as_bytes(),
        &transcript(social_delivery_domain())
            .text(envelope_id)
            .text(key_id)
            .into_bytes(),
        32,
    ))
}

/// The **engine envelope's** public fields, for one envelope and its wraps.
///
/// ⛔⛔ **Rendered from the same fields the cipher reads, so this is the published set rather than a
/// second description of it.** A test scans what this returns for every private coordinate — the
/// audience identity, the generation, the resource path, the author, the target — and for the body.
///
/// ⚠⚠ **Not *what a server sees*.** This function knows nothing about the record that will carry these
/// bytes, and that record has a DID, a collection and a key of its own. A test over this output proves
/// a property of the envelope; end-to-end traffic privacy needs [[Q34]]'s schema and filing rule and is
/// **unproved**.
pub fn published_bytes(sealed: &SealedEnvelope, wraps: &[WrappedContentKey]) -> Vec<u8> {
    let mut w = transcript(social_routing_domain())
        .u64(sealed.v as u64)
        .u64(sealed.suite.tag())
        .text(&sealed.envelope_id)
        .field(&sealed.header.iv)
        .field(&sealed.header.ciphertext)
        .field(&sealed.payload.iv)
        .field(&sealed.payload.ciphertext)
        .u64(wraps.len() as u64);
    for wrap in wraps {
        w = w
            .text(&wrap.delivery_tag)
            .field(&wrap.ephemeral_public)
            .field(&wrap.iv)
            .field(&wrap.encrypted_key)
            .field(&wrap.kem_ciphertext);
    }
    w.into_bytes()
}

/// The coordinates one content-key wrap is addressed to.
///
/// ⛔⛔ **Every field here is either published or the recipient's own knowledge about itself, and that
/// is a requirement rather than an observation.** A recipient has to derive this context *before* it
/// holds the content key, so a private coordinate in here would have to be published beside the
/// ciphertext to be usable — which is precisely the correlation Q40 removed. ⇒ the object id, the
/// revision, the audience identity and the generation are **gone**, replaced by the envelope's drawn
/// locator and the digest of its sealed bytes.
///
/// ⚡ The wrap is still a **separate** ciphertext with a separate key schedule: it is bound to this
/// envelope rather than inheriting a context from whatever envelope a caller handed it.
pub struct WrapBinding<'a> {
    /// Format version.
    pub v: u16,
    /// Which cipher composition.
    pub suite: EnvelopeSuite,
    /// The envelope's drawn locator.
    pub envelope_id: &'a str,
    /// [`SealedEnvelope::digest`] — a commitment to the exact envelope this key opens.
    pub envelope_digest: &'a str,
    /// The recipient account.
    pub recipient: &'a str,
    /// The identity record the recipient's device list was read from.
    ///
    /// ⚡⚡ **This is what stops a wrap being replayed against a device list read at another moment**,
    /// and it is the same binding D43 puts on an epoch: what a sealer says it read about a recipient is
    /// this value, and a reader compares it against what it derives for itself.
    pub identity_record_id: &'a str,
    /// The addressed device key id.
    pub key_id: &'a str,
}

/// One recipient device's wrapped content key.
///
/// ⛔⛔ **There is no `key_id` field, and its absence is the point.** A device key id is published in
/// its owner's identity record, so a stable key id on every wrap let a relay group a Space's envelopes
/// by the set of devices addressed — an audience fingerprint under another name, which is what Q40
/// forbids. ⇒ what is published instead is a [`delivery_tag`] only somebody who has opened the
/// envelope can compute, and a device with nothing open yet finds its own wrap by trying them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedContentKey {
    /// The per-envelope, per-device label this wrap is filed under.
    ///
    /// ⚠ A **label** and never the binding, exactly as the key id was: changing it does not move the
    /// wrap, it only makes the wrap unfindable under the name it now claims.
    pub delivery_tag: String,
    /// Raw uncompressed SEC1 ephemeral ECDH public point.
    pub ephemeral_public: [u8; 65],
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext || tag` of the raw content key.
    pub encrypted_key: Vec<u8>,
    /// ML-KEM ciphertext. ⚠ Always present — see [`unwrap_content_key`].
    pub kem_ciphertext: Vec<u8>,
}

fn wrap_info(b: &WrapBinding) -> Result<Vec<u8>, EnvelopeRefusal> {
    check_format(b.v, b.suite)?;
    check_text("envelopeId", b.envelope_id)?;
    check_text("envelopeDigest", b.envelope_digest)?;
    check_text("recipient", b.recipient)?;
    check_text("identityRecordId", b.identity_record_id)?;
    check_text("keyId", b.key_id)?;
    Ok(social_wrap_info(&SocialWrapCtx {
        suite: b.suite.tag(),
        envelope_id: b.envelope_id,
        envelope_digest: b.envelope_digest,
        recipient: b.recipient,
        identity_record_id: b.identity_record_id,
        key_id: b.key_id,
    }))
}

/// Wrap a content key for one device key.
///
/// ⚡ Always hybrid, for [`crate::epoch::wrap_epoch_key_for_device`]'s reason: a device key package
/// carries both halves and both are validated at publication, so there is no state in which half of one
/// is available. A recipient key that will not parse is refused here rather than producing a wrap
/// nobody can open.
pub fn wrap_content_key(
    key: &ContentKey,
    device_ecdh_public: &[u8],
    device_mlkem_public: &[u8],
    binding: &WrapBinding,
    delivery_tag: &str,
) -> Result<WrappedContentKey, EnvelopeRefusal> {
    let info = wrap_info(binding)?;
    check_text("deliveryTag", delivery_tag)?;
    let ephemeral = EcdhKeyPair::generate().map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
    let ecdh_shared = ephemeral
        .diffie_hellman(device_ecdh_public)
        .map_err(|_| EnvelopeRefusal::UnusableRecipientKey)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(device_mlkem_public)
        .map_err(|_| EnvelopeRefusal::UnusableRecipientKey)?;

    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;

    Ok(WrappedContentKey {
        delivery_tag: delivery_tag.to_string(),
        ephemeral_public: ephemeral.public_raw(),
        iv,
        encrypted_key: aead::seal(&wrapping_key, &iv, key.bytes(), &info),
        kem_ciphertext,
    })
}

/// Unwrap a content key addressed to one of this device's keys.
///
/// ⛔⛔ **`binding.key_id` must be the key `me` actually is.** It is inside the HKDF context, so a wrap
/// addressed to another device of the same person fails to open rather than opening under the wrong
/// name — and so does one addressed to another account, another envelope, or an envelope whose sealed
/// bytes have been edited.
///
/// ⚡ This is also how a device **finds** its wrap now that no public label names it: it builds the
/// binding out of the published envelope and its own identity, and tries. A failure here is *not this
/// device's wrap* and *this wrap is damaged* at once, which is the same indistinguishability
/// [`EnvelopeRefusal::NotOpenable`] already carries and for the same reason.
pub fn unwrap_content_key(
    me: &DeviceKeyPair,
    wrapped: &WrappedContentKey,
    binding: &WrapBinding,
) -> Result<ContentKey, EnvelopeRefusal> {
    let info = wrap_info(binding)?;
    let ecdh_shared = me
        .agree(&wrapped.ephemeral_public)
        .map_err(|_| EnvelopeRefusal::NotOpenable)?;
    let kem_shared = me
        .decapsulate(&wrapped.kem_ciphertext)
        .map_err(|_| EnvelopeRefusal::NotOpenable)?;
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);
    let raw = aead::open(&wrapping_key, &wrapped.iv, &wrapped.encrypted_key, &info)
        .map_err(|_| EnvelopeRefusal::NotOpenable)?;
    if raw.len() != KEY_LEN {
        return Err(EnvelopeRefusal::NotOpenable);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&raw);
    Ok(ContentKey(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "did:plc:issuer";
    const BOB: &str = "did:plc:bob";

    /// Seal one envelope under a key the test already holds — **a test fixture, and there is no
    /// public equivalent.**
    ///
    /// ⚡ The tests below are cipher tests: they hold a key, seal with it, tamper with the bytes and
    /// open again, so a producer that hands the key back only at the end is the wrong shape for them.
    /// ⛔⛔ What is deliberately *not* here is a way for a caller outside this crate to do the same —
    /// [`EnvelopeDraft`] is the only public producer, it draws its own key and its own locator, and
    /// the composition tests in `wisy-social` drive **that** and nothing else. ⓘ The locator is drawn
    /// here for the same reason it is drawn there: [`seal_with_locator`] takes one, and a fixture that
    /// let a test choose it would be the fixture proving a property the product does not have.
    fn seal_envelope(
        key: &ContentKey,
        binding: &EnvelopeBinding,
        plaintext: &[u8],
    ) -> Result<SealedEnvelope, EnvelopeRefusal> {
        let mut id = [0u8; ENVELOPE_ID_LEN];
        random::fill(&mut id).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
        seal_with_locator(key, &b64(&id), binding, plaintext)
    }

    fn resource() -> Vec<String> {
        vec!["space:abc".to_string(), "section:def".to_string()]
    }

    fn mark(head_id: &str, revision: u64) -> GenerationMark {
        GenerationMark {
            head_id: head_id.to_string(),
            revision,
        }
    }

    /// Two marks, as a header carries them.
    ///
    /// ⓘ Interned so the fixture binding can borrow them for `'static`, which keeps every one of the
    /// forty-odd call sites below reading `binding(&r)` and nothing else.
    fn marks() -> &'static [GenerationMark] {
        static M: std::sync::OnceLock<Vec<GenerationMark>> = std::sync::OnceLock::new();
        M.get_or_init(|| vec![mark("head-m", 7), mark("head-s", 11)])
    }

    /// The same two leaves, one of them moved on.
    fn marks_moved() -> &'static [GenerationMark] {
        static M: std::sync::OnceLock<Vec<GenerationMark>> = std::sync::OnceLock::new();
        M.get_or_init(|| vec![mark("head-m", 7), mark("head-s2", 12)])
    }

    fn binding(resource: &[String]) -> EnvelopeBinding<'_> {
        EnvelopeBinding {
            v: ENVELOPE_VERSION,
            suite: EnvelopeSuite::AesGcmHybridV1,
            purpose: EnvelopePurpose::Object,
            issuer: ISSUER,
            resource,
            object_id: "object-1",
            revision: 3,
            audience_id: "audience-1",
            policy_revision: 2,
            generation: "generation-1",
            generation_marks: marks(),
            representation: PayloadRepresentation::Inline,
            author: ISSUER,
            target: None,
        }
    }

    fn wrap_binding<'a>(envelope_id: &'a str, digest: &'a str, key_id: &'a str) -> WrapBinding<'a> {
        WrapBinding {
            v: ENVELOPE_VERSION,
            suite: EnvelopeSuite::AesGcmHybridV1,
            envelope_id,
            envelope_digest: digest,
            recipient: BOB,
            identity_record_id: "identity-record-1",
            key_id,
        }
    }

    #[test]
    fn an_envelope_seals_and_opens_against_its_own_two_layers() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let b = binding(&r);
        let sealed = seal_envelope(&key, &b, b"a private body").unwrap();
        let header = open_private_header(&key, &sealed).unwrap();
        assert_eq!(header.audience_id(), "audience-1");
        assert_eq!(header.generation(), "generation-1");
        assert_eq!(header.generation_marks(), marks());
        assert_eq!(header.resource(), r.as_slice());
        assert_eq!(
            open_body(&key, &sealed, &header).unwrap(),
            b"a private body"
        );
    }

    /// ⛔⛔ **The public bytes name nothing about the object, and two envelopes of one audience share
    /// no value in the clear.**
    ///
    /// The first draft published the whole coordinate set — issuer, resource, object, revision,
    /// audience identity, generation, author, target. A relay could then group a Space's ciphertexts
    /// into audience-shaped sets and watch them move without opening one, which is Q40. ⇒ asserted the
    /// only way that means anything: two envelopes sealed under the **same** audience, place and
    /// author share nothing but the version and the suite.
    #[test]
    fn the_public_bytes_of_two_envelopes_of_one_audience_have_nothing_in_common() {
        let r = resource();
        let b = binding(&r);
        let one = seal_envelope(&ContentKey::draw().unwrap(), &b, b"one").unwrap();
        let two = seal_envelope(&ContentKey::draw().unwrap(), &b, b"two").unwrap();

        assert_ne!(one.envelope_id, two.envelope_id, "the locator is drawn");
        let routing = routing_aad(&one.routing()).unwrap();
        // ⓘ The positive control: the routing bytes really are what the cipher authenticates, so this
        //   is not passing because the transcript is empty.
        assert!(!routing.is_empty());
        assert!(routing
            .windows(one.envelope_id.len())
            .any(|w| w == one.envelope_id.as_bytes()));

        for private in [
            "did:plc:issuer",
            "space:abc",
            "section:def",
            "object-1",
            "audience-1",
        ] {
            assert!(
                !routing
                    .windows(private.len())
                    .any(|w| w == private.as_bytes()),
                "{private} is in the clear"
            );
        }
    }

    /// ⛔⛔ **The published bytes carry nothing a holder of the ciphertext can compute from a guess.**
    ///
    /// The first draft also put an unkeyed `SHA-256` of the plaintext in the metadata. A relay that
    /// suspects a short body — a verdict, a DID, a price — hashes its candidates and compares, and the
    /// header answers *yes* without the key ever being involved.
    #[test]
    fn the_published_bytes_cannot_confirm_a_guess_at_the_body() {
        let r = resource();
        let b = binding(&r);
        let key = ContentKey::draw().unwrap();
        let yes = seal_envelope(&key, &b, b"approved").unwrap();
        let no = seal_envelope(&key, &b, b"rejected").unwrap();

        for sealed in [&yes, &no] {
            let bytes = published_bytes(sealed, &[]);
            assert!(!bytes.is_empty());
            for guess in [b"approved".as_slice(), b"rejected".as_slice()] {
                assert!(!bytes.windows(guess.len()).any(|w| w == guess));
                let digest = wisy_crypto::hash::sha256(guess);
                assert!(!bytes.windows(32).any(|w| w == digest));
            }
        }
        assert_ne!(yes.payload.ciphertext, no.payload.ciphertext);
    }

    /// ⛔⛔ **A private header cannot be moved onto another envelope, and a body cannot be moved onto
    /// another header.**
    #[test]
    fn the_two_layers_cannot_be_recombined() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let one = seal_envelope(&key, &binding(&r), b"one").unwrap();
        let two = seal_envelope(&key, &binding(&r), b"two").unwrap();

        // One envelope's sealed header, dropped into the other. Its AAD names the first locator.
        let grafted = SealedEnvelope {
            header: one.header.clone(),
            ..two.clone()
        };
        assert_eq!(
            open_private_header(&key, &grafted),
            Err(EnvelopeRefusal::NotOpenable)
        );

        // And one envelope's body, under the other's header — same key, same audience, same place.
        let header_of_two = open_private_header(&key, &two).unwrap();
        let swapped = SealedEnvelope {
            payload: one.payload.clone(),
            ..two.clone()
        };
        assert_eq!(
            open_body(&key, &swapped, &header_of_two),
            Err(EnvelopeRefusal::NotOpenable)
        );
    }

    /// ⛔⛔ **A member holding the content key can forge a well-formed private header, and the body
    /// does not follow it.**
    ///
    /// ⚡ This is the half of *editing a coordinate fails closed* that needs the raw key, which is why
    /// it lives here: [`ContentKey`] deliberately has no accessor, and only this module's own test
    /// child can reach the bytes. `wisy-social` holds the other half — that every coordinate an
    /// authority sets really does reach these bytes.
    #[test]
    fn a_forged_header_does_not_carry_the_body_with_it() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let sealed = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let routing = routing_aad(&sealed.routing()).unwrap();
        let elsewhere = vec!["space:other".to_string()];

        let edits = [
            EnvelopeBinding {
                issuer: BOB,
                ..binding(&r)
            },
            EnvelopeBinding {
                resource: &elsewhere,
                ..binding(&r)
            },
            EnvelopeBinding {
                object_id: "object-2",
                ..binding(&r)
            },
            EnvelopeBinding {
                revision: 4,
                ..binding(&r)
            },
            EnvelopeBinding {
                audience_id: "audience-2",
                ..binding(&r)
            },
            EnvelopeBinding {
                generation: "generation-2",
                ..binding(&r)
            },
            EnvelopeBinding {
                generation_marks: marks_moved(),
                ..binding(&r)
            },
            EnvelopeBinding {
                policy_revision: 3,
                ..binding(&r)
            },
            EnvelopeBinding {
                representation: PayloadRepresentation::Detached,
                ..binding(&r)
            },
            EnvelopeBinding {
                author: BOB,
                ..binding(&r)
            },
            EnvelopeBinding {
                purpose: EnvelopePurpose::Evidence,
                ..binding(&r)
            },
            EnvelopeBinding {
                target: Some(TargetRef {
                    uri: "at://x",
                    cid: "bafy",
                    revision: 1,
                }),
                ..binding(&r)
            },
        ];
        for (i, edit) in edits.iter().enumerate() {
            let forged = private_header_bytes(edit).unwrap();
            let tampered = SealedEnvelope {
                header: SealedPayload {
                    iv: sealed.header.iv,
                    ciphertext: aead::seal(key.bytes(), &sealed.header.iv, &forged, &routing),
                },
                ..sealed.clone()
            };
            // ⓘ The header itself opens — that is the point: a member really can rewrite it.
            let opened = open_private_header(&key, &tampered).expect("a member can forge a header");
            assert_eq!(
                open_body(&key, &tampered, &opened),
                Err(EnvelopeRefusal::NotOpenable),
                "edit {i} was accepted"
            );
        }
        // ⓘ The control: untouched, the same key opens the same body.
        let honest = open_private_header(&key, &sealed).unwrap();
        assert_eq!(open_body(&key, &sealed, &honest).unwrap(), b"body");
    }

    /// ⛔ A header that decodes but is not the bytes this build would have written is refused, so a
    /// hostile encoder cannot produce a second reading of one document.
    #[test]
    fn a_header_that_is_not_canonical_is_refused() {
        let r = resource();
        let mut bytes = private_header_bytes(&binding(&r)).unwrap();
        assert!(decode_private_header(&bytes).is_ok());
        bytes.push(0);
        assert_eq!(
            decode_private_header(&bytes),
            Err(EnvelopeRefusal::Malformed("private header"))
        );
    }

    #[test]
    fn an_unknown_version_stops_before_the_ciphertext_is_touched() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let sealed = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let future = SealedEnvelope { v: 9, ..sealed };
        assert_eq!(
            open_private_header(&key, &future),
            Err(EnvelopeRefusal::UnsupportedVersion(9))
        );
    }

    #[test]
    fn every_bound_field_moves_the_bytes() {
        let r = resource();
        let base = private_header_bytes(&binding(&r)).unwrap();
        let elsewhere = vec!["space:abc".to_string(), "section:ghi".to_string()];
        let variants = [
            private_header_bytes(&EnvelopeBinding {
                purpose: EnvelopePurpose::Evidence,
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                resource: &elsewhere,
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                object_id: "object-2",
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                revision: 4,
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                audience_id: "audience-2",
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                generation: "generation-2",
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                generation_marks: marks_moved(),
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                policy_revision: 3,
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                representation: PayloadRepresentation::Detached,
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                author: BOB,
                ..binding(&r)
            }),
            private_header_bytes(&EnvelopeBinding {
                target: Some(TargetRef {
                    uri: "at://x",
                    cid: "bafy",
                    revision: 1,
                }),
                ..binding(&r)
            }),
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(v.as_ref().unwrap(), &base, "variant {i} did not move");
        }
    }

    #[test]
    fn a_wrap_opens_only_on_the_device_and_the_envelope_it_names() {
        let (device, _) = DeviceKeyPair::generate().unwrap();
        let (other, _) = DeviceKeyPair::generate().unwrap();
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let mine = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let elsewhere = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let (id, digest) = (mine.envelope_id.clone(), mine.digest());
        let wrapped = wrap_content_key(
            &key,
            &device.ecdh_public(),
            &device.mlkem_public(),
            &wrap_binding(&id, &digest, "key-1"),
            "tag-1",
        )
        .unwrap();

        // ⓘ `expect_err` rather than `assert_eq!` on the whole `Result`, because [`ContentKey`] is
        // deliberately not `PartialEq`: a key that can be compared is a key that can be compared
        // against a guess, and there is no honest use for one here.
        let refused = |b: &WrapBinding, me: &DeviceKeyPair| {
            unwrap_content_key(me, &wrapped, b).expect_err("this must not open")
        };
        assert!(
            unwrap_content_key(&device, &wrapped, &wrap_binding(&id, &digest, "key-1")).is_ok()
        );
        assert_eq!(
            refused(&wrap_binding(&id, &digest, "key-1"), &other),
            EnvelopeRefusal::NotOpenable
        );
        assert_eq!(
            refused(&wrap_binding(&id, &digest, "key-2"), &device),
            EnvelopeRefusal::NotOpenable
        );
        // ⛔ Another envelope entirely, and another envelope wearing this one's locator.
        let (other_id, other_digest) = (elsewhere.envelope_id.clone(), elsewhere.digest());
        assert_eq!(
            refused(&wrap_binding(&other_id, &other_digest, "key-1"), &device),
            EnvelopeRefusal::NotOpenable
        );
        assert_eq!(
            refused(&wrap_binding(&id, &other_digest, "key-1"), &device),
            EnvelopeRefusal::NotOpenable
        );
    }

    /// ⛔⛔ **A delivery tag cannot be computed or checked without the content key — the whole
    /// published set plus a *correct* guess at the private header is not enough.**
    ///
    /// ⚡ This is the attack the unkeyed version lost to, stated as the test: give an adversary every
    /// public value there is — the drawn locator, every device key id — and hand it the private header
    /// **exactly right**, which is more than a relay could ever have. It still cannot produce the tag.
    /// ⓘ Under the old `SHA-256(envelopeId ‖ headerBytes ‖ keyId)` this test could not have been
    /// written: the guess *was* the computation.
    #[test]
    fn a_delivery_tag_cannot_be_computed_or_confirmed_from_a_guess() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let one = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let two = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let t1 = delivery_tag(&key, &one.envelope_id, "key-1");

        // ⓘ The control: it is a function of the key, so the same inputs reproduce it.
        assert_eq!(t1, delivery_tag(&key, &one.envelope_id, "key-1"));
        // Same key, same audience, same place, another envelope — and the labels have nothing to do
        // with one another, so a relay cannot follow a device across the objects it receives.
        assert_ne!(t1, delivery_tag(&key, &two.envelope_id, "key-1"));
        assert_ne!(t1, delivery_tag(&key, &one.envelope_id, "key-2"));
        // ⛔⛔ **A different content key is a different tag**, which is what makes the key the thing
        //     being tested for rather than the coordinates.
        let other = ContentKey::draw().unwrap();
        assert_ne!(t1, delivery_tag(&other, &one.envelope_id, "key-1"));

        // ⛔⛔ The adversary's whole position: the locator, the key ids, and the private header
        //     **correct**. Every unkeyed function of that material — the old transcript included —
        //     and none of them is the tag.
        let header = open_private_header(&key, &one).unwrap();
        for guess in [
            b64(&sha256(
                &transcript(social_delivery_domain())
                    .text(&one.envelope_id)
                    .field(header.bytes())
                    .text("key-1")
                    .into_bytes(),
            )),
            b64(&sha256(
                &transcript(social_delivery_domain())
                    .text(&one.envelope_id)
                    .text("key-1")
                    .into_bytes(),
            )),
            b64(&sha256(header.bytes())),
        ] {
            assert_ne!(t1, guess, "a tag computable without the key");
        }
        // ⇒ and it is nowhere in the published bytes of the envelope it labels either.
        assert!(!published_bytes(&one, &[])
            .windows(t1.len())
            .any(|w| w == t1.as_bytes()));
    }

    /// ⛔ Rewriting a wrap's label does not move it: the label is not in the key schedule, so the wrap
    /// still opens for the device it was made for and is simply filed under a name nobody looks up.
    #[test]
    fn a_rewritten_delivery_tag_does_not_move_a_wrap() {
        let (device, _) = DeviceKeyPair::generate().unwrap();
        let (other, _) = DeviceKeyPair::generate().unwrap();
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let sealed = seal_envelope(&key, &binding(&r), b"body").unwrap();
        let (id, digest) = (sealed.envelope_id.clone(), sealed.digest());
        let mut wrapped = wrap_content_key(
            &key,
            &device.ecdh_public(),
            &device.mlkem_public(),
            &wrap_binding(&id, &digest, "key-1"),
            &delivery_tag(&key, &id, "key-1"),
        )
        .unwrap();
        wrapped.delivery_tag = delivery_tag(&key, &id, "key-2");
        assert!(
            unwrap_content_key(&device, &wrapped, &wrap_binding(&id, &digest, "key-1")).is_ok()
        );
        assert_eq!(
            unwrap_content_key(&other, &wrapped, &wrap_binding(&id, &digest, "key-1"))
                .expect_err("another device"),
            EnvelopeRefusal::NotOpenable
        );
        assert_eq!(
            unwrap_content_key(&device, &wrapped, &wrap_binding(&id, &digest, "key-2"))
                .expect_err("the name it now claims"),
            EnvelopeRefusal::NotOpenable
        );
    }

    /// ⚡⚡ **A generation is a commitment over every leaf's whole identity, so a change in any one of
    /// six coordinates renames it — and the order the leaves were handed in never does.**
    ///
    /// ⛔⛔ Two of those coordinates are the ones the second cut lacked. `issuer` separates two
    /// accounts' `membership`; `scope` separates one issuer's `membership` over a Space from the same
    /// issuer's over a section; and `head_id` separates two **rival** heads that share a revision,
    /// which is the pair a number can never tell apart.
    #[test]
    fn a_generation_commitment_covers_every_leaf_coordinate_and_no_ordering() {
        let members = vec!["space:abc".to_string(), "members".to_string()];
        let supporters = vec!["space:abc".to_string(), "supporters".to_string()];
        let whole = Scope::new(vec!["space:abc"], Vec::<String>::new());
        let section = Scope::new(vec!["space:abc", "wing"], Vec::<String>::new());
        #[allow(clippy::too_many_arguments)]
        fn leaf<'a>(
            issuer: &'a str,
            kind: &'a str,
            scope: &'a Scope,
            collection: &'a [String],
            head_id: &'a str,
            revision: u64,
        ) -> GenerationLeaf<'a> {
            GenerationLeaf {
                issuer,
                kind,
                scope,
                collection,
                head_id,
                revision,
            }
        }
        let base = [
            leaf("did:plc:a", "membership", &whole, &members, "head-m", 4),
            leaf("did:plc:a", "supporter", &whole, &supporters, "head-s", 9),
        ];
        let name = generation_commitment("audience-1", 2, &base);

        // ⓘ The control: the same set names the same generation.
        assert_eq!(name, generation_commitment("audience-1", 2, &base));
        // ⛔⛔ Order is the caller's accident, never a different answer.
        let swapped = [base[1], base[0]];
        assert_eq!(name, generation_commitment("audience-1", 2, &swapped));
        assert_eq!(generation_marks(&base), generation_marks(&swapped));

        // ⛔⛔ Every coordinate of every leaf moves it, and so does the policy it belongs to.
        for moved in [
            // the head revision
            [
                leaf("did:plc:a", "membership", &whole, &members, "head-m", 5),
                base[1],
            ],
            // ⛔⛔ a **rival** head at the very same revision
            [
                leaf("did:plc:a", "membership", &whole, &members, "head-rival", 4),
                base[1],
            ],
            // ⛔⛔ a different issuer's word
            [
                leaf("did:plc:b", "membership", &whole, &members, "head-m", 4),
                base[1],
            ],
            // ⛔⛔ the same issuer and kind at a narrower scope
            [
                leaf("did:plc:a", "membership", &section, &members, "head-m", 4),
                base[1],
            ],
            // a different collection
            [
                leaf("did:plc:a", "membership", &whole, &supporters, "head-m", 4),
                base[1],
            ],
            // a different kind
            [
                leaf("did:plc:a", "role", &whole, &members, "head-m", 4),
                base[1],
            ],
        ] {
            assert_ne!(name, generation_commitment("audience-1", 2, &moved));
        }
        for moved in [
            generation_commitment("audience-1", 2, &[base[0]]),
            generation_commitment("audience-1", 3, &base),
            generation_commitment("audience-2", 2, &base),
        ] {
            assert_ne!(name, moved);
        }
    }

    /// ⚡⚡ **One seal takes exactly four draws — counted, not sampled.**
    ///
    /// ⛔⛔ The first draft of this test asserted that two drawn nonces differ. That is a
    /// **probability**, and a suite that reports it as *reuse is impossible* is reporting something it
    /// did not measure. What is measurable is the count and the source, and both are below. ⓘ The
    /// honest ceiling stays where [`wisy_crypto::random::fault`] states it: a repeated nonce means the
    /// platform repeated a draw, because no function in this module takes one.
    ///
    /// ⓘ It was two draws before Q40 split the envelope. The locator and the header nonce are the two
    /// that joined, and both are drawn for the same reason the others are.
    ///
    /// ⓘ No `cfg` gate: `wisy-crypto/fault-injection` is a **dev-dependency** of this crate, so the
    /// door exists in every test build and in no release build — the same arrangement
    /// [`crate::checkpoint`]'s randomness test already relies on.
    #[test]
    fn one_seal_takes_one_key_draw_one_locator_and_two_nonces() {
        use wisy_crypto::random::fault;
        let r = resource();
        let b = binding(&r);

        fault::restore();
        let key = ContentKey::draw().unwrap();
        assert_eq!(fault::draws(), 1, "a content key is one draw and no more");
        seal_envelope(&key, &b, b"body").unwrap();
        assert_eq!(
            fault::draws(),
            4,
            "a seal adds the locator and one nonce for each of the two layers"
        );
        fault::restore();
    }

    /// ⛔⛔ **A randomness failure is a refusal with nothing written, at every draw.**
    #[test]
    fn a_randomness_failure_is_a_refusal_and_never_a_fallback() {
        use wisy_crypto::random::fault;
        let r = resource();
        let b = binding(&r);

        fault::fail_after(0);
        assert_eq!(
            ContentKey::draw().expect_err("the platform gave nothing"),
            EnvelopeRefusal::RandomnessUnavailable
        );
        fault::restore();

        // ⇒ and the failure *inside* the operation, at each of the three draws a seal makes.
        for after in 1..=3 {
            fault::fail_after(after);
            let key = ContentKey::draw().expect("the first draw succeeds");
            assert_eq!(
                seal_envelope(&key, &b, b"body").expect_err("a draw failed"),
                EnvelopeRefusal::RandomnessUnavailable,
                "draw {after} did not refuse"
            );
            fault::restore();
        }
        // ⓘ The control: with the platform back, the same call succeeds.
        assert!(seal_envelope(&ContentKey::draw().unwrap(), &b, b"body").is_ok());
    }

    /// ⚡⚡ **Nothing but the draw feeds the key, the locator or the nonces**, and holding the door
    /// fixed is how that is stated rather than hoped: the whole envelope repeats, byte for byte, and
    /// stops repeating the moment the door is handed back.
    #[test]
    fn the_key_the_locator_and_the_nonces_come_from_the_draw_and_from_nothing_else() {
        use wisy_crypto::random::fault;
        let r = resource();
        let b = binding(&r);

        fault::feed(&[0xA5, 0x5A, 0x13]);
        let first = seal_envelope(&ContentKey::draw().unwrap(), &b, b"body").unwrap();
        let second = seal_envelope(&ContentKey::draw().unwrap(), &b, b"body").unwrap();
        fault::restore();
        assert_eq!(first.envelope_id, second.envelope_id);
        assert_eq!(first.payload.iv, second.payload.iv);
        assert_eq!(first.payload.ciphertext, second.payload.ciphertext);
        assert_eq!(first.header.ciphertext, second.header.ciphertext);

        // ⓘ The control: with the platform back, the same two calls diverge — so the equality above is
        //   the fixed door and not a constant hiding in the code.
        let third = seal_envelope(&ContentKey::draw().unwrap(), &b, b"body").unwrap();
        assert_ne!(first.envelope_id, third.envelope_id);
        assert_ne!(first.payload.ciphertext, third.payload.ciphertext);
    }

    #[test]
    fn a_second_key_does_not_open_the_first_key_s_envelope() {
        let r = resource();
        let b = binding(&r);
        let one = ContentKey::draw().unwrap();
        let two = ContentKey::draw().unwrap();
        let sealed = seal_envelope(&one, &b, b"body").unwrap();
        assert_eq!(
            open_private_header(&two, &sealed),
            Err(EnvelopeRefusal::NotOpenable)
        );
    }

    #[test]
    fn an_audience_identity_is_a_path_and_not_a_set() {
        let outer = "policy-outer".to_string();
        let inner = "policy-inner".to_string();
        assert_ne!(
            audience_identity(&[outer.clone(), inner.clone()]),
            audience_identity(&[inner, outer])
        );
    }

    #[test]
    fn a_content_key_never_prints_itself() {
        assert_eq!(
            format!("{:?}", ContentKey::draw().unwrap()),
            "ContentKey(<redacted>)"
        );
    }
}
