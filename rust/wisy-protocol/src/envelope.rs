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
//! ## ⛔⛔ What the metadata is for, and why the field list is a privacy decision
//!
//! Every field in [`envelope_aad`] is **authenticated and never encrypted**. That is what stops a
//! ciphertext being moved; it is also, exactly, the list of things a relay can see, because an opener
//! has to reconstruct these bytes before AES-GCM will produce a plaintext. ⇒ the body, its
//! attachments, their names and their types are **payload** and appear nowhere in the transcript.
//! There is no field here for them and there must not be one.
//!
//! ⛔⛔ **And *nothing derived from the plaintext* may be here either, which is a stronger rule and the
//! one the first draft broke.** That draft carried an unkeyed `SHA-256` of the body in the metadata,
//! for the honest reason that a sealer should not be able to name one body and carry another. But a
//! digest anybody can recompute is a **verifier for guesses**: a relay holding a short or guessable
//! body — *approved* / *rejected*, a DID, a price, a one-line report — hashes its candidates and reads
//! the answer off the header without touching the key. ⇒ the field is gone. AES-GCM already binds the
//! plaintext to the whole of this metadata: a ciphertext whose body is not the one the metadata names
//! does not open, which is the property the commitment was there for, obtained from the tag that was
//! being computed anyway. ⓘ Registry row `social-payload` is **retired** rather than deleted, so the
//! name stays taken — see [`crate::info::LABELS`].
//!
//! ⚡⚡ **What the binding buys, one row per attack it ends:**
//!
//! | bound | so a ciphertext cannot be moved to |
//! |---|---|
//! | format version and suite | a reader judging it under a rule it was not written to |
//! | purpose | an envelope of another kind entirely — an evidence body read as an ordinary object |
//! | proved issuer | somebody else's authority |
//! | the exact resource path | a sibling place, or the place above it |
//! | object id **and** revision | another object, or another revision of the same one |
//! | audience identity **and** generation | another audience, or the same audience before it was re-keyed |
//! | representation | a detached manifest read as an inline body |
//! | author, and the exact target | another author's statement, or the same statement about another thing |
//!
//! ## ⛔⛔ An unknown version stops before anything is judged under the old rule
//!
//! [`envelope_aad`] checks the declared version and the suite **first** and returns
//! [`EnvelopeRefusal::UnsupportedVersion`] or [`EnvelopeRefusal::UnsupportedSuite`] before it renders
//! a byte. A reader that decrypted first and complained afterwards would be judging a document written
//! to a rule it does not implement, and reporting the failure as tampering — the fault Q32.4 measured
//! against a published artefact, on a third surface.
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

use crate::device::DeviceKeyPair;
use crate::framing::transcript;
use crate::info::{
    social_audience_domain, social_envelope_domain, social_wrap_info, SocialWrapCtx,
};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::b64;
use wisy_crypto::hash::sha256;
use wisy_crypto::mlkem;
use wisy_crypto::random;
use zeroize::Zeroizing;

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

/// Everything a sealed envelope's metadata authenticates.
///
/// ⛔ Plain borrowed fields, deliberately: this is the *shape* a caller assembles, and it proves
/// nothing on its own. What makes it authoritative is that `wisy-social` is the only thing that
/// assembles one from established facts — the same division as [`crate::authz::Claim`], which is a
/// struct anybody can type and which reaches no verdict until a proved signer has been compared
/// against it.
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
    /// The audience generation this content key belongs to.
    pub generation: u64,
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

/// The authenticated metadata of a sealed object, as bytes.
///
/// ⛔⛔ **The version and the suite are checked before a byte is rendered**, so a document written to a
/// rule this build does not implement is refused as *unimplemented* rather than decrypted and reported
/// as tampering. See the module header.
pub fn envelope_aad(b: &EnvelopeBinding) -> Result<Vec<u8>, EnvelopeRefusal> {
    match b.v {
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
    if !matches!(b.suite, EnvelopeSuite::AesGcmHybridV1) {
        return Err(EnvelopeRefusal::UnsupportedSuite(b.suite.tag()));
    }
    check_text("issuer", b.issuer)?;
    check_text("author", b.author)?;
    check_text("objectId", b.object_id)?;
    check_text("audienceId", b.audience_id)?;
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

    let w = transcript(social_envelope_domain())
        .u64(b.v as u64)
        .u64(b.suite.tag())
        .u64(b.purpose.tag())
        .text(b.issuer)
        .texts(b.resource)
        .text(b.object_id)
        .u64(b.revision)
        .text(b.audience_id)
        .u64(b.policy_revision)
        .u64(b.generation)
        .u64(b.representation.tag())
        .text(b.author);
    // ⓘ The optional is a tag byte and then two fields plus a number, so *absent* and *present with
    // empty strings* are different bytes — [`crate::framing`]'s rule, not a convention here.
    let w = match b.target {
        None => w.flag(false),
        Some(t) => w.flag(true).text(t.uri).text(t.cid).u64(t.revision),
    };
    Ok(w.into_bytes())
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

/// One object's content key.
///
/// ⛔⛔ **Drawn, never derived, and there is no way to read its bytes.** The two rules are one rule: a
/// key a caller could take out is a key a caller could put into another envelope, and a key derived
/// from anything at hand is a key somebody else can recompute. ⇒ two producers, [`ContentKey::draw`]
/// and [`unwrap_content_key`], and no accessor at all.
pub struct ContentKey(Zeroizing<[u8; KEY_LEN]>);

impl ContentKey {
    /// Draw a fresh content key from the platform's randomness.
    ///
    /// ⛔ [`EnvelopeRefusal::RandomnessUnavailable`] on failure, and there is no second path. See the
    /// variant.
    pub fn draw() -> Result<Self, EnvelopeRefusal> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        random::fill(key.as_mut_slice()).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
        Ok(ContentKey(key))
    }

    fn bytes(&self) -> &[u8; KEY_LEN] {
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

/// Seal `plaintext` under `key`, authenticating the whole of `binding`.
///
/// ⚡ **Exactly one draw**, for the nonce, and the metadata carries nothing derived from the bytes
/// being sealed — see the module header on why an unkeyed commitment was taken back out. The
/// plaintext is bound to the whole of `binding` by the AES-GCM tag, which is the property the
/// commitment was there for and is computed anyway.
pub fn seal_payload(
    key: &ContentKey,
    binding: &EnvelopeBinding,
    plaintext: &[u8],
) -> Result<SealedPayload, EnvelopeRefusal> {
    let aad = envelope_aad(binding)?;
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv).map_err(|_| EnvelopeRefusal::RandomnessUnavailable)?;
    Ok(SealedPayload {
        iv,
        ciphertext: aead::seal(key.bytes(), &iv, plaintext, &aad),
    })
}

/// Open a sealed payload under `key`, against the whole of `binding`.
///
/// ⛔ The tag is the whole check. A plaintext comes back only if these exact bytes were sealed under
/// this exact key **and** this exact metadata; there is no second, recomputable comparison beside it,
/// because a comparison a reader can make without the key is a comparison an attacker can make
/// without the key.
pub fn open_payload(
    key: &ContentKey,
    binding: &EnvelopeBinding,
    sealed: &SealedPayload,
) -> Result<Vec<u8>, EnvelopeRefusal> {
    let aad = envelope_aad(binding)?;
    aead::open(key.bytes(), &sealed.iv, &sealed.ciphertext, &aad)
        .map_err(|_| EnvelopeRefusal::NotOpenable)
}

/// The coordinates one content-key wrap is addressed to.
///
/// ⓘ Every field is also in [`EnvelopeBinding`] or in the recipient's own device package. It is
/// repeated here rather than derived because the wrap is a **separate** ciphertext with a separate key
/// schedule: a wrap that inherited its context from an envelope it was handed would be bound to
/// whatever envelope the caller handed it.
pub struct WrapBinding<'a> {
    /// Format version.
    pub v: u16,
    /// Which cipher composition.
    pub suite: EnvelopeSuite,
    /// What kind of envelope this key opens.
    pub purpose: EnvelopePurpose,
    /// The object's immutable identity.
    pub object_id: &'a str,
    /// Its immutable revision.
    pub revision: u64,
    /// The resolved audience's derived identity.
    pub audience_id: &'a str,
    /// The audience generation.
    pub generation: u64,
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedContentKey {
    /// The device key this is addressed to.
    ///
    /// ⚠ Also inside the HKDF context, so this field is a **label** and never the binding: changing it
    /// does not move the wrap, it only makes the wrap fail to open under the name it now claims.
    pub key_id: String,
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
    match b.v {
        0 => return Err(EnvelopeRefusal::RedundantVersion),
        v if !SUPPORTED_ENVELOPE_VERSIONS.contains(&v) => {
            return Err(EnvelopeRefusal::UnsupportedVersion(v))
        }
        _ => {}
    }
    check_text("objectId", b.object_id)?;
    check_text("audienceId", b.audience_id)?;
    check_text("recipient", b.recipient)?;
    check_text("identityRecordId", b.identity_record_id)?;
    check_text("keyId", b.key_id)?;
    Ok(social_wrap_info(&SocialWrapCtx {
        suite: b.suite.tag(),
        purpose: b.purpose.tag(),
        object_id: b.object_id,
        revision: b.revision,
        audience_id: b.audience_id,
        generation: b.generation,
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
) -> Result<WrappedContentKey, EnvelopeRefusal> {
    let info = wrap_info(binding)?;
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
        key_id: binding.key_id.to_string(),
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
/// name — and so does one addressed to another account, another object, another revision or another
/// generation.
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

    fn resource() -> Vec<String> {
        vec!["space:abc".to_string(), "section:def".to_string()]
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
            generation: 7,
            representation: PayloadRepresentation::Inline,
            author: ISSUER,
            target: None,
        }
    }

    fn wrap_binding(key_id: &str) -> WrapBinding<'_> {
        WrapBinding {
            v: ENVELOPE_VERSION,
            suite: EnvelopeSuite::AesGcmHybridV1,
            purpose: EnvelopePurpose::Object,
            object_id: "object-1",
            revision: 3,
            audience_id: "audience-1",
            generation: 7,
            recipient: BOB,
            identity_record_id: "identity-record-1",
            key_id,
        }
    }

    #[test]
    fn a_payload_seals_and_opens_against_its_own_metadata() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let b = binding(&r);
        let sealed = seal_payload(&key, &b, b"a private body").unwrap();
        assert_eq!(open_payload(&key, &b, &sealed).unwrap(), b"a private body");
    }

    /// ⛔⛔ **The metadata carries nothing a holder of the ciphertext can compute from a guess.**
    ///
    /// The first draft put an unkeyed `SHA-256` of the plaintext in the AAD. A relay that suspects a
    /// short body — a verdict, a DID, a price — hashes its candidates and compares, and the header
    /// answers *yes* without the key ever being involved. ⇒ asserted the only way that means anything:
    /// two envelopes with the **same** coordinates and **different** bodies have byte-identical
    /// authenticated metadata, so there is nothing in it to compare a guess against.
    #[test]
    fn the_metadata_cannot_confirm_a_guess_at_the_body() {
        let r = resource();
        let b = binding(&r);
        let key = ContentKey::draw().unwrap();
        let yes = seal_payload(&key, &b, b"approved").unwrap();
        let no = seal_payload(&key, &b, b"rejected").unwrap();

        let aad = envelope_aad(&b).unwrap();
        // ⓘ The positive control: the metadata really is what the cipher authenticates, so this is not
        //   passing because the transcript is empty.
        assert!(!aad.is_empty());
        assert!(aad.windows(6).any(|w| w == b"object"));

        // Neither body, nor any digest of either, is anywhere in what a relay holds.
        for guess in [b"approved".as_slice(), b"rejected".as_slice()] {
            assert!(!aad.windows(guess.len()).any(|w| w == guess));
            let digest = wisy_crypto::hash::sha256(guess);
            assert!(!aad.windows(32).any(|w| w == digest));
        }
        // ⇒ and the two ciphertexts are the only thing that differ, which is the point: a guess can be
        //   tested against them only by holding the key.
        assert_ne!(yes.ciphertext, no.ciphertext);
    }

    #[test]
    fn an_unknown_version_stops_before_the_ciphertext_is_touched() {
        let r = resource();
        let key = ContentKey::draw().unwrap();
        let b = binding(&r);
        let sealed = seal_payload(&key, &b, b"body").unwrap();
        let future = EnvelopeBinding {
            v: 9,
            ..binding(&r)
        };
        assert_eq!(
            open_payload(&key, &future, &sealed),
            Err(EnvelopeRefusal::UnsupportedVersion(9))
        );
    }

    #[test]
    fn every_bound_field_moves_the_bytes() {
        let r = resource();
        let base = envelope_aad(&binding(&r)).unwrap();
        let elsewhere = vec!["space:abc".to_string(), "section:ghi".to_string()];
        let variants = [
            envelope_aad(&EnvelopeBinding {
                purpose: EnvelopePurpose::Evidence,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                resource: &elsewhere,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                object_id: "object-2",
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                revision: 4,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                audience_id: "audience-2",
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                generation: 8,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                policy_revision: 3,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                representation: PayloadRepresentation::Detached,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
                author: BOB,
                ..binding(&r)
            }),
            envelope_aad(&EnvelopeBinding {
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
    fn a_wrap_opens_only_on_the_device_and_the_coordinates_it_names() {
        let (device, _) = DeviceKeyPair::generate().unwrap();
        let (other, _) = DeviceKeyPair::generate().unwrap();
        let key = ContentKey::draw().unwrap();
        let wrapped = wrap_content_key(
            &key,
            &device.ecdh_public(),
            &device.mlkem_public(),
            &wrap_binding("key-1"),
        )
        .unwrap();

        // ⓘ `expect_err` rather than `assert_eq!` on the whole `Result`, because [`ContentKey`] is
        // deliberately not `PartialEq`: a key that can be compared is a key that can be compared
        // against a guess, and there is no honest use for one here.
        let refused = |b: &WrapBinding, me: &DeviceKeyPair| {
            unwrap_content_key(me, &wrapped, b).expect_err("this must not open")
        };
        assert!(unwrap_content_key(&device, &wrapped, &wrap_binding("key-1")).is_ok());
        assert_eq!(
            refused(&wrap_binding("key-1"), &other),
            EnvelopeRefusal::NotOpenable
        );
        assert_eq!(
            refused(&wrap_binding("key-2"), &device),
            EnvelopeRefusal::NotOpenable
        );
        let moved = WrapBinding {
            revision: 4,
            ..wrap_binding("key-1")
        };
        assert_eq!(refused(&moved, &device), EnvelopeRefusal::NotOpenable);
        let regenerated = WrapBinding {
            generation: 8,
            ..wrap_binding("key-1")
        };
        assert_eq!(refused(&regenerated, &device), EnvelopeRefusal::NotOpenable);
    }

    /// ⚡⚡ **One seal takes exactly one fresh key and exactly one fresh nonce — counted, not sampled.**
    ///
    /// ⛔⛔ The first draft of this test asserted that two drawn nonces differ. That is a
    /// **probability**, and a suite that reports it as *reuse is impossible* is reporting something it
    /// did not measure. What is measurable is the count and the source, and both are below. ⓘ The
    /// honest ceiling stays where [`wisy_crypto::random::fault`] states it: a repeated nonce means the
    /// platform repeated a draw, because no function in this module takes one.
    ///
    /// ⓘ No `cfg` gate: `wisy-crypto/fault-injection` is a **dev-dependency** of this crate, so the
    /// door exists in every test build and in no release build — the same arrangement
    /// [`crate::checkpoint`]'s randomness test already relies on.
    #[test]
    fn one_seal_takes_exactly_one_key_draw_and_one_nonce_draw() {
        use wisy_crypto::random::fault;
        let r = resource();
        let b = binding(&r);

        fault::restore();
        let key = ContentKey::draw().unwrap();
        assert_eq!(fault::draws(), 1, "a content key is one draw and no more");
        seal_payload(&key, &b, b"body").unwrap();
        assert_eq!(fault::draws(), 2, "a seal adds exactly one nonce draw");
        fault::restore();
    }

    /// ⛔⛔ **A randomness failure is a refusal with nothing written, at either draw.**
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

        // ⇒ and the failure *inside* the operation: the key was drawn, the nonce could not be.
        fault::fail_after(1);
        let key = ContentKey::draw().expect("the first draw succeeds");
        assert_eq!(
            seal_payload(&key, &b, b"body").expect_err("the nonce draw failed"),
            EnvelopeRefusal::RandomnessUnavailable
        );
        fault::restore();
    }

    /// ⚡⚡ **Nothing but the draw feeds the key or the nonce**, and holding the door fixed is how that
    /// is stated rather than hoped: the whole ciphertext repeats, byte for byte, and stops repeating
    /// the moment the door is handed back.
    #[test]
    fn the_key_and_the_nonce_come_from_the_draw_and_from_nothing_else() {
        use wisy_crypto::random::fault;
        let r = resource();
        let b = binding(&r);

        fault::feed(&[0xA5, 0x5A, 0x13]);
        let first = seal_payload(&ContentKey::draw().unwrap(), &b, b"body").unwrap();
        let second = seal_payload(&ContentKey::draw().unwrap(), &b, b"body").unwrap();
        fault::restore();
        assert_eq!(
            first.iv, second.iv,
            "the nonce is the draw and nothing else"
        );
        assert_eq!(
            first.ciphertext, second.ciphertext,
            "the key is the draw and nothing else"
        );

        // ⓘ The control: with the platform back, the same two calls diverge — so the equality above is
        //   the fixed door and not a constant hiding in the code.
        let third = seal_payload(&ContentKey::draw().unwrap(), &b, b"body").unwrap();
        assert_ne!(first.ciphertext, third.ciphertext);
    }

    #[test]
    fn a_second_key_does_not_open_the_first_key_s_ciphertext() {
        let r = resource();
        let b = binding(&r);
        let one = ContentKey::draw().unwrap();
        let two = ContentKey::draw().unwrap();
        let sealed = seal_payload(&one, &b, b"body").unwrap();
        assert_eq!(
            open_payload(&two, &b, &sealed),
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
