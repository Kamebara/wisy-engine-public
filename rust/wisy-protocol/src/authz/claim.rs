//! A signed statement by one party about another, inside a scope and a window.
//!
//! ⚡⚡ **The engine checks that a claim is intact, in force and not withdrawn. It never checks whether
//! it is *true*.** Truth here is a product question — whether this issuer is one whose word counts for
//! this kind of statement is decided by a policy the WISY social verifier holds, and by a
//! [`super::Predicate`] that names the issuer explicitly. ⓘ That is why [`Claim::kind`] is an opaque
//! string: a mechanism that branched on the kind would be deciding meanings.
//!
//! ## ⛔ The payload is bound by hash and never read
//!
//! [`Claim::value`] is a digest of whatever the issuer is asserting. Carrying the payload itself would
//! put an arbitrary structure inside a signed protocol object, and then this crate would be parsing
//! documents it is defined not to understand — the `serde_json::Value`-as-authority shape. ⇒ the
//! signature covers the digest, the product layer holds the bytes, and a mismatch is that layer's to
//! notice with the digest this one pinned.

use super::{check_text, check_version, check_window, AuthzRefusal, Scope};
use crate::framing::transcript;
use crate::info::{authz_claim_domain, authz_claim_id_domain};
use crate::wire::derived_id;
// ⓘ Aliased rather than imported as `Result`. `wisy_crypto::error::Result<T>` fixes the error type to
// `CryptoError`, and this module's own answers are [`AuthzRefusal`] — one name for both would make
// every signature in the file read as though it returned the other one's failures.
use wisy_crypto::error::Result as CryptoResult;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// A signed statement about a subject.
pub struct Claim<'a> {
    /// Format version — see [`super::AUTHZ_VERSION`].
    pub v: u16,
    /// What kind of statement this is: an opaque token this module compares and never interprets.
    ///
    /// ⛔ **The one field a product noun would enter through**, so it is worth saying plainly that it
    /// carries the noun as *data*. `"role"`, `"label"`, `"entitlement"` are the social verifier's
    /// strings; this crate sees a text.
    pub kind: &'a str,
    /// Who is asserting it.
    pub issuer: &'a str,
    /// Who it is about. ⓘ Often, and not necessarily, a different party from the issuer — a
    /// self-issued claim is well-formed here and worth **nothing** until a policy names its issuer.
    pub subject: &'a str,
    /// Where it applies.
    pub scope: &'a Scope,
    /// A digest of the payload, or `None` when the kind is the whole statement.
    pub value: Option<&'a str>,
    /// When the issuer says they issued it.
    ///
    /// ⚠ Distinct from [`Self::not_before`] and not a synonym: a claim may be written today and take
    /// effect later. ⓘ It is signed and carried because it orders two claims by one issuer, which is
    /// what supersession needs — and it is **never** used as *now*.
    pub issued_at: u64,
    /// When it takes effect.
    pub not_before: u64,
    /// When it stops, exclusive.
    pub not_after: u64,
    /// A prior claim by the **same issuer** that this replaces, by its derived id.
    ///
    /// ⚡ Named forward, by the replacement, rather than the old one being edited: a record already
    /// published cannot be changed, and a supersession that worked by rewriting would be a claim about
    /// history rather than about now.
    pub supersedes: Option<&'a str>,
    /// Which signing-authority rule the issuer's signature is judged under
    /// ([`crate::delegation::rule_for`]), or `None` for the identity-only rule.
    pub authority_version: Option<u16>,
}

/// Whether a claim is a shape this build reads, judged before any signature.
///
/// ⚠ Order matters and this is the order: version, then shape, then window. A reader that checked the
/// signature first would have to reproduce a transcript it may not know how to build, which is exactly
/// how a valid record got reported as `bad signature` (Q32.4).
pub fn check_claim(c: &Claim) -> Result<(), AuthzRefusal> {
    check_version(c.v)?;
    check_text("claim.kind", c.kind)?;
    check_text("claim.issuer", c.issuer)?;
    check_text("claim.subject", c.subject)?;
    if let Some(value) = c.value {
        check_text("claim.value", value)?;
    }
    if let Some(id) = c.supersedes {
        check_text("claim.supersedes", id)?;
    }
    c.scope.check()?;
    if !crate::instant::representable(c.issued_at) {
        return Err(AuthzRefusal::UnrepresentableInstant);
    }
    check_window(c.not_before, c.not_after)
}

/// The bytes a claim's signature covers.
///
/// ⓘ No claim id in here, which is what lets the id be derived **from** these bytes — the construction
/// [`crate::capability::capability_id`], `branchId` and `identityRecordId` already share.
pub fn claim_signing_transcript(c: &Claim) -> Vec<u8> {
    let w = transcript(authz_claim_domain())
        .u64(c.v as u64)
        .text(c.kind)
        .text(c.issuer)
        .text(c.subject);
    let w = c.scope.write(w);
    w.opt_text(c.value)
        .u64(c.issued_at)
        .u64(c.not_before)
        .u64(c.not_after)
        .opt_text(c.supersedes)
        .declared_authority(c.authority_version)
        .into_bytes()
}

/// A claim's derived name. ⚡ Computed, never supplied — [[D64]]'s first clause.
pub fn claim_id(c: &Claim) -> String {
    derived_id(authz_claim_id_domain(), &claim_signing_transcript(c))
}

/// Sign a claim with the issuer's key.
pub fn sign_claim(signing: &Ed25519KeyPair, c: &Claim) -> [u8; 64] {
    signing.sign(&claim_signing_transcript(c))
}

/// Check a claim's **raw signature** against a key, and nothing else at all.
///
/// ⛔⛔ **The result of this is not authorisation evidence, and the name says so.** It answers one
/// question — *did the holder of this key write these bytes* — and says nothing about whether the
/// claim is in force, was withdrawn, was replaced, or is a shape this build reads. A caller that
/// treats an `Ok(())` here as *this claim counts* has skipped every other check in this module.
///
/// ⇒ [`verify_claim_artefact`] is the way in. This stays public because a key ceremony sometimes has
/// to check bytes on their own, and hiding it would mean somebody re-implementing the transcript.
pub fn check_claim_signature(
    issuer_public: &[u8; 32],
    c: &Claim,
    signature: &[u8; 64],
) -> CryptoResult<()> {
    verify(issuer_public, &claim_signing_transcript(c), signature)
}

/// A claim that has been read, checked against **one key**, and found to be in force at an instant.
///
/// ⛔⛔ **Not authorisation evidence, and the name is the whole of the change.** The type this replaces
/// was called `VerifiedClaim` and carried [`Claim::issuer`] — a *string* — as though the check had
/// established it. It had not: the key was the caller's argument and the DID was the record's own
/// field, with nothing anywhere comparing them. A claim naming the founder as its issuer, signed by
/// anybody at all, produced a `VerifiedClaim` whose `issuer()` was the founder, which is exactly what a
/// `Predicate::Claim { issuer: FOUNDER, … }` is looking for. Measured, not reasoned about:
/// `tests/bypasses.rs`.
///
/// ⇒ what this type says is *the holder of [`Self::signer_key`] wrote these bytes*. Who that key
/// belongs to is a different fact, established by identity verification, and the artefact only becomes
/// evidence once the two are put together — `wisy_social::verified_claim`.
///
/// ⓘ Everything on it is read-only for the older reason: a field that can be changed after the check
/// is a field the check did not cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheckedClaim {
    id: String,
    kind: String,
    issuer: String,
    subject: String,
    scope: Scope,
    signer_key: [u8; 32],
    supersedes: Option<String>,
    not_before: u64,
    not_after: u64,
}

impl SignatureCheckedClaim {
    /// The key the signature actually verified under.
    ///
    /// ⚠⚠ **This, not [`Self::issuer`], is what was proved.** A consumer that compares the DID and not
    /// this has compared two strings a record chose.
    pub fn signer_key(&self) -> &[u8; 32] {
        &self.signer_key
    }
    /// The prior claim by the same issuer this one says it replaces, if any.
    pub fn supersedes(&self) -> Option<&str> {
        self.supersedes.as_deref()
    }
    /// Its derived name.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// The opaque kind token.
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// Who asserted it.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// Who it is about.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Where it applies.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    /// When it took effect.
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    /// When it stops, exclusive.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}

/// Read a claim and check its signature under one key — the **only** way to obtain a
/// [`SignatureCheckedClaim`].
///
/// ⛔⛔ **Withdrawal and supersession are deliberately not here any more.** Both are questions about
/// *another party's authority*, and answering them needed a raw `&[VerifiedRevocation]` and a bare
/// `Option<&str>` the caller chose. A withdrawal that has not itself been bound to a proved signer
/// cannot end anything, so it is evaluated one layer up where the signer evidence exists —
/// `wisy_social::verified_claim`, which takes both as verified artefacts.
///
/// ⚠ **The order is the message, and every step of it is a different sentence:**
///
/// 1. version — *I do not implement this rule* is not an accusation;
/// 2. shape — *I could not read this* is a fact about the document;
/// 3. signature — *these bytes were not written by this key* is a fact about the writer;
/// 4. the window.
pub fn check_claim_artefact(
    c: &Claim,
    signature: &[u8; 64],
    signer_key: &[u8; 32],
    now_ms: u64,
) -> Result<SignatureCheckedClaim, AuthzRefusal> {
    check_claim(c)?;
    check_claim_signature(signer_key, c, signature).map_err(|_| AuthzRefusal::SignatureInvalid)?;
    let id = claim_id(c);
    super::check_live(c.not_before, c.not_after, now_ms)?;
    Ok(SignatureCheckedClaim {
        id,
        kind: c.kind.to_string(),
        issuer: c.issuer.to_string(),
        subject: c.subject.to_string(),
        scope: c.scope.clone(),
        signer_key: *signer_key,
        supersedes: c.supersedes.map(str::to_string),
        not_before: c.not_before,
        not_after: c.not_after,
    })
}

/// Check a claim's signature and shape **without** judging its window.
///
/// ⚡ For a statement being read as *history*: whether somebody wrote something, at a time when their
/// key was the one in force, is a different question from whether the statement is in force now, and
/// a reader answering the first must not have to pretend to the second. ⓘ Its result is the same
/// non-authoritative type, and it reaches nothing that decides anything.
pub fn check_claim_signature_only(
    c: &Claim,
    signature: &[u8; 64],
    signer_key: &[u8; 32],
) -> Result<SignatureCheckedClaim, AuthzRefusal> {
    check_claim(c)?;
    check_claim_signature(signer_key, c, signature).map_err(|_| AuthzRefusal::SignatureInvalid)?;
    Ok(SignatureCheckedClaim {
        id: claim_id(c),
        kind: c.kind.to_string(),
        issuer: c.issuer.to_string(),
        subject: c.subject.to_string(),
        scope: c.scope.clone(),
        signer_key: *signer_key,
        supersedes: c.supersedes.map(str::to_string),
        not_before: c.not_before,
        not_after: c.not_after,
    })
}
