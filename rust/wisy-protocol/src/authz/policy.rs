//! A policy expression **inside something signed** — because a bare one authorises nothing.
//!
//! ⛔⛔ **This module exists to close a seam, and the seam was structural rather than a bug.** The
//! evaluator takes a [`Predicate`] and answers whether evidence satisfies it. A verdict function that
//! takes a bare `&Predicate` therefore answers *whatever expression the caller handed it* — so the
//! whole audience decision came down to a value the calling code chose, with no statement anywhere
//! that the party who governs the resource had ever written it. Every check downstream was exact, and
//! the input was a suggestion.
//!
//! ⇒ [`PolicyStatement`] is the envelope, and it binds the four facts a policy is meaningless without:
//!
//! | | why it is in the signature |
//! |---|---|
//! | the **issuer** | otherwise anybody's policy is everybody's |
//! | the **resource**, as a path | otherwise a policy for one thing governs another — the `space:abcd` inside `space:abc` fault, one layer up |
//! | the **revision** | otherwise an old policy is replayable over the one that replaced it |
//! | the **version** | otherwise a build that does not implement the rule judges under it anyway |
//!
//! ## ⓘ What this is not
//!
//! **Not a wire schema.** There is no record name here, no NSID, no serialisation and no field order
//! anybody outside this workspace has agreed to — the transcript is internal, exactly as
//! [`super::Claim`]'s and [`super::Grant`]'s are, and it stays that way until [[Q34]] rules on names.
//! What it does buy today is that the *shape* of the trust decision is right, so the wire ruling is a
//! naming question rather than a redesign.

use super::{check_text, check_version, check_window, AuthzRefusal, Predicate, MAX_SCOPE_DEPTH};
use crate::framing::{transcript, Writer};
use crate::info::{authz_policy_domain, authz_policy_id_domain};
use crate::wire::derived_id;
use wisy_crypto::error::Result as CryptoResult;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// A policy expression as somebody published it, over a named resource at a named revision.
pub struct PolicyStatement<'a> {
    /// Format version — see [`super::AUTHZ_VERSION`].
    pub v: u16,
    /// Who published it. ⚠ Checked against the proved authority by the layer that holds meanings, not
    /// here: this module knows whether the bytes are the issuer's, and never whether the issuer counts.
    pub issuer: &'a str,
    /// What it governs, outermost segment first.
    pub resource: &'a [String],
    /// Which revision of that resource's policy this is.
    ///
    /// ⚡ Monotonic per resource and **in the signature**, so a policy somebody replaced cannot be
    /// presented as the one in force. ⓘ The comparison is the reader's — this crate carries the number
    /// and refuses to let it be changed without re-signing.
    pub revision: u64,
    /// The expression itself.
    pub policy: &'a Predicate,
    /// When it takes effect.
    pub not_before: u64,
    /// When it stops, exclusive.
    pub not_after: u64,
    /// Which signing-authority rule the issuer's signature is judged under, or `None`.
    pub authority_version: Option<u16>,
}

/// A predicate's contribution to a transcript.
///
/// ⚡ Tag-then-payload with fixed-width tags and counted branches, so no two distinct expressions
/// encode alike — the same injectivity [`crate::framing`] gives every other field, extended down a
/// tree. ⓘ The bounds are checked before this runs, so the recursion is over something already known
/// finite.
fn write_predicate(w: Writer, p: &Predicate) -> Writer {
    match p {
        Predicate::Anyone => w.u64(0),
        Predicate::Account(did) => w.u64(1).text(did),
        Predicate::Claim {
            kind,
            issuer,
            scope,
        } => scope.write(w.u64(2).text(kind).text(issuer)),
        Predicate::AllOf(branches) => write_branches(w.u64(3), branches),
        Predicate::AnyOf(branches) => write_branches(w.u64(4), branches),
    }
}

fn write_branches(w: Writer, branches: &[Predicate]) -> Writer {
    branches
        .iter()
        .fold(w.u64(branches.len() as u64), write_predicate)
}

/// Whether a policy statement is a shape this build reads, judged before any signature.
fn check_policy(s: &PolicyStatement) -> Result<(), AuthzRefusal> {
    check_version(s.v)?;
    check_text("policy.issuer", s.issuer)?;
    if s.resource.len() > MAX_SCOPE_DEPTH {
        return Err(AuthzRefusal::ScopeTooLarge);
    }
    for segment in s.resource {
        check_text("policy.resource", segment)?;
    }
    s.policy.check()?;
    check_window(s.not_before, s.not_after)
}

/// The bytes a policy statement's signature covers.
pub fn policy_signing_transcript(s: &PolicyStatement) -> Vec<u8> {
    let w = transcript(authz_policy_domain())
        .u64(s.v as u64)
        .text(s.issuer)
        .texts(s.resource)
        .u64(s.revision);
    write_predicate(w, s.policy)
        .u64(s.not_before)
        .u64(s.not_after)
        .declared_authority(s.authority_version)
        .into_bytes()
}

/// A policy statement's derived name. ⚡ Computed, never supplied — [[D64]]'s first clause.
///
/// ⓘ It arrived with the collection head, which commits to **ids**: without a derived name there is no
/// way for a rotation checkpoint to carry one policy forward and leave another behind, and *which
/// statements a retired key handed on* is exactly [[Q39]]'s question.
pub fn policy_id(s: &PolicyStatement) -> String {
    derived_id(authz_policy_id_domain(), &policy_signing_transcript(s))
}

/// Sign a policy statement.
pub fn sign_policy(signing: &Ed25519KeyPair, s: &PolicyStatement) -> [u8; 64] {
    signing.sign(&policy_signing_transcript(s))
}

/// Check a policy statement's **raw signature** and nothing else.
///
/// ⛔ Not authorisation evidence — see [`super::check_claim_signature`].
pub fn check_policy_signature(
    issuer_public: &[u8; 32],
    s: &PolicyStatement,
    signature: &[u8; 64],
) -> CryptoResult<()> {
    verify(issuer_public, &policy_signing_transcript(s), signature)
}

/// A policy whose signature verified under one key and whose window is open.
///
/// ⛔⛔ **Renamed from `VerifiedPolicy`, and the rename is the fix.** [`Self::issuer`] is a string the
/// record chose; the key was the caller's argument; nothing compared them. Mallory wrote the founder's
/// DID into `issuer`, signed with her own key, and got a `VerifiedPolicy` whose `issuer()` was the
/// founder — which the audience binding then accepted, because it compared DID **strings**. The Space's
/// audience became `Anyone`. Measured green on `60bea37`; `tests/bypasses.rs`.
///
/// ⛔ It carries the resource and the revision it was signed over, so a consumer cannot present it
/// about anything else — and it carries the key, so a consumer **can** compare the right thing.
/// ⓘ It is deliberately not an authorisation and not a current policy: whether this issuer governs that
/// resource, and whether this revision is the one in force, are both settled a layer up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheckedPolicy {
    id: String,
    issuer: String,
    resource: Vec<String>,
    revision: u64,
    policy: Predicate,
    signer_key: [u8; 32],
    not_before: u64,
    not_after: u64,
}

impl SignatureCheckedPolicy {
    /// Its derived name — what a collection head commits to.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Who the record **says** signed it. ⚠ Compare [`Self::signer_key`], never this, when the question
    /// is authority.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The key the signature actually verified under.
    pub fn signer_key(&self) -> &[u8; 32] {
        &self.signer_key
    }
    /// What it governs.
    pub fn resource(&self) -> &[String] {
        &self.resource
    }
    /// Which revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// The expression, read-only.
    pub fn policy(&self) -> &Predicate {
        &self.policy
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

/// Read a policy statement, check its signature under one key, and say whether its window is open.
pub fn check_policy_artefact(
    s: &PolicyStatement,
    signature: &[u8; 64],
    signer_key: &[u8; 32],
    now_ms: u64,
) -> Result<SignatureCheckedPolicy, AuthzRefusal> {
    check_policy(s)?;
    check_policy_signature(signer_key, s, signature).map_err(|_| AuthzRefusal::SignatureInvalid)?;
    super::check_live(s.not_before, s.not_after, now_ms)?;
    Ok(SignatureCheckedPolicy {
        id: policy_id(s),
        issuer: s.issuer.to_string(),
        resource: s.resource.to_vec(),
        revision: s.revision,
        policy: s.policy.clone(),
        signer_key: *signer_key,
        not_before: s.not_before,
        not_after: s.not_after,
    })
}
