//! Where a signature meets an account — the only place an artefact becomes evidence.
//!
//! ## ⛔⛔ The fact that was missing, in one line
//!
//! A signature proves *who held a key*. An authorisation record names *who its author is*. Everything
//! in `wisy_protocol::authz` checked the first and copied the second, and nothing anywhere compared
//! them. Four artefacts, four bypasses, all measured green on `60bea37` — see `tests/bypasses.rs`.
//!
//! ⇒ every producer in this module takes a [`VerifiedSigner`], which is `wisy-engine`'s proved answer
//! to *this key is the one this DID signs with*, and refuses unless:
//!
//! 1. the artefact's `issuer` **is** that signer's DID — else [`AuthzRefusal::WrongIssuer`];
//! 2. the signature verified under **that signer's key** — same refusal, same reason;
//! 3. the signer is the account's **current** one — else [`AuthzRefusal::SignerRetired`].
//!
//! ## ⚡ Three, because a retired key is not a forger
//!
//! Rule three is separate from rules one and two on purpose. A key an account has rotated away from
//! signed real things while it was in force, and an account's history has to survive its rotations —
//! that is the same argument [`wisy_engine::EngineSpaceAuthority`] makes about a Space outliving its
//! founder's server. ⇒ [`historically_signed`] reads such a statement as **history**, and what it
//! returns cannot enter evidence.

use wisy_engine::VerifiedSigner;
use wisy_protocol::authz::{
    check_claim_artefact, check_claim_signature_only, check_delegation_chain,
    check_revocation_artefact, AuthzRefusal, ChainLink, Claim, Evidence as RawEvidence, Revocation,
    Scope, SignatureCheckedClaim, SignatureCheckedGrant, SignatureCheckedRevocation,
};

use crate::authority::VerifiedAuthority;

/// Whether `signer` is the account `issuer` names, signing with the key that made `signer_key`, right
/// now.
fn signer_answers_for(
    signer: &VerifiedSigner,
    issuer: &str,
    signer_key: &[u8; 32],
) -> Result<(), AuthzRefusal> {
    if signer.did() != issuer || signer.signing_public() != signer_key {
        return Err(AuthzRefusal::WrongIssuer);
    }
    if !signer.is_current() {
        return Err(AuthzRefusal::SignerRetired);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// claims
// ---------------------------------------------------------------------------

/// A claim whose author is **proved**, which is in force, and which nobody has withdrawn or replaced.
///
/// ⛔ Private fields, one producer, read-only getters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClaim {
    checked: SignatureCheckedClaim,
    issuer_record_id: String,
}

impl VerifiedClaim {
    /// Its derived name.
    pub fn id(&self) -> &str {
        self.checked.id()
    }
    /// The opaque kind token. ⓘ Compared, never interpreted — what it *means* is [[Q37]].
    pub fn kind(&self) -> &str {
        self.checked.kind()
    }
    /// Who asserted it — proved, not read off the record.
    pub fn issuer(&self) -> &str {
        self.checked.issuer()
    }
    /// Who it is about.
    pub fn subject(&self) -> &str {
        self.checked.subject()
    }
    /// Where it applies.
    pub fn scope(&self) -> &Scope {
        self.checked.scope()
    }
    /// When it took effect.
    pub fn not_before(&self) -> u64 {
        self.checked.not_before()
    }
    /// When it stops, exclusive.
    pub fn not_after(&self) -> u64 {
        self.checked.not_after()
    }
    /// The identity record the issuer's key was proved from.
    ///
    /// ⚡ Carried so a consumer can say *which* record it believed, which is what makes a stale reader's
    /// answer explicable rather than merely wrong.
    pub fn issuer_record_id(&self) -> &str {
        &self.issuer_record_id
    }
}

/// Prove a claim end to end — the **only** way to obtain a [`VerifiedClaim`].
///
/// ⚠ **The order is the message**: shape and signature first (in `wisy-protocol`), then the author,
/// then the withdrawal, then the replacement. ⓘ Withdrawal before supersession before the window, for
/// the reason the protocol layer already keeps: a person shown *expired* about a claim that was
/// withdrawn learns the softer of two true things.
pub fn verified_claim(
    c: &Claim,
    signature: &[u8; 64],
    signer: &VerifiedSigner,
    now_ms: u64,
    revocations: &[VerifiedRevocation],
    superseded_by: Option<&VerifiedClaim>,
) -> Result<VerifiedClaim, AuthzRefusal> {
    // ⛔⛔ **Signature-only, and the window is judged at the *end* of this function.** The first cut of
    // this call used `check_claim_artefact`, which checks the window itself — so at an instant where a
    // claim was both withdrawn and expired the answer came back `Expired`, and the softer of two true
    // things is exactly the one that must not win. Caught by the test that already existed for the
    // rule, one layer down, before it moved up here.
    let checked = check_claim_signature_only(c, signature, signer.signing_public())?;
    signer_answers_for(signer, checked.issuer(), checked.signer_key())?;

    if revocations
        .iter()
        .any(|r| r.authorises(checked.id(), checked.issuer(), now_ms))
    {
        return Err(AuthzRefusal::Revoked);
    }
    // ⛔⛔ **A verified successor, never an `Option<&str>` the caller chose.** The old signature took a
    // bare id, so *this was replaced* was a sentence any caller could say about anybody's claim. A
    // replacement is a claim in its own right and has to be proved like one — by the **same** issuer,
    // naming **this** id.
    if let Some(newer) = superseded_by {
        if newer.issuer() == checked.issuer() && newer.checked.supersedes() == Some(checked.id()) {
            return Err(AuthzRefusal::Superseded {
                by: newer.id().to_string(),
            });
        }
    }
    check_claim_artefact(c, signature, signer.signing_public(), now_ms)?;
    Ok(VerifiedClaim {
        issuer_record_id: signer.identity_record_id().to_string(),
        checked,
    })
}

// ---------------------------------------------------------------------------
// withdrawals
// ---------------------------------------------------------------------------

/// A withdrawal whose author is proved — the only kind that ends anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRevocation {
    checked: SignatureCheckedRevocation,
}

impl VerifiedRevocation {
    /// Who withdrew it.
    pub fn issuer(&self) -> &str {
        self.checked.issuer()
    }
    /// The derived id it withdraws.
    pub fn target(&self) -> &str {
        self.checked.target()
    }
    /// When it takes effect.
    pub fn revoked_at(&self) -> u64 {
        self.checked.revoked_at()
    }

    /// Whether this bites on `target_id`, issued by `target_issuer`, at `now_ms`.
    ///
    /// ⚠⚠ **A stranger's withdrawal is not a weaker withdrawal, it is not one at all.** `false` rather
    /// than a refusal, deliberately: a record withdrawing somebody else's statement is noise a reader
    /// ignores, and raising it would let anybody make a target *unreadable* by publishing rubbish.
    pub fn authorises(&self, target_id: &str, target_issuer: &str, now_ms: u64) -> bool {
        self.target() == target_id && self.issuer() == target_issuer && now_ms >= self.revoked_at()
    }
}

/// Prove a withdrawal — the **only** way to obtain a [`VerifiedRevocation`].
pub fn verified_revocation(
    r: &Revocation,
    signature: &[u8; 64],
    signer: &VerifiedSigner,
    _now_ms: u64,
) -> Result<VerifiedRevocation, AuthzRefusal> {
    let checked = check_revocation_artefact(r, signature, signer.signing_public())?;
    signer_answers_for(signer, checked.issuer(), checked.signer_key())?;
    Ok(VerifiedRevocation { checked })
}

// ---------------------------------------------------------------------------
// delegation
// ---------------------------------------------------------------------------

/// A delegation chain whose **every link** was issued by the account it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGrant {
    checked: SignatureCheckedGrant,
}

impl VerifiedGrant {
    /// Who ends up holding it.
    pub fn subject(&self) -> &str {
        self.checked.subject()
    }
    /// What they hold — the narrowest scope in the chain.
    pub fn scope(&self) -> &Scope {
        self.checked.scope()
    }
    /// The id of the last link.
    pub fn id(&self) -> &str {
        self.checked.id()
    }
    /// Whether this proves the holder may take `action` on `resource`.
    pub fn permits(&self, resource: &[String], action: &str) -> bool {
        self.checked.permits(resource, action)
    }
}

/// Prove a delegation chain end to end — the **only** way to obtain a [`VerifiedGrant`].
///
/// `signers` is one proved signer per link, root first, in the chain's own order.
///
/// ⛔⛔ **Every link, not just the root.** The version this replaces checked the root's key against the
/// authority and left the rest to a caller-supplied `issuer_public` beside a caller-written
/// `Grant::issuer`. So a chain the founder had delegated to Bob was extended by anybody who wrote
/// Bob's DID on a second link — measured, `tests/bypasses.rs`.
pub fn verified_grant(
    chain: &[ChainLink],
    authority: &VerifiedAuthority,
    signers: &[VerifiedSigner],
    now_ms: u64,
) -> Result<VerifiedGrant, AuthzRefusal> {
    let checked = check_delegation_chain(
        chain,
        authority.signing_public(),
        authority.scope_path(),
        now_ms,
    )?;
    if signers.len() != checked.issuers().len() {
        return Err(AuthzRefusal::MissingEvidence(
            "a proved signer for every link of this chain",
        ));
    }
    // ⓘ The root's issuer is checked against the authority as well as against its own signer: the
    // authority's key already had to sign it, and this says the DID on the record is that account's
    // rather than a name somebody put beside a borrowed key.
    if checked
        .issuers()
        .first()
        .is_some_and(|root| root.did != authority.did())
    {
        return Err(AuthzRefusal::WrongIssuer);
    }
    for (link, signer) in checked.issuers().iter().zip(signers) {
        signer_answers_for(signer, &link.did, &link.signing_public)?;
    }
    Ok(VerifiedGrant { checked })
}

// ---------------------------------------------------------------------------
// history
// ---------------------------------------------------------------------------

/// A statement that was signed while its author's key was the one in force.
///
/// ⛔ **Not evidence, and there is no conversion to any type that is.** It answers *did this account
/// write this, back then* — which a history view needs and an authorisation decision must not use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalStatement {
    id: String,
    issuer: String,
    at_seq: u64,
}

impl HistoricalStatement {
    /// The statement's derived name.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Whose it was.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// Which position of their identity line signed it.
    pub fn at_seq(&self) -> u64 {
        self.at_seq
    }
}

/// Read a claim as history: signed by this account, at a position of its line, whether or not that key
/// is still the one in force.
///
/// ⚠ It still refuses a forgery — the signature must verify under **that** signer's key and the DID
/// must match. What it does not ask is whether the key was rotated away from since.
pub fn historically_signed(
    c: &Claim,
    signature: &[u8; 64],
    signer: &VerifiedSigner,
) -> Result<HistoricalStatement, AuthzRefusal> {
    let checked = check_claim_signature_only(c, signature, signer.signing_public())?;
    if signer.did() != checked.issuer() || signer.signing_public() != checked.signer_key() {
        return Err(AuthzRefusal::WrongIssuer);
    }
    Ok(HistoricalStatement {
        id: checked.id().to_string(),
        issuer: checked.issuer().to_string(),
        at_seq: signer.identity_seq(),
    })
}

// ---------------------------------------------------------------------------
// evidence
// ---------------------------------------------------------------------------

/// What a reader holds about one subject, and what it can vouch it looked for.
///
/// ⛔⛔ **The only kind of evidence a verdict in this crate accepts**, and it takes
/// [`VerifiedClaim`]s alone. `wisy_protocol::authz::Evidence` takes signature-checked ones, which is
/// correct for a mechanism layer and is exactly what must not reach a product answer: the `issuer` on
/// one of those is a string a record chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    raw: RawEvidence,
}

impl Evidence {
    /// A reader that knows who it is asking about and **nothing else**.
    pub fn about(subject: impl Into<String>) -> Self {
        Evidence {
            raw: RawEvidence::about(subject),
        }
    }

    /// Add a claim whose author this reader proved, **about this subject**.
    ///
    /// ⛔⛔ **Fallible, and the check it carries was a live bypass until the positive control caught
    /// it.** [`wisy_protocol::authz::EvidenceClaim`] holds a kind, an issuer and a scope and not the
    /// subject, so `Evidence::about(reader).with(claim_about_a_stranger)` satisfied a membership
    /// policy and the reader was admitted on somebody else's claim. ⓘ Refused rather than silently
    /// dropped: a wiring mistake that quietly weakens an answer is worse than one that stops.
    pub fn with(mut self, claim: &VerifiedClaim) -> Result<Self, AuthzRefusal> {
        if claim.subject() != self.raw.subject() {
            return Err(AuthzRefusal::WrongSubject);
        }
        self.raw = self.raw.with(&claim.checked);
        Ok(self)
    }

    /// Add a coverage proof, checked against a head this reader proved.
    ///
    /// ⚡⚡ **This replaced a caller's word.** It used to take `CoverageObservation` — a bare kind a
    /// reader asserted it had surveyed — which earned a *wrong* negative about any issuer it had not
    /// looked at, because a policy leaf names a kind **and an issuer**. [[Q36]]'s ruling changed the
    /// unit; [`crate::verified_coverage`] is the only producer, and it recomputes the enumeration
    /// against a signed head.
    pub fn covered(mut self, proof: &crate::VerifiedCoverage) -> Self {
        self.raw = self.raw.covered(proof.unit().clone());
        self
    }

    /// Who is being asked about.
    pub fn subject(&self) -> &str {
        self.raw.subject()
    }

    pub(crate) fn raw(&self) -> &RawEvidence {
        &self.raw
    }
}
