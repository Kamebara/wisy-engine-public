//! Withdrawing a statement already published — and the exact size of what that buys.
//!
//! ⛔⛔ **A revocation reaches forward and nothing else.** It ends the admissibility of a claim or a
//! grant *from now on*. It does not un-read a plaintext, un-learn a key, or reach a copy somebody
//! already holds. ⚡ That is not a weakness of this record, it is what an authorisation record **is**:
//! forward secrecy is a property of the key schedule, and any surface that renders a revocation as
//! *unshared* is making a promise this protocol structurally cannot keep — the same sentence
//! [`crate::channel`]'s leave semantics already carry.
//!
//! ## ⚡⚡ One record for every family, not one per family
//!
//! A revocation names its target by **derived id** and says nothing about what kind of thing that is.
//! Withdrawing a claim and withdrawing a grant are the same act — *I take back what I signed* — and a
//! separate record per family would be one rule written twice, diverging the first time only one of
//! them was amended.
//!
//! ## ⚠⚠ Only the issuer, and the caller is the one who knows that
//!
//! A revocation verifies under a key that may sign for [`Revocation::issuer`]. Whether that issuer is
//! the party who signed the target is a fact about **the target**, which this record does not carry and
//! must not: a revocation naming its target's issuer would be a statement about somebody else's record
//! that a verifier could be tempted to believe. ⇒ [`revocation_authorises`] takes the target's issuer
//! as the caller established it.

use super::{check_text, check_version, AuthzRefusal};
use crate::framing::transcript;
use crate::info::authz_revocation_domain;
// ⓘ Aliased — see [`super::claim`]'s note.
use wisy_crypto::error::Result as CryptoResult;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// A withdrawal of one previously signed statement.
pub struct Revocation<'a> {
    /// Format version — see [`super::AUTHZ_VERSION`].
    pub v: u16,
    /// Who is withdrawing.
    pub issuer: &'a str,
    /// The derived id of the claim or grant being withdrawn.
    pub target: &'a str,
    /// When the withdrawal takes effect.
    ///
    /// ⚠ Judged against the instant the *reader* is asking about, and it is **not** backdatable into
    /// admissibility: a revocation with an instant in the future has simply not happened yet, and one
    /// in the past does not retroactively make an already-accepted act unlawful. It ends the future.
    pub revoked_at: u64,
    /// Which signing-authority rule the issuer's signature is judged under, or `None`.
    pub authority_version: Option<u16>,
}

/// Whether a revocation is a shape this build reads.
pub fn check_revocation(r: &Revocation) -> Result<(), AuthzRefusal> {
    check_version(r.v)?;
    check_text("revocation.issuer", r.issuer)?;
    check_text("revocation.target", r.target)?;
    if !crate::instant::representable(r.revoked_at) {
        return Err(AuthzRefusal::UnrepresentableInstant);
    }
    Ok(())
}

/// The bytes a revocation's signature covers.
pub fn revocation_signing_transcript(r: &Revocation) -> Vec<u8> {
    transcript(authz_revocation_domain())
        .u64(r.v as u64)
        .text(r.issuer)
        .text(r.target)
        .u64(r.revoked_at)
        .declared_authority(r.authority_version)
        .into_bytes()
}

/// Sign a revocation.
pub fn sign_revocation(signing: &Ed25519KeyPair, r: &Revocation) -> [u8; 64] {
    signing.sign(&revocation_signing_transcript(r))
}

/// Check a revocation's **raw signature** against a key, and nothing else.
///
/// ⛔ Not authorisation evidence — see [`super::check_claim_signature`] for why the name says so.
pub fn check_revocation_signature(
    issuer_public: &[u8; 32],
    r: &Revocation,
    signature: &[u8; 64],
) -> CryptoResult<()> {
    verify(issuer_public, &revocation_signing_transcript(r), signature)
}

/// A withdrawal whose signature has been verified under a key that may sign for its issuer.
///
/// ⛔⛔ **This type exists because the free function it replaces could answer `true` about bytes
/// nobody had checked.** `revocation_authorises(&Revocation, issuer, now)` took a *raw* record and
/// compared two strings; anything that could construct a `Revocation` literal — which is any caller,
/// the fields are public — could therefore make a claim or a grant unusable. A withdrawal is an act of
/// authority and has to be proved like one.
///
/// ⚠⚠ **It also names its target, and the version before this did not.** The old function never looked
/// at [`Revocation::target`] at all: the caller was expected to have matched the ids, and a caller that
/// forgot revoked every claim by that issuer at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRevocation {
    issuer: String,
    target: String,
    revoked_at: u64,
}

impl VerifiedRevocation {
    /// Who withdrew it.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The derived id it withdraws.
    pub fn target(&self) -> &str {
        &self.target
    }
    /// When the withdrawal takes effect.
    pub fn revoked_at(&self) -> u64 {
        self.revoked_at
    }

    /// Whether this withdrawal bites on `target_id`, issued by `target_issuer`, at `now_ms`.
    ///
    /// ⚠⚠ **A stranger's revocation is not a weaker revocation, it is not one at all.** Returning
    /// `false` rather than a refusal is deliberate: a record withdrawing somebody else's statement is
    /// noise a reader ignores, and raising it as an error would let anyone make a target *unreadable*
    /// by publishing rubbish about it.
    pub fn authorises(&self, target_id: &str, target_issuer: &str, now_ms: u64) -> bool {
        self.target == target_id && self.issuer == target_issuer && now_ms >= self.revoked_at
    }
}

/// Read a revocation and prove it — the **only** way to obtain a [`VerifiedRevocation`].
pub fn verify_revocation_artefact(
    r: &Revocation,
    signature: &[u8; 64],
    issuer_public: &[u8; 32],
) -> Result<VerifiedRevocation, AuthzRefusal> {
    check_revocation(r)?;
    check_revocation_signature(issuer_public, r, signature)
        .map_err(|_| AuthzRefusal::SignatureInvalid)?;
    Ok(VerifiedRevocation {
        issuer: r.issuer.to_string(),
        target: r.target.to_string(),
        revoked_at: r.revoked_at,
    })
}
