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

/// A withdrawal whose signature verified under one key.
///
/// ⛔⛔ **It cannot withdraw anything, and that is the change.** The type before it was called
/// `VerifiedRevocation` and carried an `authorises(target_id, target_issuer, now)` that compared
/// [`Revocation::issuer`] — a string off the record — against the target claim's issuer string. Since
/// nothing bound that string to the key the signature was checked under, a withdrawal naming the
/// founder as its issuer and signed by anybody ended any claim the founder had ever made. Measured on
/// `60bea37`, in `tests/bypasses.rs`.
///
/// ⇒ `authorises` moved to `wisy_social::VerifiedRevocation`, which is built from this **plus** the
/// proved signer of the DID it names. ⓘ The one thing kept from the previous round is that the target
/// is compared at all: the function two rounds back never read [`Revocation::target`], so a caller who
/// forgot to match ids withdrew every claim by that issuer at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheckedRevocation {
    issuer: String,
    target: String,
    signer_key: [u8; 32],
    revoked_at: u64,
}

impl SignatureCheckedRevocation {
    /// Who the record **says** withdrew it. ⚠ A claim about its author, not a proof of one.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The derived id it withdraws.
    pub fn target(&self) -> &str {
        &self.target
    }
    /// The key the signature actually verified under.
    pub fn signer_key(&self) -> &[u8; 32] {
        &self.signer_key
    }
    /// When the withdrawal takes effect.
    pub fn revoked_at(&self) -> u64 {
        self.revoked_at
    }
}

/// Read a revocation and check its signature — the **only** way to obtain a
/// [`SignatureCheckedRevocation`].
pub fn check_revocation_artefact(
    r: &Revocation,
    signature: &[u8; 64],
    signer_key: &[u8; 32],
) -> Result<SignatureCheckedRevocation, AuthzRefusal> {
    check_revocation(r)?;
    check_revocation_signature(signer_key, r, signature)
        .map_err(|_| AuthzRefusal::SignatureInvalid)?;
    Ok(SignatureCheckedRevocation {
        issuer: r.issuer.to_string(),
        target: r.target.to_string(),
        signer_key: *signer_key,
        revoked_at: r.revoked_at,
    })
}
