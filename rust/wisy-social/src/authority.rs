//! The Space authority, as something this crate **receives** and cannot mint.
//!
//! ## ⛔⛔ The seam this module used to be
//!
//! The first cut had `VerifiedAuthority::from_engine_verified(did, key, scope)` — public, with the
//! precondition written in the name and in a `⚠⚠` above it. That is not a boundary. Any caller could
//! type a DID and thirty-two bytes and hand back the result as the Engine's answer, and every exact
//! check downstream of it was exact about a value nobody had verified. ⓘ The doc comment on it even
//! said *that does not make a caller honest — nothing can*, which was true and was also the whole of
//! the defence.
//!
//! ⇒ the only way in now is [`VerifiedAuthority::of`], which takes a
//! [`VerifiedSpaceAuthority`] — a type with private fields whose one constructor is the Engine's walk
//! over a signed genesis, its signed succession and the founder's proved identity line. There is no
//! `new`, no `From<(String, [u8; 32])>`, and no field a caller can reach.
//!
//! ## ⚠⚠ And it must be `current`, not merely readable
//!
//! A Space whose founder line could not be read still *reads* — that is D68.5, and it is why the whole
//! Space surface survives its founder's server going dark. But *who governs this now* is a claim about
//! an account's key at this instant, and there is no honest version of it without the line. ⇒ an
//! authority whose standing is `incomplete` or `unknown` is refused here rather than downgraded: a
//! verifier that answered *not admitted* from it would turn an outage into a statement about a person.

use wisy_protocol::authz::AuthzRefusal;
use wisy_protocol::founding::{SpaceFounderStanding, VerifiedSpaceAuthority};

/// Who the Engine **proved** currently speaks for a scope.
///
/// ⓘ A thin, deliberate wrapper: it adds the *current-standing* rule, which is a product decision, and
/// carries nothing the Engine did not already establish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthority {
    proof: VerifiedSpaceAuthority,
}

impl VerifiedAuthority {
    /// Take an authority the Engine walked, if it is the one in force.
    ///
    /// ⛔ Refuses [`SpaceFounderStanding::Incomplete`] and [`SpaceFounderStanding::Unknown`] — see the
    /// module header.
    pub fn of(proof: &VerifiedSpaceAuthority) -> Result<Self, AuthzRefusal> {
        match proof.standing() {
            SpaceFounderStanding::Current => Ok(VerifiedAuthority {
                proof: proof.clone(),
            }),
            // ⓘ `MissingEvidence` rather than a refusal about the subject, because that is what it is:
            // the fact needed to answer was not established, and the caller's move is to fetch the
            // founder's identity line, not to tell somebody they are not welcome.
            SpaceFounderStanding::Incomplete => Err(AuthzRefusal::MissingEvidence(
                "the space has not followed the account that founded it",
            )),
            SpaceFounderStanding::Unknown => Err(AuthzRefusal::MissingEvidence(
                "the founder identity line behind this space was not read",
            )),
        }
    }

    /// The DID that speaks for this scope.
    pub fn did(&self) -> &str {
        self.proof.founder_did()
    }

    /// Its proved signing key.
    pub fn signing_public(&self) -> &[u8; 32] {
        self.proof.founder_signing_public()
    }

    /// The scope this authority covers.
    pub fn scope_path(&self) -> &[String] {
        self.proof.scope_path()
    }

    /// The Engine's proof, for a caller that needs to root a delegation chain on it.
    pub fn proof(&self) -> &VerifiedSpaceAuthority {
        &self.proof
    }

    /// Whether this authority covers `resource`.
    ///
    /// ⚠ Containment one way only: an authority over a Space covers a section inside it, and an
    /// authority over one section covers nothing above it.
    pub fn governs(&self, resource: &[String]) -> bool {
        self.proof.governs(resource)
    }
}
