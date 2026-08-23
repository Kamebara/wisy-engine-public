//! The Space authority, as something this crate **receives** and cannot mint.
//!
//! ## ⛔⛔ The seam this module used to be, twice over
//!
//! The first cut had `VerifiedAuthority::from_engine_verified(did, key, scope)` — public, with the
//! precondition written in the name. Any caller could type a DID and thirty-two bytes and hand back
//! the result as the Engine's answer.
//!
//! The second cut fixed that by taking `wisy_protocol::founding::VerifiedSpaceAuthority`, whose one
//! constructor is a walk over a signed genesis and a signed succession. It was **still** mintable, one
//! argument along: that walk takes a `FounderLineage::Resolved(&[FounderIdentityStep { … }])`, and a
//! `FounderIdentityStep` is a struct with public fields. So somebody holding a **retired** founder key
//! minted a successor of their own, signed both halves of a transition, typed the two-step lineage
//! that makes the chain settle, and was accepted here as the current authority — with the Engine's
//! identity-record verification never invoked at all. Measured green on `60bea37`;
//! `tests/bypasses.rs`.
//!
//! ⚡ It could not be closed in `wisy-protocol`: verifying an identity record is `wisy-engine`'s, and a
//! `pub(crate)` seal in the protocol crate shuts the engine out exactly as it shuts out a stranger. ⇒
//! the authoritative token moved to `wisy-engine`, this crate took the dependency, and the protocol
//! walk's answer became a **candidate** that reaches nothing here.
//!
//! ## ⚠⚠ And it must be `current`, not merely readable
//!
//! A Space whose founder line could not be read still *reads* — that is D68.5, and it is why the whole
//! Space surface survives its founder's server going dark. But *who governs this now* is a claim about
//! an account's key at this instant, and there is no honest version of it without the line. ⓘ That
//! refusal now lives in the Engine's producer, which is where the records are.

use wisy_engine::EngineSpaceAuthority;

/// Who the Engine **proved** currently speaks for a scope.
///
/// ⓘ A thin, deliberate wrapper. It carries nothing the Engine did not establish, and exists so that
/// this crate's meanings are expressed over a type whose only origin is that walk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthority {
    proof: EngineSpaceAuthority,
}

impl VerifiedAuthority {
    /// Take an authority the Engine walked.
    ///
    /// ⛔ There is no fallible half left here: [`wisy_engine::engine_space_authority`] already refuses
    /// anything but a `current` standing, and refuses a Space whose settled founding key is not the key
    /// its founder's verified identity line ends on. A second opinion about the same records would be
    /// two rules that have to agree.
    pub fn of(proof: &EngineSpaceAuthority) -> Self {
        VerifiedAuthority {
            proof: proof.clone(),
        }
    }

    /// The DID that speaks for this scope.
    pub fn did(&self) -> &str {
        self.proof.did()
    }

    /// Its proved signing key.
    ///
    /// ⚠⚠ **This is what a policy's signer is compared against**, and comparing the DID instead is the
    /// whole of bypass A.
    pub fn signing_public(&self) -> &[u8; 32] {
        self.proof.signing_public()
    }

    /// The scope this authority covers.
    pub fn scope_path(&self) -> &[String] {
        self.proof.scope_path()
    }

    /// The Engine's proof, for a caller that needs the founder's signer or the Space id.
    pub fn proof(&self) -> &EngineSpaceAuthority {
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
