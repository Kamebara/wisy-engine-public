//! The Space authority, as something this crate **receives** rather than computes.
//!
//! ⛔⛔ **The authority walk is not repeated here, and the type is shaped so it cannot be.** The Engine
//! already resolves who currently speaks for a Space — through founder succession, the identity line
//! and the authority floor, with every counterexample D68.1 to D68.5 cost a round each. A second walk
//! in this crate would be a second answer to a settled question, and the two would disagree the first
//! time only one of them was fixed.
//!
//! ⇒ [`VerifiedAuthority`]'s fields are private and there is exactly **one** constructor, whose name
//! states its own precondition. ⓘ That does not make a caller honest — nothing can — but it makes the
//! precondition impossible to meet by accident, and it puts the word *verified* at every call site
//! that asserts it.

use wisy_protocol::authz::{AuthzRefusal, Scope};

/// Who the Engine says currently speaks for a scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthority {
    did: String,
    signing_public: [u8; 32],
    scope_path: Vec<String>,
}

impl VerifiedAuthority {
    /// Take an authority the **Engine has already verified**.
    ///
    /// ⚠⚠ The caller is asserting that `did` and `signing_public` came out of the Engine's own Space
    /// authority resolution at the height being judged — not from a record's own claim about itself,
    /// and not from a server's answer. ⓘ There is no other way to build this type, so every authority
    /// in this crate can be traced to a call site that made that assertion in so many words.
    pub fn from_engine_verified(
        did: impl Into<String>,
        signing_public: [u8; 32],
        scope_path: Vec<String>,
    ) -> Result<Self, AuthzRefusal> {
        let did = did.into();
        if did.is_empty() || did.len() > wisy_protocol::authz::MAX_TEXT_LEN {
            return Err(AuthzRefusal::Malformed("authority did"));
        }
        // ⓘ Checked through `Scope` rather than by hand, so the path bounds are the same bounds the
        // Engine walks — one rule, not a copy of one.
        Scope::new(scope_path.clone(), Vec::<String>::new()).check()?;
        Ok(VerifiedAuthority {
            did,
            signing_public,
            scope_path,
        })
    }

    /// The DID that speaks for this scope.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Its verified signing key.
    pub fn signing_public(&self) -> &[u8; 32] {
        &self.signing_public
    }

    /// The scope this authority covers.
    pub fn scope_path(&self) -> &[String] {
        &self.scope_path
    }

    /// Whether this authority covers `resource`.
    ///
    /// ⚠ Containment one way only: an authority over a Space covers a section inside it, and an
    /// authority over one section covers nothing above it.
    pub fn governs(&self, resource: &[String]) -> bool {
        self.scope_path.len() <= resource.len()
            && self.scope_path.iter().zip(resource).all(|(a, b)| a == b)
    }
}
