//! The eight social primitives, and the claim-kind token each of them is carried as.
//!
//! ⚡⚡ **These are categories, never vocabularies.** [`Primitive::Role`] says *there is such a thing as
//! a role*; it says nothing about which roles exist, and this file contains no role name, no label
//! name and no entitlement name. Those are the Space's, governed by its own signed policy — an engine
//! shipping a fixed list would have decided a product's vocabulary on the owner's behalf, and every
//! Space that wanted a word not on the list would be waiting for a release.
//!
//! ⇒ what this module owns is the **eight-way split**, which is the part that must not drift.

use wisy_protocol::authz::{AuthzRefusal, Scope};

/// One of the eight social primitives.
///
/// ⛔⛔ **No conversion between any two of them, in either direction.** They are separate because they
/// answer separate questions, and a `From` impl anywhere in this crate would be the collapse the
/// eight-way split exists to prevent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Primitive {
    /// Who may see a thing.
    Audience,
    /// Who may do a thing. ⓘ Carried as a [`wisy_protocol::authz::Grant`] rather than a claim, because
    /// it is the one primitive that delegates.
    Capability,
    /// A named bundle of capabilities inside a scope. ⚠ A role is not authority from a display name:
    /// it is a signed, scoped grant that happens to have a name people use.
    Role,
    /// A statement by an issuer about a subject or an object — what a product calls a label.
    Attestation,
    /// A relationship that entitles somebody to something from an issuer. ⛔ See [`super::Standing`]:
    /// this never implies membership or authority.
    Entitlement,
    /// What an object *is*. ⚠ A fact with provenance, and never a decision.
    Classification,
    /// A signed allegation against an exact revision.
    Report,
    /// A scoped decision somebody with standing made. ⚠ The decision, never the fact it was about.
    ModerationAction,
}

impl Primitive {
    /// The opaque token this primitive is carried as in a [`wisy_protocol::authz::Claim`].
    ///
    /// ⓘ Stable, lowercase, and **not an NSID**. A record name is a published, irreversible decision
    /// the owner has not made; this is an internal discriminator, and the two must not be confused
    /// with one another by being spelled alike.
    pub fn claim_kind(&self) -> &'static str {
        match self {
            Primitive::Audience => "audience",
            Primitive::Capability => "capability",
            Primitive::Role => "role",
            Primitive::Attestation => "attestation",
            Primitive::Entitlement => "entitlement",
            Primitive::Classification => "classification",
            Primitive::Report => "report",
            Primitive::ModerationAction => "moderation-action",
        }
    }

    /// Every primitive, for a caller that has to survey all of them.
    ///
    /// ⚡ A caller that surveys *some* kinds and reports having surveyed all of them is the fault
    /// [`wisy_protocol::authz::Evidence::surveyed`] exists to make impossible, so the full list is
    /// published rather than each caller writing its own.
    pub const ALL: &'static [Primitive] = &[
        Primitive::Audience,
        Primitive::Capability,
        Primitive::Role,
        Primitive::Attestation,
        Primitive::Entitlement,
        Primitive::Classification,
        Primitive::Report,
        Primitive::ModerationAction,
    ];
}

/// A name a Space's own authority governs, inside one scope.
///
/// ⚡⚡ **The name and the scope travel together and cannot be separated.** A role called *editor* in
/// one Space has nothing to do with an *editor* in another, and a bare string would let the two be
/// compared. ⇒ every comparison in this crate is over the pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedName {
    /// Which primitive the name belongs to. ⓘ Part of the identity, so a role and a label sharing a
    /// word are still two different things.
    pub primitive: Primitive,
    /// The scope whose authority governs the word.
    pub scope: Scope,
    /// The word itself — the Space's, never this crate's.
    pub name: String,
}

impl ScopedName {
    /// A governed name, checked for the bounds this build will carry.
    pub fn new(
        primitive: Primitive,
        scope: Scope,
        name: impl Into<String>,
    ) -> Result<Self, AuthzRefusal> {
        let name = name.into();
        scope.check()?;
        if name.is_empty() || name.len() > wisy_protocol::authz::MAX_TEXT_LEN {
            return Err(AuthzRefusal::Malformed("scoped name"));
        }
        Ok(ScopedName {
            primitive,
            scope,
            name,
        })
    }

    /// Whether two governed names are the same word under the same authority.
    ///
    /// ⚠⚠ **Scope equality, not containment.** A name defined for a whole Space and a name defined for
    /// one section inside it are two definitions, and treating the outer as satisfying the inner would
    /// let a Space-wide word silently take over a section that defined its own.
    pub fn is_same_as(&self, other: &ScopedName) -> bool {
        self.primitive == other.primitive && self.name == other.name && self.scope == other.scope
    }
}
