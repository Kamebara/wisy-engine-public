//! Where a permission applies, and what narrowing one means.
//!
//! ⚡⚡ **A resource is a path, not a name with a separator in it.** The obvious encoding — one string
//! like `space:abc/section:def` — puts the whole containment rule inside a character, and then every
//! implementation has to agree about escaping, about what a trailing separator means, and about whether
//! `space:abcd` is inside `space:abc`. It is not, and a prefix test on a flat string says it is.
//!
//! ⇒ the path is a **list of segments**, containment is *the parent's list is a prefix of the child's*,
//! and [`crate::framing`]'s length-prefixed encoding already makes that unambiguous by construction —
//! the same reason the separator rule in [`crate::info`] was replaced rather than centralised.
//!
//! ⛔ **A segment is opaque here.** This module never learns that one is a Space and another a Section;
//! it compares them. What the segments *mean* is the WISY social verifier's, and keeping it that way is
//! what lets one mechanism carry a Channel, a Space, a Community and whatever comes fourth.

use super::{check_text, AuthzRefusal, MAX_SCOPE_ACTIONS, MAX_SCOPE_DEPTH};
use crate::framing::Writer;

/// Where a permission applies and what it permits there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// The resource, outermost segment first.
    ///
    /// ⓘ An empty path is the whole of whatever authority issued it — legitimate for a root grant, and
    /// meaningless in a delegation, which is why narrowing is checked rather than the emptiness.
    pub path: Vec<String>,
    /// The permitted actions: **sorted, unique**, and refused otherwise.
    ///
    /// ⚡ Canonical rather than normalised-on-read, for [`crate::policy::Policy::excluded`]'s reason: a
    /// verifier that sorts its input decides what a signature covers *after* the signature was made,
    /// so two orderings of one list would be one document with two names.
    pub actions: Vec<String>,
}

impl Scope {
    /// A scope over `path` permitting `actions`, canonicalised.
    ///
    /// ⓘ For **building** one. A scope that arrived from somewhere else is checked, never fixed.
    pub fn new<P: Into<String>, A: Into<String>>(path: Vec<P>, actions: Vec<A>) -> Self {
        let mut actions: Vec<String> = actions.into_iter().map(Into::into).collect();
        actions.sort();
        actions.dedup();
        Scope {
            path: path.into_iter().map(Into::into).collect(),
            actions,
        }
    }

    /// Whether this is a shape this build will walk and hash.
    pub fn check(&self) -> Result<(), AuthzRefusal> {
        if self.path.len() > MAX_SCOPE_DEPTH || self.actions.len() > MAX_SCOPE_ACTIONS {
            return Err(AuthzRefusal::ScopeTooLarge);
        }
        for segment in &self.path {
            check_text("scope.path", segment)?;
        }
        for action in &self.actions {
            check_text("scope.actions", action)?;
        }
        if self.actions.windows(2).any(|w| w[0] >= w[1]) {
            return Err(AuthzRefusal::Malformed("scope.actions"));
        }
        Ok(())
    }

    /// Whether `self` is at or inside `outer`.
    ///
    /// ⚠ Reflexive: a scope contains itself, so a delegation that passes on exactly what it holds is
    /// permitted. Narrowing is the *ceiling*, not an obligation.
    pub fn is_within(&self, outer: &Scope) -> bool {
        outer.path.len() <= self.path.len()
            && outer.path.iter().zip(&self.path).all(|(a, b)| a == b)
            && outer.actions.iter().all(|a| self.actions.contains(a))
    }

    /// Why `self` is not a narrowing of `outer`, in the caller's terms.
    ///
    /// ⚡ Separate from [`Self::is_within`] because the two have different jobs: one answers a
    /// question, the other explains a refusal, and an explanation that has to re-derive the answer is
    /// how the two drift apart.
    pub fn narrowing_refusal(&self, outer: &Scope) -> Option<AuthzRefusal> {
        if outer.path.len() > self.path.len()
            || !outer.path.iter().zip(&self.path).all(|(a, b)| a == b)
        {
            return Some(AuthzRefusal::ScopeNotNarrowed);
        }
        // ⚠⚠ The direction is the whole check and it is easy to write backwards: a **child** may hold
        // fewer actions than its parent, never more, so what is refused is an action in the child that
        // the parent does not have.
        self.actions
            .iter()
            .find(|a| !outer.actions.contains(a))
            .map(|a| AuthzRefusal::ActionNotHeld(a.clone()))
    }

    /// This scope's contribution to a signing transcript.
    ///
    /// ⓘ Two lists, each length-counted, so a segment cannot be moved into the action list or back.
    pub(crate) fn write(&self, w: Writer) -> Writer {
        w.texts(&self.path).texts(&self.actions)
    }
}
