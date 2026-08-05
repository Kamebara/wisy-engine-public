//! What names a channel, everywhere one is named (D10).
//!
//! ⚡⚡ **An rkey is unique inside one repository, and everything derived from it was treated as
//! global.** A channel id is the rkey of a record in its founder's repository — anyone can create a
//! channel choosing that same string, no copying required. Keyed on the rkey alone, two unrelated
//! channels are one channel to every derivation in this crate: one archive prefix, one field key, one
//! commitment domain, one acceptance slot. ⇒ a stranger who picks your rkey does not impersonate you;
//! they *collide* with you, and a collision is settled by whoever arrives first.
//!
//! ⚠ The founding DID, never the current holder. D6's transfer moves who governs a channel and never
//! who minted its genesis; deriving from the holder would make every transfer a migration of every
//! derived identifier. Today the two are the same DID, which is exactly why the distinction has to be
//! made in the type rather than left to a comment.
//!
//! ⓘ The pair travels; it is not hashed into one token first. A 128-bit reference is a fine *address*
//! and a poor *binding* — a commitment bound to a truncated digest is one an attacker grinds at birthday
//! cost — so [`crate::info`] renders both strings as their own framed fields and every row publishes
//! them by name.

/// A channel's identity: the DID that minted its genesis, and the rkey of its record.
///
/// Borrowed on purpose — it is passed to derivations, never stored by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelIdentity<'a> {
    /// The DID that minted epoch 1. Immutable for the life of the channel (D6, D10).
    pub founded_by: &'a str,
    /// The channel record's own rkey, unique only inside `founded_by`'s repository.
    pub channel_id: &'a str,
}

impl<'a> ChannelIdentity<'a> {
    /// The pair, in the order every label renders it.
    pub fn new(founded_by: &'a str, channel_id: &'a str) -> Self {
        Self {
            founded_by,
            channel_id,
        }
    }
}
