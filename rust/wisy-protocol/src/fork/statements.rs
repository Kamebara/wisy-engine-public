//! What a signer has said about one slot, kept in a shape whose size a signer cannot choose.
//!
//! ⚡⚡ **A signature is cheap to make, so *how many statements a signer may cost me* is not a
//! question a reader may leave to the signer.** Withdrawals and votes were kept as the lists they
//! arrived in: one member with a key could grow a channel's persistent evidence without limit, and
//! every one of those items had to be carried across a checkpoint, sorted on every canonicalization
//! and counted against a budget the same member could therefore drive to a refusal.
//!
//! ⇒ the stored form is not a list of statements at all. Per `(slot, signer, kind)` there are exactly
//! three states a reader can be in, and the third absorbs everything after it:
//!
//! 1. **nothing** — no entry.
//! 2. **[`Say::For`]** — one distinct target, however many times it was heard.
//! 3. **[`Say::Equivocated`]** — two or more distinct targets, so the signer has contradicted
//!    themselves and counts for none of them.
//!
//! ⚠⚠ **Not *the first one wins*, and that is the whole reason this type exists.** Keeping the
//! earliest statement and dropping the rest would make arrival order the answer — `first-seen` a
//! third time, in the one module built to delete it. [`Say::absorb`] is idempotent, commutative and
//! absorbing, so the same statements in any order leave the same state, and the third and every later
//! one add nothing to hold.
//!
//! ⚡⚡ **Since D63 that shape describes votes, and withdrawals need less of it.** A renunciation names
//! no target, so a signer cannot contradict themselves about one: the three states collapse to two —
//! nothing, or renounced — and [`Renunciations`] is the set that says so. ⓘ Deliberately a second type
//! rather than a `Say` with an empty target: a value nobody reads is a value somebody eventually
//! writes something into.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// One slot: a height and the record its rivals were all built on.
pub type SlotKey = (u64, Option<String>);

/// The whole of what one signer has said about one slot.
///
/// ⚠ There is deliberately no *which one they meant* here. Two contradicting signed statements are
/// two statements; picking between them would be picking by arrival, and the conservative answer —
/// they count for nothing — is the only one two readers are guaranteed to share.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Say {
    /// One distinct target, heard once or a thousand times.
    For(String),
    /// Two or more distinct targets. **Absorbing**: nothing said afterwards can undo it, because a
    /// contradiction is not a thing a later statement resolves.
    Equivocated,
}

impl Say {
    /// This say with one more statement folded into it.
    ///
    /// ⓘ Idempotent (`For(t)` + `t` = `For(t)`), commutative (order of two distinct targets does not
    /// matter, both give `Equivocated`) and absorbing (`Equivocated` + anything = `Equivocated`) —
    /// which together are exactly *the same evidence in any order is the same state*.
    #[must_use]
    pub fn absorb(self, target: &str) -> Self {
        match self {
            Self::For(t) if t == target => Self::For(t),
            _ => Self::Equivocated,
        }
    }

    /// The one target this signer stands behind, or `None` when they contradicted themselves.
    pub fn target(&self) -> Option<&str> {
        match self {
            Self::For(t) => Some(t),
            Self::Equivocated => None,
        }
    }
}

/// One `(slot, signer) → say` row, as it is written down.
///
/// ⓘ A list of named fields rather than a map, for the reason every other pair-keyed table here is:
/// the key is a pair, and rendering a pair as one string means choosing a separator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Statement {
    /// The height of the slot spoken about.
    pub height: u64,
    /// The record the slot's rivals were all built on.
    pub parent: Option<String>,
    /// Whose say it is.
    pub by: String,
    /// What they said, in the only three states a reader keeps.
    pub say: Say,
}

/// Every signer's say about every slot, for one kind of statement.
///
/// ⚡ Keyed slot-first so that *what was said at this slot* is one lookup returning one map, rather
/// than a filter over everything anybody has ever signed. Nothing in the walk below is a scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Vec<Statement>", from = "Vec<Statement>")]
pub struct Statements {
    by_slot: BTreeMap<SlotKey, BTreeMap<String, Say>>,
}

impl Statements {
    /// Fold one signed statement in. ⓘ Infallible on purpose: whether the signer had standing is a
    /// question answered before this is called, and whether they contradicted themselves is answered
    /// by [`Say::absorb`] rather than by refusing anything.
    pub fn absorb(&mut self, height: u64, parent: Option<&str>, by: &str, target: &str) {
        let at = self
            .by_slot
            .entry((height, parent.map(str::to_string)))
            .or_default();
        match at.get_mut(by) {
            Some(say) => *say = say.clone().absorb(target),
            None => {
                at.insert(by.to_string(), Say::For(target.to_string()));
            }
        }
    }

    /// What every signer said at one slot. ⓘ One lookup; empty when nobody has said anything there.
    pub fn at(&self, height: u64, parent: Option<&str>) -> Option<&BTreeMap<String, Say>> {
        self.by_slot.get(&(height, parent.map(str::to_string)))
    }

    /// What one signer said at one slot.
    pub fn say(&self, height: u64, parent: Option<&str>, by: &str) -> Option<&Say> {
        self.at(height, parent).and_then(|at| at.get(by))
    }

    /// How many `(slot, signer)` rows are held — the count a budget bounds.
    ///
    /// ⓘ Summed at the moment of the question rather than kept beside the map: a maintained counter is
    /// a second answer to *how many*, and the two only ever disagree in the direction that allows more.
    pub fn len(&self) -> usize {
        self.by_slot.values().map(BTreeMap::len).sum()
    }

    /// Whether nobody has said anything at all.
    pub fn is_empty(&self) -> bool {
        self.by_slot.values().all(BTreeMap::is_empty)
    }

    /// Every identifier byte held here. ⓘ `String::len` is `O(1)`, so this walks the rows and not the
    /// text.
    pub fn bytes(&self) -> usize {
        self.by_slot
            .iter()
            .map(|((_, parent), at)| {
                parent.as_ref().map_or(0, String::len) * at.len().max(1)
                    + at.iter()
                        .map(|(by, say)| by.len() + say.target().map_or(0, str::len))
                        .sum::<usize>()
            })
            .sum()
    }

    /// Every row, slot-sorted then signer-sorted.
    pub fn rows(&self) -> impl Iterator<Item = (&SlotKey, &String, &Say)> {
        self.by_slot
            .iter()
            .flat_map(|(slot, at)| at.iter().map(move |(by, say)| (slot, by, say)))
    }
}

impl From<Statements> for Vec<Statement> {
    fn from(s: Statements) -> Self {
        s.rows()
            .map(|((height, parent), by, say)| Statement {
                height: *height,
                parent: parent.clone(),
                by: by.clone(),
                say: say.clone(),
            })
            .collect()
    }
}

impl From<Vec<Statement>> for Statements {
    /// ⚠⚠ **Rows are folded in rather than inserted**, so a hand-written or corrupted list naming one
    /// `(slot, signer)` twice cannot smuggle a *choice* past this door: two rows for one signer are
    /// two statements, and two statements naming different targets are an equivocation exactly as
    /// they would have been on the wire.
    fn from(rows: Vec<Statement>) -> Self {
        let mut out = Self::default();
        for row in rows {
            match row.say {
                Say::For(target) => out.absorb(row.height, row.parent.as_deref(), &row.by, &target),
                // ⓘ Absorbing, and there is no target to name: fold it in as a contradiction of
                // whatever else this signer is recorded as having said.
                Say::Equivocated => {
                    let at = out.by_slot.entry((row.height, row.parent)).or_default();
                    at.insert(row.by, Say::Equivocated);
                }
            }
        }
        out
    }
}

/// One `(slot, signer)` renunciation, as it is written down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Renunciation {
    /// The height signed away.
    pub height: u64,
    /// The record the slot's rivals were all built on.
    pub parent: Option<String>,
    /// Who signed it away.
    pub by: String,
}

/// Who has renounced which slot — one bounded row per `(slot, signer)`, and no value at all.
///
/// ⚡⚡ **There is nothing to fold here, and that is the point of D63.** A withdrawal used to name the
/// record its signer yielded to, so two of them could disagree and the store had to hold *which state
/// of disagreement* a signer was in. Targetless, a second withdrawal at one slot says exactly what the
/// first said: the row is either there or it is not, so a signer's thousandth signature is not merely
/// the same row — it is the same **bit**.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Vec<Renunciation>", from = "Vec<Renunciation>")]
pub struct Renunciations {
    by_slot: BTreeMap<SlotKey, BTreeSet<String>>,
}

impl Renunciations {
    /// Record that `by` has renounced this slot. Idempotent by construction.
    pub fn absorb(&mut self, height: u64, parent: Option<&str>, by: &str) {
        self.by_slot
            .entry((height, parent.map(str::to_string)))
            .or_default()
            .insert(by.to_string());
    }

    /// Whether `by` has renounced this slot. ⓘ One lookup, never a scan.
    pub fn renounced(&self, height: u64, parent: Option<&str>, by: &str) -> bool {
        self.by_slot
            .get(&(height, parent.map(str::to_string)))
            .is_some_and(|at| at.contains(by))
    }

    /// How many `(slot, signer)` rows are held — the count a budget bounds.
    ///
    /// ⓘ Summed at the moment of the question rather than kept beside the map, for the same reason
    /// [`Statements::len`] is: a maintained counter is a second answer to *how many*, and the two only
    /// ever disagree in the direction that allows more.
    pub fn len(&self) -> usize {
        self.by_slot.values().map(BTreeSet::len).sum()
    }

    /// Whether nobody has renounced anything.
    pub fn is_empty(&self) -> bool {
        self.by_slot.values().all(BTreeSet::is_empty)
    }

    /// Every identifier byte held here.
    pub fn bytes(&self) -> usize {
        self.by_slot
            .iter()
            .map(|((_, parent), at)| {
                parent.as_ref().map_or(0, String::len) * at.len().max(1)
                    + at.iter().map(String::len).sum::<usize>()
            })
            .sum()
    }

    /// Every row, slot-sorted then signer-sorted.
    pub fn rows(&self) -> impl Iterator<Item = (&SlotKey, &String)> {
        self.by_slot
            .iter()
            .flat_map(|(slot, at)| at.iter().map(move |by| (slot, by)))
    }
}

impl From<Renunciations> for Vec<Renunciation> {
    fn from(r: Renunciations) -> Self {
        r.rows()
            .map(|((height, parent), by)| Renunciation {
                height: *height,
                parent: parent.clone(),
                by: by.clone(),
            })
            .collect()
    }
}

impl From<Vec<Renunciation>> for Renunciations {
    /// ⓘ A duplicated row is not a contradiction here and cannot be: there is no value to differ in.
    fn from(rows: Vec<Renunciation>) -> Self {
        let mut out = Self::default();
        for row in rows {
            out.absorb(row.height, row.parent.as_deref(), &row.by);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renunciation_repeated_is_one_row_and_stays_one_bit() {
        let mut r = Renunciations::default();
        for _ in 0..1000 {
            r.absorb(2, Some("g"), "alice");
        }
        assert_eq!(r.len(), 1);
        assert!(r.renounced(2, Some("g"), "alice"));
        // ⚠ And the same slot under a different parent is a different argument, exactly as for a vote.
        assert!(!r.renounced(2, Some("h"), "alice"));
        assert!(!r.renounced(2, Some("g"), "bob"));
    }

    #[test]
    fn a_written_list_of_renunciations_round_trips_and_cannot_smuggle_a_choice() {
        let mut r = Renunciations::default();
        r.absorb(2, Some("g"), "alice");
        r.absorb(2, Some("g"), "bob");
        r.absorb(3, None, "carol");
        let rows: Vec<Renunciation> = r.clone().into();
        assert_eq!(Renunciations::from(rows), r);

        // ⓘ The counterpart of the forged-`Statements` test: two rows for one `(slot, signer)` are the
        // same statement made twice, and there is no third state for them to be folded into.
        let doubled = vec![
            Renunciation {
                height: 2,
                parent: Some("g".into()),
                by: "alice".into(),
            },
            Renunciation {
                height: 2,
                parent: Some("g".into()),
                by: "alice".into(),
            },
        ];
        assert_eq!(Renunciations::from(doubled).len(), 1);
    }

    #[test]
    fn a_signer_repeating_themselves_is_one_row_and_one_target() {
        let mut s = Statements::default();
        for _ in 0..1000 {
            s.absorb(2, Some("g"), "alice", "x");
        }
        assert_eq!(s.len(), 1);
        assert_eq!(s.say(2, Some("g"), "alice"), Some(&Say::For("x".into())));
    }

    #[test]
    fn a_second_distinct_target_is_an_equivocation_and_a_third_adds_nothing() {
        // ⚡⚡ The bound is not a cap on how many statements are kept, it is that there is nothing
        // left to keep: after two contradicting targets the state is already final.
        let mut s = Statements::default();
        s.absorb(2, Some("g"), "alice", "x");
        s.absorb(2, Some("g"), "alice", "y");
        assert_eq!(s.say(2, Some("g"), "alice"), Some(&Say::Equivocated));
        let after_two = s.clone();
        for target in ["z", "x", "y", "w"] {
            s.absorb(2, Some("g"), "alice", target);
        }
        assert_eq!(s, after_two, "nothing after the second is worth holding");
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn the_same_statements_in_any_order_are_the_same_state() {
        let targets = ["x", "y", "x", "y", "z"];
        let mut forward = Statements::default();
        for t in targets {
            forward.absorb(2, Some("g"), "alice", t);
        }
        let mut backward = Statements::default();
        for t in targets.iter().rev() {
            backward.absorb(2, Some("g"), "alice", t);
        }
        assert_eq!(forward, backward);
    }

    #[test]
    fn a_slot_is_a_height_and_a_parent_and_never_only_a_height() {
        // ⚠ The same signer at the same height on two different parents has said two things about
        // two different arguments, not one thing twice.
        let mut s = Statements::default();
        s.absorb(2, Some("g"), "alice", "x");
        s.absorb(2, Some("h"), "alice", "y");
        assert_eq!(s.len(), 2);
        assert_eq!(s.say(2, Some("g"), "alice"), Some(&Say::For("x".into())));
        assert_eq!(s.say(2, Some("h"), "alice"), Some(&Say::For("y".into())));
    }

    #[test]
    fn a_round_trip_through_the_written_rows_keeps_both_states() {
        let mut s = Statements::default();
        s.absorb(2, Some("g"), "alice", "x");
        s.absorb(2, Some("g"), "bob", "y");
        s.absorb(2, Some("g"), "bob", "x");
        s.absorb(3, None, "carol", "z");
        let rows: Vec<Statement> = s.clone().into();
        assert_eq!(Statements::from(rows), s);
    }

    #[test]
    fn a_written_list_naming_one_signer_twice_is_read_as_a_contradiction() {
        // ⚠⚠ A durable blob is not a place to trust: two rows for one `(slot, signer)` are folded,
        // never last-wins, so a rewritten checkpoint cannot pick which statement a signer made.
        let forged = vec![
            Statement {
                height: 2,
                parent: Some("g".into()),
                by: "alice".into(),
                say: Say::For("x".into()),
            },
            Statement {
                height: 2,
                parent: Some("g".into()),
                by: "alice".into(),
                say: Say::For("y".into()),
            },
        ];
        let read = Statements::from(forged);
        assert_eq!(read.len(), 1);
        assert_eq!(read.say(2, Some("g"), "alice"), Some(&Say::Equivocated));
    }
}
