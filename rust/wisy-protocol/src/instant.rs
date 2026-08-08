//! The one bound every instant this protocol writes down is measured against.
//!
//! ⚡⚡ **One rule rather than one field's rule.** [[D32.7]] answered this for a capability's window,
//! because that is where `notAfter: u64::MAX` was being written — and the objection was never about
//! capabilities. It is that a timestamp goes onto a signed record, crosses to a client as a **number**,
//! and above 2⁵³ comes back a different number. Every field with that shape has it, so the answer lives
//! here and each of them names its own refusal against it.
//!
//! ⓘ What is deliberately **not** measured here: `epochNumber`, `identitySeq`, `pos`, `rulesVersion`.
//! Those are counters, they are nowhere near the bound, and bounding them would be this rule spreading
//! by resemblance rather than by argument — the argument is about *an instant a clock produced and a
//! browser has to read back*.

/// The largest instant this protocol will carry: 2⁵³−1 milliseconds since the Unix epoch.
///
/// ⛔⛔ **`u64::MAX` was the obvious way to write *this never expires*, and it is a value that cannot
/// leave the engine.** JavaScript numbers stop being exact above 2⁵³, so the sentinel fails while the
/// record is being **serialised** — before any rule looks at it. A structure whose whole job is to be
/// checked against somebody else's copy must not have a value one runtime can write and another cannot
/// read back: that is a rule enforced by a serialiser's error message, in a client, at the far end of
/// somebody's join.
///
/// ⚡⚡ **This is `Number.MAX_SAFE_INTEGER`, and that is the point rather than a coincidence.** *What the
/// protocol accepts* and *what a browser can hold* become **one number instead of two that drift**.
///
/// ⚡⚡ **Bounded rather than carried as a `BigInt`**, which was the other way out. Widening the wire
/// would change how *every* `u64` in this protocol crosses, for a value nothing wants: 2⁵³ ms is the
/// year 287396, an admission window is meant to be short, and no clock produces the rest of the range.
/// ⇒ nothing honest is refused and nothing has to grow.
pub const MAX_INSTANT: u64 = (1u64 << 53) - 1;

/// Whether `ms` is an instant this protocol will carry.
///
/// ⚡ A predicate rather than each caller writing `<= MAX_INSTANT`, because the comparison is the part
/// that can be written wrong — `<` for `<=` is an off-by-one nobody would ever see, since the only
/// value it changes is one no honest clock reaches.
pub fn representable(ms: u64) -> bool {
    ms <= MAX_INSTANT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bound_is_the_largest_integer_a_javascript_number_is_exact_at() {
        // ⚡⚡ **The assertion is the *identity*, not the size.** 2⁵³−1 is `Number.MAX_SAFE_INTEGER`, and
        // writing that down here is what stops this from becoming a round number somebody later raises
        // because nothing said what it was.
        assert_eq!(MAX_INSTANT, 9_007_199_254_740_991);
        // ⓘ 2⁵³ itself is exactly representable as an `f64`; 2⁵³+1 is not, and collides with it. So the
        // last *safe* integer — the last one whose neighbours are also distinct — is 2⁵³−1.
        assert_eq!(MAX_INSTANT as f64 as u64, MAX_INSTANT);
        assert_eq!((MAX_INSTANT + 2) as f64 as u64, MAX_INSTANT + 1);

        assert!(representable(MAX_INSTANT));
        assert!(!representable(MAX_INSTANT + 1));
        assert!(!representable(u64::MAX));
    }
}
