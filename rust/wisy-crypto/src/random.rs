//! The one door operating-system randomness comes in by.
//!
//! ⚡⚡ **Every draw in the engine used to end in `.expect("OS randomness is available")`, and the
//! sentence inside the `expect` is the assumption rather than the fact.** `getrandom` fails on a real
//! machine: a sandbox with no `getrandom(2)` and no `/dev/urandom` to fall back to, a browser with no
//! `crypto` object on the global, a container that exhausted its file descriptors at exactly the wrong
//! moment. On every one of those a panic in a release build compiled with `panic = "abort"` is not an
//! error a client can report — it is the process, gone, in the middle of an operation that was about to
//! write a key somewhere.
//!
//! ⇒ one fallible function, and [`CryptoError::RandomnessUnavailable`] rather than a variant per call
//! site. The caller cannot do anything different about *which* draw failed, and an error that carries
//! detail nobody acts on is detail waiting to be logged.
//!
//! ⚠⚠ **And the failure has to be reachable from a test, or "no state changes on an RNG failure" is a
//! sentence and not an assertion.** The injection lives behind the `fault-injection` feature, which the
//! three crates enable **only as a dev-dependency**: in a release build the branch does not exist,
//! rather than existing and being false.

use crate::error::{CryptoError, Result};

/// Fill `buf` with operating-system randomness.
///
/// [`CryptoError::RandomnessUnavailable`] if the platform could not supply it. ⓘ Nothing is written to
/// `buf` on failure — but a caller must not read it either way, which is why every one of them draws
/// into a buffer it is about to use rather than into one it already holds.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    #[cfg(feature = "fault-injection")]
    {
        fault::count();
        if fault::should_fail() {
            return Err(CryptoError::RandomnessUnavailable);
        }
        if fault::fill_from_pattern(buf) {
            return Ok(());
        }
    }
    getrandom::fill(buf).map_err(|_| CryptoError::RandomnessUnavailable)
}

/// Making the platform's randomness fail on purpose — and answer deterministically, and be counted —
/// for the tests that assert what happens when it does. Compiled only under the `fault-injection`
/// feature.
///
/// ## ⚠⚠ What a counted, substitutable draw can and cannot prove
///
/// Two drawn nonces being different is a **probability**, not a property, and a test asserting it is a
/// smoke test wearing a proof's name. What is provable is narrower and is the thing that actually
/// matters:
///
/// | | |
/// |---|---|
/// | [`draws`] | one seal takes **exactly one** fresh key and **exactly one** fresh nonce — a count, not a sample |
/// | [`feed`] | the key and the nonce come from **this door and nothing else**: hold the door fixed and the whole ciphertext repeats, byte for byte |
/// | [`fail_after`] | a failure at draw *n* is a refusal with nothing written, and never a fallback |
///
/// ⇒ what stays outside: a repeated nonce means **the platform repeated a draw**. No API in this
/// workspace can produce one, because no API takes one — and that is the honest ceiling, not
/// *structurally impossible*.
#[cfg(feature = "fault-injection")]
pub mod fault {
    use core::cell::{Cell, RefCell};

    thread_local! {
        /// How many further draws succeed before every one after them fails. `None` is the operating
        /// system, which is the state every thread starts in and the only state a release build has.
        static REMAINING: Cell<Option<u64>> = const { Cell::new(None) };
        /// How many draws this thread has taken since [`restore`].
        static DRAWS: Cell<u64> = const { Cell::new(0) };
        /// The bytes every draw is answered from, cycled. Empty is the operating system.
        static PATTERN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// Answer every draw from `pattern`, repeated to fill the buffer.
    ///
    /// ⛔⛔ **This is a fixed door, not a stream**: two draws of one length come back identical, which
    /// is exactly what makes *the ciphertext repeated* a statement about where the nonce came from
    /// rather than a coincidence. ⓘ An empty pattern hands the thread back to the operating system.
    pub fn feed(pattern: &[u8]) {
        PATTERN.with(|p| *p.borrow_mut() = pattern.to_vec());
    }

    /// How many draws this thread has taken since [`restore`].
    pub fn draws() -> u64 {
        DRAWS.with(|c| c.get())
    }

    pub(super) fn count() {
        DRAWS.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn fill_from_pattern(buf: &mut [u8]) -> bool {
        PATTERN.with(|p| {
            let p = p.borrow();
            if p.is_empty() {
                return false;
            }
            for (i, b) in buf.iter_mut().enumerate() {
                *b = p[i % p.len()];
            }
            true
        })
    }

    /// Let the next `n` draws succeed and fail every draw after them.
    ///
    /// ⓘ `n` rather than a bare switch because the interesting failures are the ones **inside** an
    /// operation: minting an epoch draws a root and then a nonce per recipient, and *the second draw
    /// fails* is a different state from *the first did*.
    pub fn fail_after(n: u64) {
        REMAINING.with(|c| c.set(Some(n)));
    }

    /// Hand the thread back to the operating system, and reset the count.
    pub fn restore() {
        REMAINING.with(|c| c.set(None));
        DRAWS.with(|c| c.set(0));
        PATTERN.with(|p| p.borrow_mut().clear());
    }

    pub(super) fn should_fail() -> bool {
        REMAINING.with(|c| match c.get() {
            None => false,
            Some(0) => true,
            Some(n) => {
                c.set(Some(n - 1));
                false
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draw_answers_with_bytes() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, b);
    }

    #[cfg(feature = "fault-injection")]
    #[test]
    fn an_injected_failure_is_an_error_and_not_a_panic() {
        fault::fail_after(1);
        let mut buf = [0u8; 8];
        assert!(fill(&mut buf).is_ok());
        assert_eq!(fill(&mut buf), Err(CryptoError::RandomnessUnavailable));
        fault::restore();
        assert!(fill(&mut buf).is_ok());
    }

    /// ⚡ The two halves a reuse argument actually needs: draws can be **counted**, and the door can be
    /// **held fixed** so that a repeat is a statement about where the bytes came from.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn a_draw_can_be_counted_and_the_door_can_be_held_fixed() {
        fault::restore();
        let mut a = [0u8; 12];
        let mut b = [0u8; 12];
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_eq!(fault::draws(), 2, "every draw goes through this one door");

        fault::feed(&[7u8, 9u8]);
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_eq!(a, b, "a fixed door answers two draws identically");
        assert_eq!(a[0], 7);
        assert_eq!(a[1], 9);

        fault::restore();
        assert_eq!(fault::draws(), 0);
        fill(&mut a).unwrap();
        fill(&mut b).unwrap();
        assert_ne!(a, b);
    }
}
