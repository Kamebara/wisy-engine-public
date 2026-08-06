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
    if fault::should_fail() {
        return Err(CryptoError::RandomnessUnavailable);
    }
    getrandom::fill(buf).map_err(|_| CryptoError::RandomnessUnavailable)
}

/// Making the platform's randomness fail on purpose, for the tests that assert what happens when it
/// does. Compiled only under the `fault-injection` feature.
#[cfg(feature = "fault-injection")]
pub mod fault {
    use core::cell::Cell;

    thread_local! {
        /// How many further draws succeed before every one after them fails. `None` is the operating
        /// system, which is the state every thread starts in and the only state a release build has.
        static REMAINING: Cell<Option<u64>> = const { Cell::new(None) };
    }

    /// Let the next `n` draws succeed and fail every draw after them.
    ///
    /// ⓘ `n` rather than a bare switch because the interesting failures are the ones **inside** an
    /// operation: minting an epoch draws a root and then a nonce per recipient, and *the second draw
    /// fails* is a different state from *the first did*.
    pub fn fail_after(n: u64) {
        REMAINING.with(|c| c.set(Some(n)));
    }

    /// Hand the thread back to the operating system.
    pub fn restore() {
        REMAINING.with(|c| c.set(None));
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
}
