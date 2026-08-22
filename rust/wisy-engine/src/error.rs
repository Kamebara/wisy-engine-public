//! The engine's error type — a stable, binding-friendly surface over the crypto layer's errors.
//!
//! Every message is a fixed `&'static str`, so the type allocates nothing and never carries secret
//! material (no key bytes, no plaintext, no offsets an attacker could use as an oracle).

use wisy_crypto::error::CryptoError;

/// Errors returned across the engine API. Never carries secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {
    /// A supplied value was malformed or failed validation (wrong length, empty input, and so on).
    Invalid(&'static str),
    /// A cryptographic operation failed (bad signature, failed decrypt, and so on).
    Crypto(&'static str),
    /// The protocol version of an input is not supported by this build.
    UnsupportedVersion(u16),
    /// The **signing-authority rule** an input declares is not one this build implements.
    ///
    /// ⚡⚡ **Its own variant, and not a shade of [`EngineError::Crypto`], because the honest answer
    /// is about this reader rather than about the document.** A record declaring a rule written after
    /// this build would otherwise fail its signature — the transcript is longer than the one this
    /// build reconstructs — and be reported to a person as a **forgery**. It is not one: it is a
    /// perfectly good record written under a rule this build has never been told. ⓘ Read before any
    /// signature is checked, so the two can never be confused.
    ///
    /// ⚠ Fail-closed: nothing about the input is accepted, adopted or held. See
    /// [`wisy_protocol::delegation::rule_for`].
    UnsupportedAuthority(u16),
    /// This account published **two different successors of one device key**, both genuine, and
    /// nothing but the account itself may say which one continues the device.
    ///
    /// ⚡⚡ **Its own variant, and it is neither of the two things a caller would otherwise reach
    /// for.** It is not [`EngineError::Crypto`] — every rival verified, and telling a person their
    /// own device signed something invalid would name the wrong party. It is not *unavailable* — the
    /// device is not offline, missing or expired, and a surface that says so invites the one useless
    /// response, which is to wait. ⓘ The honest sentence is that the succession is **unresolved**.
    ///
    /// ⚠⚠ **Deliberately unresolvable here.** Every local rule for picking a winner — lowest key,
    /// earliest instant, first seen, shortest content address — is one the party who produced the
    /// contest gets to play, because they choose the bytes. ⇒ the answer is the authority that made
    /// the device a device: withdraw the identity-signed root, which kills every rival at once, and
    /// enrol the device again. See [`wisy_protocol::renewal::DeviceContest`].
    ContestedDeviceRenewal(String),
    /// This engine will not allocate what the operation needs, so it did nothing.
    ///
    /// ⚡⚡ **Its own variant, because `Invalid` is a verdict on the input and this is not one.** Every
    /// `Invalid` here says *what you handed in was wrong* — a caller that logged it, gave up on the
    /// message, or told the person their peer had sent something malformed would be right. This says
    /// the opposite: the input may be perfectly good, and what ran out was room on **this device**.
    /// ⇒ the two answers a caller owes are different (forget an epoch, close a channel, come back
    /// later — not *discard this message as bad*), and a fixed string inside `Invalid` was a
    /// distinction only a string comparison could make.
    ///
    /// ⚠⚠ **Nothing was changed by the refusal**, which is what makes retrying meaningful: no chain
    /// was allocated, no key derived, nothing evicted to make room. An eviction would be a choice
    /// about what to forget, and an attacker who can make the engine choose is an attacker choosing.
    ResourceLimit(&'static str),
    /// This channel's canonical evidence has met a limit, and what it needs is a new cryptographic
    /// beginning rather than a larger reader.
    ///
    /// ⚡⚡ **Its own variant, because it is the one refusal a retry never fixes.** A
    /// [`EngineError::ResourceLimit`] says *this device is full* — another device reads the same
    /// records, and forgetting something here makes room. This says the **chain** has grown past what
    /// any reader will carry: `4096` epoch records, or an exceptionally large fork argument well
    /// before that. The answer is a continuation of the same channel — same place, new chain, old
    /// history still readable — which is a thing a person is asked about, not a thing a caller
    /// retries.
    ///
    /// ⚠⚠ **Nothing was changed by the refusal.** The evidence is left exactly as it was, so the
    /// records already accepted stay readable while the continuation is arranged. ⓘ A delivery that
    /// merely repeated itself is *not* this — that is a `ResourceLimit`, and the answer is to deliver
    /// it once.
    ChannelReinitializationRequired(&'static str),
    /// The operation named something this engine has not established yet, so it did nothing.
    ///
    /// ⚡⚡ **Retryable, and that is the whole distinction from `Invalid`.** A withdrawal about a
    /// record this device has not fetched is not a wrong withdrawal — it is one that cannot be checked
    /// *yet*. Answered as malformed, delivery order would decide which honest statements a channel
    /// ever holds; answered as this, the caller fetches what is named and hands the same statement in
    /// again, and it is accepted.
    MissingDependency(&'static str),
    /// This is history sealed under an epoch this device holds no key of, so it was not opened.
    ///
    /// ⚡⚡ **Its own variant, because it is the one refusal that is the system working.** Every other
    /// answer here says something went wrong — the input was malformed, the signature did not check,
    /// the machine ran out. This one says the forward-secrecy rule did exactly what it exists to do:
    /// a member who joined after a message was written cannot read a fragment of it, and there is
    /// nothing to fix, retry or report. ⇒ a client shows a lock, not an error — and a client that
    /// could not tell this apart from a tampered ciphertext would have to show one of them wrongly.
    ///
    /// ⚠ It is never returned for a fragment that *failed to authenticate*. Not holding the key and
    /// holding it while the bytes do not verify are opposite facts, and only the first is ordinary.
    EncryptedHistory(&'static str),
    /// This was sealed under an **account key version** this session does not hold.
    ///
    /// ⚡⚡ **Its own variant, because a substring of a sentence was standing in for it.** A client
    /// has to tell *this account's private index is locked away until an earlier key is adopted* from
    /// *this input was malformed*: the first is answered by adopting the key or restoring from the DNA
    /// code, and the second by discarding the input. Both were `Invalid`, distinguished by a
    /// `message.includes(…)` in the feature layer — a contract with a string nobody declared one over,
    /// so a release rewording its own error would silently turn a recoverable account into an empty
    /// one.
    ///
    /// ⚠ Nothing was changed by the refusal, and it is not a decryption failure: the bytes were never
    /// opened, because the key that would open them is not on this device.
    ///
    /// ⓘ Carries the version so a surface can name it. A key version is a small integer this account
    /// published; it is not secret and it is not attacker-chosen data being reflected.
    AccountKeyVersionUnavailable(u32),
    /// The platform could not supply randomness, so nothing was generated, sealed or minted.
    ///
    /// ⚡⚡ **Its own variant rather than a `Crypto` message, because a caller acts on it differently.**
    /// Every other failure here says *this input was wrong*; this one says *the machine is not able to
    /// do it right now*, which is the one case where retrying is the sensible answer and telling the
    /// person is the honest one. ⓘ What it replaced was a panic — in a release build with
    /// `panic = "abort"`, a process ending mid-mint.
    RandomnessUnavailable,
}

/// Result type for engine operations.
pub type Result<T> = core::result::Result<T, EngineError>;

impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Decryption => EngineError::Crypto("decryption failed"),
            CryptoError::BadSignature => EngineError::Crypto("bad signature"),
            CryptoError::InvalidInput => EngineError::Invalid("invalid input"),
            CryptoError::InvalidEncoding => EngineError::Invalid("invalid encoding"),
            CryptoError::RandomnessUnavailable => EngineError::RandomnessUnavailable,
            // `CryptoError` is `#[non_exhaustive]`; a future variant maps to a generic crypto failure.
            _ => EngineError::Crypto("crypto error"),
        }
    }
}

impl core::fmt::Display for EngineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EngineError::Invalid(m) => write!(f, "invalid input: {m}"),
            EngineError::Crypto(m) => write!(f, "crypto error: {m}"),
            EngineError::ResourceLimit(m) => write!(f, "resource limit: {m}"),
            EngineError::ChannelReinitializationRequired(m) => {
                write!(f, "this channel must be started again: {m}")
            }
            EngineError::MissingDependency(m) => write!(f, "not established yet: {m}"),
            EngineError::EncryptedHistory(m) => write!(f, "encrypted history: {m}"),
            EngineError::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            EngineError::UnsupportedAuthority(v) => write!(
                f,
                "this record is to be judged under signing-authority rule {v}, which this build does \
                 not implement"
            ),
            EngineError::ContestedDeviceRenewal(id) => write!(
                f,
                "this account published two different successors of device key {id}, and only the \
                 account's identity key can say which one continues the device"
            ),
            EngineError::AccountKeyVersionUnavailable(v) => write!(
                f,
                "this was sealed under account key version {v}, which this session does not hold"
            ),
            EngineError::RandomnessUnavailable => {
                write!(f, "operating-system randomness is unavailable")
            }
        }
    }
}

impl std::error::Error for EngineError {}
