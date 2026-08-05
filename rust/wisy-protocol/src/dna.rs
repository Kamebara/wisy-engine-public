//! The DNA code: the portable copy of an account, and the only way a secret leaves this engine whole.
//!
//! ⚠⚠ **This module writes secrets into a string, and that is the point of it.** Everywhere else the
//! rule is that private material stays inside; a backup nobody can carry away is not a backup. What
//! follows from that is stated in `[[dna_code_passphrase]]`: the artefact holds the keys in the clear,
//! so **the code *is* the account** — whoever reads it is that person.
//!
//! ⚡⚡ **It lives here rather than in a client, and that is the change protocol 5 makes.** Until now
//! the codec existed twice — once in the web worker, once in the CLI — as two hand-written parsers of
//! one format, which is two chances for a code written on one to be unreadable on the other. There is
//! one canonical implementation, and a client is an adapter over it.
//!
//! ## The format
//!
//! ```text
//! WISY-KEY-2.<base64url of {"did":…,"identitySeed":[…],"vaultSeed":[…]}>
//! ```
//!
//! One line, no spaces, no padding — so it survives a text file, a clipboard, an email that reflows,
//! and a QR grid, none of which need to know what it is.
//!
//! **Both seeds, or neither.** They are two independent secrets: the identity seals this account's own
//! state, the Vault seals its archive, and neither is derivable from the other (D34). A code carrying
//! one would restore an account that looks complete and is missing the half nobody notices until it
//! matters.
//!
//! **The DID travels with them.** A key says nothing about whose it is, and a restore that has to be
//! *told* the answer is a restore that can be told the wrong one.
//!
//! ⚡ **The version is in front and in plain sight**, and it is what makes a refusal a sentence. A
//! `WISY-KEY-1` code is a different key model entirely — a stored P-256 scalar and a PQ root, for an
//! identity that no longer exists — so it is refused **by number**, and a client can say *this is an
//! older code* rather than *this is damaged*. There is no migration: a v1 account does not become a v5
//! one, and pretending otherwise would restore an identity whose every derived key is different.

use serde::{Deserialize, Serialize};
use wisy_crypto::encoding::{b64url, b64url_decode};
use zeroize::{Zeroize, Zeroizing};

/// Length of each of the two seeds a code carries.
pub const SEED_LEN: usize = 32;

/// Envelope prefix, version included.
///
/// ⓘ The version is not also a `pub const` beside this. It is already published here, and a second
/// place to read it from is a second place for it to be wrong.
const PREFIX: &str = "WISY-KEY-2.";
/// The family prefix every version shares — what tells *an old code* from *not a code at all*.
const FAMILY: &str = "WISY-KEY-";

/// What a restored code contains. The two seeds are zeroizing; the DID is not a secret.
pub struct DnaBackup {
    /// The subject DID this account is.
    pub did: String,
    /// Reproduces the Ed25519 signing key and the P-256 self-seal key ([`crate::identity`]).
    pub identity_seed: Zeroizing<[u8; SEED_LEN]>,
    /// Reproduces the archival key pair and the archive pointer sub-key ([`crate::archive`]).
    pub vault_seed: Zeroizing<[u8; SEED_LEN]>,
}

/// Why a code would not read.
///
/// ⚡ **Three answers, and the version is a number rather than two more variants.** *Older* and *newer*
/// are the same fact — this build does not read that version — and a caller that has the number can
/// say which without this module comparing it to a constant on their behalf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnaFault {
    /// Nothing that begins like a Wisy key code at all.
    NotAKeyCode,
    /// A `WISY-KEY-<n>.` code this build does not read. `1` is the retired scalar-and-PQ-root form.
    UnsupportedVersion(u16),
    /// The right version, and the bytes under it do not decode, parse, or hold two 32-byte seeds.
    Damaged,
}

/// The shape inside the envelope. Byte arrays rather than base64 per field: one encoding to get right.
///
/// ⚠ **Its two `Vec`s are the seeds in the clear, and they are wiped on drop.** Both `encode` and
/// `decode` build one of these as a step, so an ordinary drop would leave a whole account in the
/// allocator on every call — the surrounding `Zeroizing` covers the JSON and the code string, not the
/// copies that produced them.
#[derive(Serialize, Deserialize)]
struct Payload {
    did: String,
    #[serde(rename = "identitySeed")]
    identity_seed: Vec<u8>,
    #[serde(rename = "vaultSeed")]
    vault_seed: Vec<u8>,
}

impl Payload {
    /// What [`Drop`] does, as something a test can call — `Drop::drop` cannot be invoked directly, and
    /// a wipe nobody can assert on is a comment.
    fn wipe(&mut self) {
        self.identity_seed.zeroize();
        self.vault_seed.zeroize();
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Write a code. The result is a secret — it is zeroizing, and it must not be logged.
pub fn encode(backup: &DnaBackup) -> Zeroizing<String> {
    let payload = Payload {
        did: backup.did.clone(),
        identity_seed: backup.identity_seed.to_vec(),
        vault_seed: backup.vault_seed.to_vec(),
    };
    // ⓘ Held zeroizing from the moment it exists: `to_string` on a struct holding two seeds produces a
    // buffer with both of them in it, and it is dropped here rather than left to the allocator.
    let json =
        Zeroizing::new(serde_json::to_string(&payload).expect("a payload always serializes"));
    Zeroizing::new(format!("{PREFIX}{}", b64url(json.as_bytes())))
}

/// Read a code back, or say why it will not read.
///
/// ⓘ Every failure is a fact about the *code*, never about the parser. Somebody holding a backup that
/// does not work is already having the worst day this software can give them.
pub fn decode(code: &str) -> Result<DnaBackup, DnaFault> {
    let trimmed = code.trim();
    let Some(body) = trimmed.strip_prefix(PREFIX) else {
        return Err(other_version(trimmed));
    };

    let bytes = Zeroizing::new(b64url_decode(body).map_err(|_| DnaFault::Damaged)?);
    let payload: Payload = serde_json::from_slice(&bytes).map_err(|_| DnaFault::Damaged)?;
    if payload.did.is_empty() {
        return Err(DnaFault::Damaged);
    }
    // ⓘ The DID is cloned rather than moved out: `Payload` owns a wipe, so it must survive to the end
    // of this scope and run it.
    Ok(DnaBackup {
        did: payload.did.clone(),
        identity_seed: seed(&payload.identity_seed)?,
        vault_seed: seed(&payload.vault_seed)?,
    })
}

/// The code is not this version — say whether it is another one or not a key code at all.
fn other_version(trimmed: &str) -> DnaFault {
    let Some(rest) = trimmed.strip_prefix(FAMILY) else {
        return DnaFault::NotAKeyCode;
    };
    match rest.split_once('.') {
        Some((digits, _)) => match digits.parse::<u16>() {
            Ok(v) => DnaFault::UnsupportedVersion(v),
            // ⓘ `WISY-KEY-nonsense.` is not a version this build cannot read; it is not a version.
            Err(_) => DnaFault::NotAKeyCode,
        },
        None => DnaFault::NotAKeyCode,
    }
}

impl core::fmt::Debug for DnaBackup {
    /// ⚠ Never the seeds. A backup in a log line is the account in a log line — and `unwrap_err()` in
    /// a test is enough to print one, which is exactly how a secret reaches CI output.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DnaBackup")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

/// A seed is 32 bytes, checked rather than trusted — the value becomes key material two calls later.
fn seed(bytes: &[u8]) -> Result<Zeroizing<[u8; SEED_LEN]>, DnaFault> {
    let mut out = Zeroizing::new([0u8; SEED_LEN]);
    if bytes.len() != SEED_LEN {
        return Err(DnaFault::Damaged);
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup() -> DnaBackup {
        DnaBackup {
            did: "did:plc:alice".into(),
            identity_seed: Zeroizing::new([1u8; SEED_LEN]),
            vault_seed: Zeroizing::new([2u8; SEED_LEN]),
        }
    }

    #[test]
    fn a_code_round_trips_and_carries_both_seeds() {
        let code = encode(&backup());
        assert!(code.starts_with("WISY-KEY-2."));
        let back = decode(&code).unwrap();
        assert_eq!(back.did, "did:plc:alice");
        assert_eq!(back.identity_seed.as_slice(), [1u8; SEED_LEN]);
        assert_eq!(back.vault_seed.as_slice(), [2u8; SEED_LEN]);
    }

    #[test]
    fn surrounding_whitespace_is_not_damage() {
        // ⓘ A code arrives through a clipboard, an email, or a text field. A trailing newline is not
        // a person's mistake and must not read as a damaged backup.
        let code = encode(&backup());
        assert!(decode(&format!("  {}\n", *code)).is_ok());
    }

    #[test]
    fn a_v1_code_is_refused_by_number_and_never_decoded() {
        // ⚠⚠ The whole reason the version is in front. A v1 body is `{did, scalar, pqRoot}` for an
        // identity model that no longer exists — decoding it would restore an account whose every
        // derived key is different, which is worse than refusing it.
        assert_eq!(
            decode("WISY-KEY-1.eyJkaWQiOiJkaWQ6cGxjOmFsaWNlIn0").unwrap_err(),
            DnaFault::UnsupportedVersion(1)
        );
        assert_eq!(
            decode("WISY-KEY-9.anything").unwrap_err(),
            DnaFault::UnsupportedVersion(9)
        );
    }

    #[test]
    fn something_that_is_not_a_key_code_says_so() {
        assert_eq!(decode("").unwrap_err(), DnaFault::NotAKeyCode);
        assert_eq!(decode("hello").unwrap_err(), DnaFault::NotAKeyCode);
        // ⓘ The family prefix without a readable version is not "a version I cannot read".
        assert_eq!(decode("WISY-KEY-x.abc").unwrap_err(), DnaFault::NotAKeyCode);
        assert_eq!(decode("WISY-KEY-2").unwrap_err(), DnaFault::NotAKeyCode);
    }

    #[test]
    fn a_damaged_body_is_damaged_and_not_a_shorter_key() {
        // ⚠⚠ The failure that would otherwise be silent: a truncated seed array parses as perfectly
        // good JSON, and 31 bytes copied into a 32-byte buffer is a different account.
        let short = Payload {
            did: "did:plc:alice".into(),
            identity_seed: vec![1u8; 31],
            vault_seed: vec![2u8; SEED_LEN],
        };
        let code = format!(
            "{PREFIX}{}",
            b64url(serde_json::to_string(&short).unwrap().as_bytes())
        );
        assert_eq!(decode(&code).unwrap_err(), DnaFault::Damaged);

        assert_eq!(decode("WISY-KEY-2.!!!!").unwrap_err(), DnaFault::Damaged);
        assert_eq!(
            decode(&format!("{PREFIX}{}", b64url(b"{}"))).unwrap_err(),
            DnaFault::Damaged
        );
        assert_eq!(
            decode(&format!(
                "{PREFIX}{}",
                b64url(br#"{"did":"","identitySeed":[],"vaultSeed":[]}"#)
            ))
            .unwrap_err(),
            DnaFault::Damaged
        );
    }

    #[test]
    fn the_two_seeds_do_not_swap_places() {
        // ⓘ Named fields, so this holds by construction — asserted because the two are the same shape
        // and a transposition would restore an account that works and is not the one backed up.
        let back = decode(&encode(&backup())).unwrap();
        assert_ne!(back.identity_seed.as_slice(), back.vault_seed.as_slice());
        assert_eq!(back.identity_seed[0], 1);
    }

    #[test]
    fn the_intermediate_payload_does_not_outlive_the_call() {
        // ⓘ Asserted where it can be: the `Drop` impl actually wipes both fields. Whether the
        // allocator later reuses the page is not this test's business — leaving the bytes there on
        // purpose is.
        let mut p = Payload {
            did: "did:plc:alice".into(),
            identity_seed: vec![1u8; SEED_LEN],
            vault_seed: vec![2u8; SEED_LEN],
        };
        p.wipe();
        assert!(p.identity_seed.iter().all(|b| *b == 0));
        assert!(p.vault_seed.iter().all(|b| *b == 0));
    }

    #[test]
    fn a_backup_never_prints_its_seeds() {
        // ⚠⚠ `unwrap_err()` in a test is enough to print a `DnaBackup`, and CI output is public.
        let shown = format!("{:?}", backup());
        assert!(shown.contains("did:plc:alice"));
        assert!(!shown.contains('1'), "{shown}");
    }
}
