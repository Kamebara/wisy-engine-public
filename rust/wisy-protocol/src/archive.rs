//! The History Vault: the archive an account can delete (D34, D38).
//!
//! ⚡⚡ **This module is the residual of one move, not a second feature.** Once an epoch key is wrapped
//! to a [device key](crate::device) that dies on a schedule, history stops being recoverable from the
//! DNA — which is the whole point, and which also means a person who wants their own past back has
//! nowhere to get it. The Vault is that nowhere: when an epoch closes, its root is wrapped to an
//! **archival** key pair whose private half lives only in the DNA and is loaded only inside an
//! explicit *restore*.
//!
//! **⚠⚠ In version one it is a DELETION boundary and not a confidentiality one, and the difference is
//! the thing to say out loud.** There is no recovery factor (D36), so the vault key rides in the same
//! artefact the identity does: whoever holds an unprotected DNA holds everything ever archived. What
//! the Vault buys is that a **stolen device** — with no DNA on it — gets the last thirty days and
//! nothing before them.
//!
//! **⚠⚠ Never write "cryptographic deletion".** Deleting an entry removes the *authoritative* copy.
//! A relay, a firehose consumer, or anyone who fetched the record while it existed keeps the
//! ciphertext, and `vaultSeed` does not rotate, so their copy opens exactly as well as ours did. The
//! guarantee is *a party who did not already have it cannot get it*; the non-guarantee is a theorem
//! rather than a to-do, because destroyable-key deletion and DNA-only recovery cannot both hold.
//!
//! **The record key is the design.** `rkey = <archiveRef>-<epochNumber, zero-padded>`, so per-channel
//! deletion is a prefix listing and a delete loop — no manifest, no index, and no key needed to decide
//! what to remove. ⚡ The ref is derived from a **secret**, unlike `channelRef`, which is a function of
//! a public channel id: using `channelRef` here would have published *which channels this account is
//! in* a second time. ⚠ What stays visible to the host is the **count** of archived epochs and when
//! they were written — an activity signal, not an identity one.
//!
//! **The lifecycle is client code, deliberately.** At the epoch boundary the walk already computes:
//! admit `N+1` → archive `N` → **fetch the entry back from the PDS** → verify → restore →
//! **compare `channelId`, `epochId`, `epochNumber` and the root against the ones still in hand** →
//! and only then erase `N`. ⚡ Only that order fails safe; erase-then-archive loses the epoch on a
//! crash. ⚠⚠ And *"it opened"* is not the check — an entry that opens says the wrap is well formed,
//! never that it is the epoch about to be erased. It is outside the protocol so that the loud failure
//! stays where somebody can see it.
//!
//! ⚠⚠ **What is restored is a key, not a conversation.** The Vault gives back an epoch root; the
//! messages it opens are ciphertext that has to still exist and still be reachable. ⇒ the sanctioned
//! sentence is *the History Vault restores access to available encrypted history*, and never
//! *a backup of all your history*.
//!
//! ⚠ **No new cryptographic primitive.** The wrap is [`hybrid_wrapping_key`] over the same ECDH +
//! ML-KEM path an epoch wrap uses. A new label and a new recipient, and nothing else.

use crate::channel::ChannelIdentity;
use crate::epoch::WrappedEpochKey;
use crate::epoch::EPOCH_KEY_LEN;
use crate::info::{
    archive_ref_info, archive_ref_key_info, archive_wrap_info, vault_ecdh_scalar_info,
    vault_mlkem_seed_info,
};
use crate::wire::{
    archive_body_transcript, read_archive_body, sign_archive_entry, verify_archive_entry,
    ArchiveEntryHeader,
};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::ecdh::{EcdhKeyPair, PUBLIC_LEN as ECDH_PUBLIC_LEN};
use wisy_crypto::encoding::b64url;
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::hybrid::hybrid_from_seed;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::mlkem::{self, MlKemKeyPair};
use wisy_crypto::random;
use wisy_crypto::sign::Ed25519KeyPair;
use zeroize::Zeroizing;

/// NSID of the archive collection. The `engine.*` family, which is where key material lives — an
/// archive entry is not a social record. The stage segment is [`crate::identity::CRYPTO_IDENTITY_TYPE`]'s.
pub const ARCHIVE_TYPE: &str = "network.wisy.beta.engine.archive";

/// Length of the `vaultSeed` carried in the DNA.
pub const VAULT_SEED_LEN: usize = wisy_crypto::hybrid::SEED_LEN;

/// Archive-entry versions this build can restore. **A version is added here and never removed.**
///
/// ⚡⚡ **This is not `PROTOCOL_VERSION`, and the difference is the whole rule.** Everywhere else a
/// version bump is refused on purpose: a live chain read under two sets of rules is two answers to one
/// question. **An archive entry is in no chain.** It is opened by one account, yields one root, and is
/// compared with nothing — so the argument that makes a break clean does not reach it, and what a
/// version check would refuse is the one thing this module exists to return.
///
/// ⇒ a protocol-5 entry stays restorable on protocol 6, 7 and after. ⓘ Written as a list rather than
/// as `>= 5` because *this build reads these* is a published fact about the decoder, not an ordering:
/// a future shape that genuinely cannot be read is simply never added.
pub const READABLE_ARCHIVE_VERSIONS: &[u16] = &[5];

/// The version this build **writes** onto a new archive entry.
///
/// ⛔⛔ **Its own constant, because it was [`crate::PROTOCOL_VERSION`] and that was the bug the test
/// below predicted in so many words.** An archive entry's shape has nothing to do with an epoch
/// policy transcript, so when the epoch version moved to 6 this stamped 6 onto an entry whose bytes
/// had not changed at all — and every already-shipped reader, whose list says `[5]`, would have
/// refused a backup it could read perfectly. ⇒ this number moves when *this* shape moves, and never
/// because some other version did.
pub const ARCHIVE_ENTRY_VERSION: u16 = 5;

/// Bytes of an archive reference (128 bits → 22 Base64URL characters, like `channelRef`).
const REF_LEN: usize = 16;

/// Digits the epoch number is padded to inside an rkey.
///
/// ⚡ The width of the **type**, not a width somebody guessed. `listRecords` orders by rkey as a
/// string, so a channel that outgrew a shorter padding would silently stop listing in epoch order —
/// and it would do it at exactly the height where nobody is watching any more.
const EPOCH_NUMBER_DIGITS: usize = 20;

/// The key that computes archive references, and opens nothing.
///
/// ⚡⚡ **A pointer capability, kept apart from the opening one.** It has to be present during ordinary
/// operation — an entry cannot be filed without its record key — and the vault private half must not
/// be. Deriving the ref straight from the `vaultSeed`, as D38's line reads, would have put the seed
/// into every ordinary write; one HKDF step separates the two and costs nothing.
///
/// ⚠ It is still a secret: it is what keeps the host from computing which of its stored refs belong
/// to a channel it can name. It reveals no channel by itself — the derivation is one-way and needs the
/// channel id as input — so a working device that holds it learns nothing it did not already know
/// about its own channels.
#[derive(Clone)]
pub struct ArchiveRefKey(Zeroizing<[u8; 32]>);

impl ArchiveRefKey {
    /// Take back a stored ref key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*bytes))
    }

    /// The bytes a host stores. ⚠ A named exit, like the device seed (D45): this value has to survive
    /// a session without the DNA, so something outside the engine has to keep it.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The full archival key pair, reproduced from the DNA's `vaultSeed`.
///
/// ⚠⚠ **The one type in this module that opens anything.** It exists during an explicit restore and
/// should exist at no other time; [`Vault::write_only`] is what ordinary operation keeps instead.
pub struct Vault {
    ecdh: EcdhKeyPair,
    mlkem: MlKemKeyPair,
    ref_key: ArchiveRefKey,
}

impl Vault {
    /// Derive the vault from the `vaultSeed`.
    pub fn from_seed(seed: &[u8; VAULT_SEED_LEN]) -> Result<Self> {
        let (ecdh, mlkem) =
            hybrid_from_seed(seed, &vault_mlkem_seed_info(), vault_ecdh_scalar_info)?;
        let derived = hkdf_sha256(seed, &[], &archive_ref_key_info(), 32);
        let mut ref_key = [0u8; 32];
        ref_key.copy_from_slice(&derived);
        Ok(Self {
            ecdh,
            mlkem,
            ref_key: ArchiveRefKey::from_bytes(&ref_key),
        })
    }

    /// The half a working device keeps: the two public keys and the ref key.
    pub fn write_only(&self) -> WriteOnlyVault {
        WriteOnlyVault {
            ecdh_public: self.ecdh.public_raw(),
            mlkem_public: self.mlkem.public_bytes(),
            ref_key: self.ref_key.clone(),
        }
    }
}

/// What an account holds between restores: enough to write an entry and to find one, and not enough
/// to read one.
#[derive(Clone)]
pub struct WriteOnlyVault {
    ecdh_public: [u8; ECDH_PUBLIC_LEN],
    mlkem_public: Vec<u8>,
    ref_key: ArchiveRefKey,
}

impl WriteOnlyVault {
    /// Reassemble the write-only half from what a host stored.
    ///
    /// ⚠ Both public keys are **parsed**, not length-checked. The failure a length check would let
    /// through is not a loud one: entries would be written for months and discovered to be unopenable
    /// during the restore that was supposed to recover them. The same lesson
    /// [`crate::device::verify_device_set`] learned about somebody else's keys, applied to one's own.
    pub fn new(ecdh_public: &[u8], mlkem_public: &[u8], ref_key: ArchiveRefKey) -> Result<Self> {
        EcdhKeyPair::validate_public(ecdh_public)?;
        mlkem::validate_public(mlkem_public)?;
        let ecdh_public: [u8; ECDH_PUBLIC_LEN] = ecdh_public
            .try_into()
            .map_err(|_| CryptoError::InvalidInput)?;
        Ok(Self {
            ecdh_public,
            mlkem_public: mlkem_public.to_vec(),
            ref_key,
        })
    }

    /// The published ECDH public point of the vault.
    pub fn ecdh_public(&self) -> &[u8; ECDH_PUBLIC_LEN] {
        &self.ecdh_public
    }

    /// The published ML-KEM public key of the vault.
    pub fn mlkem_public(&self) -> &[u8] {
        &self.mlkem_public
    }

    /// The ref key, for a host that needs to store it.
    pub fn ref_key(&self) -> &ArchiveRefKey {
        &self.ref_key
    }
}

/// Which epoch an archive entry is: the statement sealed inside it, and what a restore hands back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivedEpoch {
    /// The DID that minted the channel's genesis — half of which channel this is (D10).
    pub founded_by: String,
    /// Channel identifier.
    pub channel_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Monotonic epoch number.
    pub epoch_number: u64,
}

/// One archive entry, as it sits in the account's repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// Protocol version (see [`crate::PROTOCOL_VERSION`]).
    pub protocol_version: u16,
    /// The vault-addressed hybrid wrap of the sealed body.
    pub wrap: WrappedEpochKey,
    /// When the entry was written (milliseconds since the Unix epoch).
    pub archived_at: u64,
    /// The identity signing key the entry claims to be signed by.
    ///
    /// ⚡ A **claim**, kept apart from what a restorer establishes — the same separation
    /// [`crate::coverage::ResolvedIdentity`] draws for a device snapshot. [`restore_epoch`] takes the
    /// keys the caller has established as this account's own and compares; an entry that grades its
    /// own homework is no entry at all.
    pub signing_public: [u8; 32],
    /// Identity Ed25519 signature over the entry's signed fields.
    pub signature: [u8; 64],
}

impl ArchiveEntry {
    /// The signed view of this entry.
    pub fn header(&self) -> ArchiveEntryHeader<'_> {
        ArchiveEntryHeader {
            protocol_version: self.protocol_version,
            wrap: &self.wrap,
            archived_at: self.archived_at,
        }
    }
}

/// An entry together with the record key it belongs at.
///
/// ⚡ Produced by one act rather than two. A caller that computed the rkey separately is a caller that
/// can file an entry under the wrong one — and the wrong one is a per-channel deletion that misses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRecord {
    /// The record key: `<archiveRef>-<epochNumber, zero-padded>`.
    pub rkey: String,
    /// The record body.
    pub entry: ArchiveEntry,
}

/// What a restore recovers: the epoch's own name, and its root.
///
/// ⚠ No `Debug`, and not by oversight — this type holds an epoch root, and a derived formatter is the
/// shortest path from a secret to a log line.
pub struct RestoredEpoch {
    /// Which epoch this is, as the entry itself sealed it.
    pub epoch: ArchivedEpoch,
    /// The epoch's root key.
    pub root: Zeroizing<[u8; EPOCH_KEY_LEN]>,
}

/// One channel's opaque archive reference.
///
/// ⚠ Bound to the channel's founder as well as its rkey (D10): a prefix is what deletion lists by, and
/// two same-rkey channels sharing one prefix makes *delete this channel's history* delete somebody
/// else's — and their epoch numbers collide inside it while it stands.
pub fn archive_ref(ref_key: &ArchiveRefKey, channel: &ChannelIdentity) -> String {
    let bits = hkdf_sha256(ref_key.as_bytes(), &[], &archive_ref_info(channel), REF_LEN);
    b64url(&bits)
}

/// The rkey prefix that lists — and therefore deletes — one channel's whole archive.
///
/// ⚡ Handed out rather than left to the caller to assemble, because the separator between the ref and
/// the number would otherwise live in two places, and a prefix that has drifted from the rkeys it is
/// supposed to match is a deletion that silently removes nothing.
pub fn archive_rkey_prefix(ref_key: &ArchiveRefKey, channel: &ChannelIdentity) -> String {
    format!("{}-", archive_ref(ref_key, channel))
}

/// The record key for one archived epoch.
pub fn archive_rkey(
    ref_key: &ArchiveRefKey,
    channel: &ChannelIdentity,
    epoch_number: u64,
) -> String {
    format!(
        "{}{:0width$}",
        archive_rkey_prefix(ref_key, channel),
        epoch_number,
        width = EPOCH_NUMBER_DIGITS
    )
}

/// Archive one epoch: seal its root to the vault key and sign the entry with the identity key.
///
/// ⚠⚠ **The root goes in and never comes back out.** No engine operation returns an epoch key, and an
/// `export_epoch_key` would undo D33, D34 and D38 in one line — this is the operation that would be
/// tempted to add one, and it takes the root as a parameter precisely so it does not have to.
///
/// ⓘ The wrap's context binds nothing about the epoch, because the sealed payload **is** the statement
/// about the epoch: `{channelId, epochId, epochNumber, root}` is one plaintext under one signature, so
/// there is no pair of fields left to disagree. See [`archive_wrap_info`].
pub fn archive_epoch(
    identity_signing: &Ed25519KeyPair,
    vault: &WriteOnlyVault,
    epoch: &ArchivedEpoch,
    root: &[u8; EPOCH_KEY_LEN],
    archived_at: u64,
) -> Result<ArchiveRecord> {
    let body = archive_body_transcript(epoch, root);

    let ephemeral = EcdhKeyPair::generate()?;
    let ecdh_shared = ephemeral.diffie_hellman(&vault.ecdh_public)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(&vault.mlkem_public)?;
    let wrapping_key = hybrid_wrapping_key(
        ecdh_shared.as_slice(),
        Some(kem_shared.as_slice()),
        &archive_wrap_info(),
    );

    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let wrap = WrappedEpochKey {
        ephemeral_public: ephemeral.public_raw(),
        iv,
        encrypted_key: aead::seal(&wrapping_key, &iv, &body, &[]),
        kem_ciphertext: Some(kem_ciphertext),
    };

    let header = ArchiveEntryHeader {
        protocol_version: ARCHIVE_ENTRY_VERSION,
        wrap: &wrap,
        archived_at,
    };
    let signature = sign_archive_entry(identity_signing, &header);

    Ok(ArchiveRecord {
        rkey: archive_rkey(
            &vault.ref_key,
            &ChannelIdentity::new(&epoch.founded_by, &epoch.channel_id),
            epoch.epoch_number,
        ),
        entry: ArchiveEntry {
            protocol_version: ARCHIVE_ENTRY_VERSION,
            wrap,
            archived_at,
            signing_public: identity_signing.public_bytes(),
            signature,
        },
    })
}

/// Restore one archived epoch.
///
/// `accepted_signing_keys` are the identity keys the caller has established as this account's own —
/// its current key and any earlier one in its rotation chain.
///
/// ⚠⚠ **That list is a precondition this crate cannot supply, and it is the Vault's one external
/// dependency.** The `vaultSeed` opens an old entry; it says nothing about whether the key that
/// signed it was ever this account's, so a restore is exactly as trustworthy as the rotation chain
/// behind it. ⇒ **the host owes it a source**, and owes a person an answer for the day it cannot be
/// established, which is the empty case immediately below.
///
/// ⚡⚡ **Live or cached is not the distinction; re-verified or not is.** A stored identity record is
/// as good as a fetched one **when its signatures and rotation proofs are checked again on use** —
/// what a cache must never be is *believed because it was stored*. ⓘ Requiring the network here would
/// forbid an offline restore, which is a case the Vault exists for: the day somebody needs their own
/// past back is not reliably a day their PDS answers. Same shape as [`crate::coverage`]'s
/// `ResolvedIdentity` — **evidence is what is kept; a verdict is what is recomputed.**
///
/// ⓘ **An empty list is named, and it is honest about what naming it buys.** A membership test against
/// nothing already refuses, so this changes no verdict — what it changes is the *answer*: `InvalidInput`
/// says the caller could not load its own rotation chain, where `BadSignature` would have said this
/// entry is somebody else's. ⚠ The second sentence, shown to a person about their own history on the
/// day their identity record was unreachable, is a lie a restore should not tell. Same shape as
/// `notWrapped` and [`crate::coverage::VerifiedCoverage`]: the answer says whether the question worked.
///
/// ⚡ **The signature is checked before the wrap is opened**, which is the same ordering D44 gives a
/// re-share: an entry a hostile host inserted is refused as a *record*, and its plaintext never
/// reaches a caller who could mistake it for their own history.
///
/// ⓘ It does **not** check the recovered root against the epoch's published commitment
/// ([`crate::epoch::epoch_key_commitment`]), and that is deliberate rather than missing: the
/// commitment lives in the epoch bundle, and requiring one would make the Vault refuse to restore
/// exactly the history whose bundle is no longer reachable — the case it exists for. A caller holding
/// the bundle should make the comparison, and it is one call.
pub fn restore_epoch(
    entry: &ArchiveEntry,
    accepted_signing_keys: &[[u8; 32]],
    vault: &Vault,
) -> Result<RestoredEpoch> {
    if !READABLE_ARCHIVE_VERSIONS.contains(&entry.protocol_version) {
        return Err(CryptoError::InvalidInput);
    }
    if accepted_signing_keys.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    if !accepted_signing_keys.contains(&entry.signing_public) {
        return Err(CryptoError::BadSignature);
    }
    verify_archive_entry(&entry.signing_public, &entry.header(), &entry.signature)?;

    let Some(kem_ciphertext) = entry.wrap.kem_ciphertext.as_deref() else {
        return Err(CryptoError::InvalidInput);
    };
    let ecdh_shared = vault.ecdh.diffie_hellman(&entry.wrap.ephemeral_public)?;
    let kem_shared = vault.mlkem.decapsulate(kem_ciphertext)?;
    let wrapping_key = hybrid_wrapping_key(
        ecdh_shared.as_slice(),
        Some(kem_shared.as_slice()),
        &archive_wrap_info(),
    );

    let body = Zeroizing::new(aead::open(
        &wrapping_key,
        &entry.wrap.iv,
        &entry.wrap.encrypted_key,
        &[],
    )?);
    let (epoch, root) = read_archive_body(&body)?;
    Ok(RestoredEpoch { epoch, root })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::generate_epoch_key;

    #[test]
    fn both_engine_collections_use_the_beta_record_authority() {
        assert_eq!(ARCHIVE_TYPE, "network.wisy.beta.engine.archive");
        assert_eq!(
            crate::identity::CRYPTO_IDENTITY_TYPE,
            "network.wisy.beta.engine.identity"
        );
    }

    fn vault(seed: u8) -> Vault {
        Vault::from_seed(&[seed; VAULT_SEED_LEN]).unwrap()
    }

    fn identity(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[seed; 32])
    }

    fn chan<'a>(founder: &'a str, id: &'a str) -> ChannelIdentity<'a> {
        ChannelIdentity::new(founder, id)
    }

    fn epoch() -> ArchivedEpoch {
        ArchivedEpoch {
            founded_by: "did:plc:alice".to_string(),
            channel_id: "nyjbadqeeirow".to_string(),
            epoch_id: "3kabcdefghij".to_string(),
            epoch_number: 7,
        }
    }

    #[test]
    fn an_archived_epoch_comes_back_with_its_own_name() {
        let vault = vault(1);
        let me = identity(2);
        let root = generate_epoch_key().unwrap();
        let record =
            archive_epoch(&me, &vault.write_only(), &epoch(), &root, 1_700_000_000_000).unwrap();

        let restored = restore_epoch(&record.entry, &[me.public_bytes()], &vault).unwrap();
        assert_eq!(*restored.root, *root);
        // ⚡ The name is recovered from the entry, never supplied to it: a restorer learns what it got
        // back rather than asserting it.
        assert_eq!(restored.epoch, epoch());
    }

    #[test]
    fn the_record_key_is_a_per_channel_prefix_and_sorts_by_epoch() {
        let vault = vault(3).write_only();
        let mine = chan("did:plc:alice", "chan-a");
        let prefix = archive_rkey_prefix(vault.ref_key(), &mine);

        let first = archive_rkey(vault.ref_key(), &mine, 9);
        let later = archive_rkey(vault.ref_key(), &mine, 10);
        assert!(first.starts_with(&prefix) && later.starts_with(&prefix));
        // Zero padding is what makes the string order the epoch order; without it "10" < "9".
        assert!(first < later);
        assert!(archive_rkey(vault.ref_key(), &mine, u64::MAX) > later);

        // Another channel does not share the prefix, which is the whole of per-channel deletion.
        assert!(
            !archive_rkey(vault.ref_key(), &chan("did:plc:alice", "chan-b"), 9)
                .starts_with(&prefix)
        );
        // ⚠⚠ And so does the same rkey founded by somebody else (D10): sharing a prefix would make
        // *delete this channel's history* delete a stranger's, and collide their epoch numbers with
        // yours while it stood.
        assert!(
            !archive_rkey(vault.ref_key(), &chan("did:plc:mallory", "chan-a"), 9)
                .starts_with(&prefix)
        );
        // rkeys stay inside the AT Protocol record-key alphabet.
        assert!(first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn a_reference_is_opaque_and_belongs_to_one_account() {
        // ⚡ Unlike `channelRef`, which anyone knowing the channel can compute. Two accounts archive the
        // same channel and their record keys have nothing in common.
        let mine = vault(4).write_only();
        let theirs = vault(5).write_only();
        let one = chan("did:plc:alice", "chan-a");
        let r = archive_ref(mine.ref_key(), &one);
        assert_eq!(r.len(), 22);
        assert_eq!(r, archive_ref(mine.ref_key(), &one));
        assert_ne!(r, archive_ref(theirs.ref_key(), &one));
        assert_ne!(
            r,
            archive_ref(mine.ref_key(), &chan("did:plc:alice", "chan-b"))
        );
    }

    #[test]
    fn the_pointer_capability_is_not_the_opening_one() {
        // ⚠⚠ The property the split exists for: everything a working device holds, and it opens nothing.
        let mine = vault(6);
        let elsewhere = vault(8);
        let me = identity(7);
        let working = mine.write_only();
        let root = generate_epoch_key().unwrap();
        let record = archive_epoch(&me, &working, &epoch(), &root, 1).unwrap();

        // The write-only half can name the entry it just wrote...
        assert_eq!(
            record.rkey,
            archive_rkey(
                working.ref_key(),
                &chan("did:plc:alice", "nyjbadqeeirow"),
                7
            )
        );
        // ...and nothing in it opens the entry. Only the seed-derived pair does, and only the one whose
        // public half the entry was written to.
        assert!(restore_epoch(&record.entry, &[me.public_bytes()], &mine).is_ok());
        assert!(restore_epoch(&record.entry, &[me.public_bytes()], &elsewhere).is_err());
    }

    #[test]
    fn a_restore_refuses_an_entry_this_account_did_not_sign() {
        // ⚠⚠ The hostile-PDS case: the host holds the repository's signing key and can insert a record,
        // but not the identity key, which comes from the DNA. Without this check a restore is an oracle
        // that shows an attacker's plaintext as your history.
        let vault = vault(9);
        let me = identity(10);
        let attacker = identity(11);
        let chosen = [0xABu8; EPOCH_KEY_LEN];

        let planted = archive_epoch(&attacker, &vault.write_only(), &epoch(), &chosen, 1).unwrap();
        assert_eq!(
            restore_epoch(&planted.entry, &[me.public_bytes()], &vault).err(),
            Some(CryptoError::BadSignature)
        );
        // The positive control: the attacker's own entry is well-formed, and opens for whoever accepts
        // that key. What refuses it is whose key it is, not whether the bytes are good.
        assert!(restore_epoch(&planted.entry, &[attacker.public_bytes()], &vault).is_ok());
    }

    #[test]
    fn a_rotated_identity_still_reaches_its_older_entries() {
        // ⓘ The reason the check takes a list: an account that rotated its identity key signed its older
        // entries with the older one, and those are precisely the entries a restore is for.
        let vault = vault(12);
        let old = identity(13);
        let new = identity(14);
        let root = generate_epoch_key().unwrap();
        let record = archive_epoch(&old, &vault.write_only(), &epoch(), &root, 1).unwrap();
        assert!(restore_epoch(
            &record.entry,
            &[new.public_bytes(), old.public_bytes()],
            &vault
        )
        .is_ok());
    }

    #[test]
    fn nothing_to_check_against_says_so_instead_of_accusing_the_entry() {
        // ⓘ The entry is refused either way — a membership test against an empty list already fails.
        // What is asserted here is the *answer*: "you gave me nothing to check against", not "this is
        // not your entry", which is what a person would be shown about their own history on the day
        // their rotation chain was unreachable.
        let vault = vault(15);
        let me = identity(16);
        let root = generate_epoch_key().unwrap();
        let record = archive_epoch(&me, &vault.write_only(), &epoch(), &root, 1).unwrap();
        assert_eq!(
            restore_epoch(&record.entry, &[], &vault).err(),
            Some(CryptoError::InvalidInput)
        );
        assert!(restore_epoch(&record.entry, &[me.public_bytes()], &vault).is_ok());
    }

    #[test]
    fn a_tampered_entry_is_refused_before_anything_is_opened() {
        let vault = vault(17);
        let me = identity(18);
        let root = generate_epoch_key().unwrap();
        let record = archive_epoch(&me, &vault.write_only(), &epoch(), &root, 1).unwrap();

        // Every signed field, one at a time.
        let mut moved_in_time = record.entry.clone();
        moved_in_time.archived_at += 1;
        assert_eq!(
            restore_epoch(&moved_in_time, &[me.public_bytes()], &vault).err(),
            Some(CryptoError::BadSignature)
        );

        let mut body_swapped = record.entry.clone();
        body_swapped.wrap.encrypted_key[0] ^= 0x01;
        assert_eq!(
            restore_epoch(&body_swapped, &[me.public_bytes()], &vault).err(),
            Some(CryptoError::BadSignature)
        );

        let mut stripped = record.entry.clone();
        stripped.wrap.kem_ciphertext = None;
        assert_eq!(
            restore_epoch(&stripped, &[me.public_bytes()], &vault).err(),
            Some(CryptoError::BadSignature)
        );

        let mut other_version = record.entry.clone();
        other_version.protocol_version = 4;
        assert_eq!(
            restore_epoch(&other_version, &[me.public_bytes()], &vault).err(),
            Some(CryptoError::InvalidInput)
        );
    }

    /// ⚠⚠ **The regression this file exists to prevent, written as the only thing a test can say
    /// today.** The claim is that a protocol-5 entry stays restorable on protocol 6 and after, and no
    /// test can move `PROTOCOL_VERSION` to find out. What it *can* do is refuse to mention it: the
    /// numbers below are literals, so the day somebody re-couples the check to the current version and
    /// bumps it, `5 restores` fails — which is exactly the moment the promise would have been broken.
    ///
    /// ⓘ No version framework is built for this. The rule is a published list and a `contains`.
    #[test]
    fn a_protocol_five_entry_restores_whatever_version_this_build_is() {
        let vault = vault(31);
        let me = identity(32);
        let key = generate_epoch_key().unwrap();
        let record = archive_epoch(&me, &vault.write_only(), &epoch(), &key, 1).unwrap();

        let mut five = record.entry.clone();
        five.protocol_version = 5;
        assert!(restore_epoch(&five, &[me.public_bytes()], &vault).is_ok());
        assert!(READABLE_ARCHIVE_VERSIONS.contains(&5));

        // ⓘ And a shape nobody has written a decoder for is still refused — the list is a statement
        // about what this build reads, not an invitation to read anything.
        for unreadable in [0u16, 4, 6, 99] {
            let mut other = record.entry.clone();
            other.protocol_version = unreadable;
            assert_eq!(
                restore_epoch(&other, &[me.public_bytes()], &vault).err(),
                Some(CryptoError::InvalidInput),
                "version {unreadable} was not refused"
            );
        }
    }

    #[test]
    fn an_entry_of_one_epoch_cannot_be_passed_off_as_another() {
        // ⚡⚡ The reason the root and the epoch's name are ONE ciphertext: there is no pair of fields to
        // swap. Grafting another epoch's wrap in breaks the signature; re-signing it restores an entry
        // that is honestly the other epoch, which is what it always was.
        let vault = vault(19);
        let me = identity(20);
        let seven = archive_epoch(
            &me,
            &vault.write_only(),
            &epoch(),
            &generate_epoch_key().unwrap(),
            1,
        )
        .unwrap();
        let eight = ArchivedEpoch {
            epoch_number: 8,
            ..epoch()
        };
        let other = archive_epoch(
            &me,
            &vault.write_only(),
            &eight,
            &generate_epoch_key().unwrap(),
            1,
        )
        .unwrap();

        let mut grafted = seven.entry.clone();
        grafted.wrap = other.entry.wrap.clone();
        assert_eq!(
            restore_epoch(&grafted, &[me.public_bytes()], &vault).err(),
            Some(CryptoError::BadSignature)
        );

        let header = grafted.header();
        grafted.signature = sign_archive_entry(&me, &header);
        assert_eq!(
            restore_epoch(&grafted, &[me.public_bytes()], &vault)
                .unwrap()
                .epoch,
            eight
        );
    }

    #[test]
    fn a_working_half_is_parsed_when_it_is_taken_back() {
        // ⚠ A length check would accept an off-curve point, and the entries written under it would be
        // discovered unopenable at the restore that was meant to recover them.
        let vault = vault(21);
        let working = vault.write_only();
        assert!(WriteOnlyVault::new(
            working.ecdh_public(),
            working.mlkem_public(),
            working.ref_key().clone()
        )
        .is_ok());

        let mut off_curve = *working.ecdh_public();
        off_curve[40] ^= 0x01;
        assert!(WriteOnlyVault::new(
            &off_curve,
            working.mlkem_public(),
            working.ref_key().clone()
        )
        .is_err());

        let mut bad_kem = working.mlkem_public().to_vec();
        // The first 1152 bytes are the encoded polynomial vector, which FIPS 203 range-checks; the
        // trailing 32 are ρ and accept anything.
        bad_kem[0] = 0xFF;
        bad_kem[1] = 0xFF;
        assert!(
            WriteOnlyVault::new(working.ecdh_public(), &bad_kem, working.ref_key().clone())
                .is_err()
        );
    }

    #[test]
    fn the_vault_is_reproduced_from_the_seed_alone() {
        let a = Vault::from_seed(&[22u8; VAULT_SEED_LEN]).unwrap();
        let b = Vault::from_seed(&[22u8; VAULT_SEED_LEN]).unwrap();
        assert_eq!(a.write_only().ecdh_public(), b.write_only().ecdh_public());
        assert_eq!(
            a.write_only().ref_key().as_bytes(),
            b.write_only().ref_key().as_bytes()
        );
        let other = Vault::from_seed(&[23u8; VAULT_SEED_LEN]).unwrap();
        assert_ne!(
            a.write_only().ref_key().as_bytes(),
            other.write_only().ref_key().as_bytes()
        );
    }
}
