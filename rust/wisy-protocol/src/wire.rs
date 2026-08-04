//! The signed + encrypted wire contract: what a client produces, signs, and stores.
//!
//! This module owns the **byte-exact** parts of the protocol that must be reproduced identically by
//! every client (web, mobile, CLI, backend): the canonical bytes an Ed25519 signature covers, the
//! wrapped-keys digest that anchors those signatures, and the encrypted channel-reference blob.
//!
//! **Canonical encoding (v4).** Unlike the v3 reference client — which signs over `JSON.stringify`
//! output — v4 signs over a deterministic, length-prefixed byte transcript defined HERE. A serializer
//! can reorder keys, format numbers, or escape strings differently across languages; a length-prefixed
//! transcript cannot. Every logical input maps to exactly one byte string, so cross-client parity holds
//! *by construction* and is provable with self-contained round-trip tests — no captured reference
//! vectors, and none of the JSON-ordering ambiguity that has to be guessed. This is a v4 protocol
//! choice: v4 is clean-slate (no deployed v3 records to interoperate with), and when the reference
//! client adopts this engine it produces v4 through this same code, so the two never diverge.
//!
//! The **storage/record shape** (the JSON or DAG-CBOR document that lands on a PDS, its field names,
//! and the JWK vs. raw-bytes representation of a public key) is intentionally NOT defined here — that
//! is the binding/app boundary, where it maps onto a lexicon record and is tied to the namespace
//! decision. This module defines only the security-critical bytes: the signed transcripts, the digest,
//! and the encrypted ref.
//!
//! **Provisional brand token.** The domain strings below begin with `shadowcaster` to match the rest
//! of the protocol. Renaming that token to the `wisy` namespace is a deliberate break made together
//! with the namespace decision — do not change it piecemeal. See `crate::info` and
//! `Plans/opensource-split-and-rust-engine.md`.

use crate::coverage::{DeviceRecipient, DeviceSnapshot, NotWrapped, NOT_WRAPPED_REASON};
use crate::epoch::WrappedEpochKey;
use crate::identity::Fingerprints;
use crate::info::epoch_ref_info;
use crate::policy::Policy;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::hash::sha256_b64;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::sign::{verify, Ed25519KeyPair};
use zeroize::Zeroizing;

const BUNDLE_DOMAIN: &str = "shadowcaster|v4|epoch-bundle";
const WRAPPED_KEYS_DOMAIN: &str = "shadowcaster|v4|wrapped-keys";
// Already `wisy|v5|`: there is no v4 form of either transcript to stay compatible with, so writing
// them under the old token would mean renaming a label that never shipped.
const DEVICE_BUNDLE_DOMAIN: &str = "wisy|v5|epoch-bundle";
const DEVICE_WRAPS_DOMAIN: &str = "wisy|v5|device-wraps";
const DEVICE_CLAIMS_DOMAIN: &str = "wisy|v5|device-claims";
const IDENTITY_DOMAIN: &str = "shadowcaster|v4|identity";
const EPOCH_REF_DOMAIN: &str = "shadowcaster|v4|epoch-ref";

// --- canonical transcript encoder / decoder ---------------------------------

/// A deterministic, length-prefixed byte transcript. The same logical inputs always encode to the
/// same bytes across languages — no serializer, no key-order or number-formatting ambiguity. Framing:
///   - a byte field  → u32 little-endian length ‖ raw bytes
///   - text          → its UTF-8 bytes as a byte field
///   - a u64         → 8 bytes little-endian (fixed width, never decimal-formatted)
///   - an optional   → one tag byte (0 = absent, 1 = present) then the value if present
#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn field(mut self, bytes: &[u8]) -> Self {
        self.buf
            .extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(bytes);
        self
    }
    fn text(self, s: &str) -> Self {
        self.field(s.as_bytes())
    }
    fn u64(mut self, n: u64) -> Self {
        self.buf.extend_from_slice(&n.to_le_bytes());
        self
    }
    fn flag(mut self, present: bool) -> Self {
        self.buf.push(present as u8);
        self
    }
    fn opt_text(self, s: Option<&str>) -> Self {
        match s {
            Some(v) => self.flag(true).text(v),
            None => self.flag(false),
        }
    }
    fn opt_field(self, b: Option<&[u8]>) -> Self {
        match b {
            Some(v) => self.flag(true).field(v),
            None => self.flag(false),
        }
    }
    fn opt_u64(self, n: Option<u64>) -> Self {
        match n {
            Some(v) => self.flag(true).u64(v),
            None => self.flag(false),
        }
    }
    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Start a transcript bound to a domain string (prevents a signature from one context being replayed
/// in another).
fn transcript(domain: &str) -> Writer {
    Writer::default().text(domain)
}

/// Reads back a [`Writer`] transcript. Every malformed/truncated input is a [`CryptoError::InvalidEncoding`].
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CryptoError::InvalidEncoding)?;
        if end > self.buf.len() {
            return Err(CryptoError::InvalidEncoding);
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn field(&mut self) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        self.take(len)
    }
    fn text(&mut self) -> Result<String> {
        String::from_utf8(self.field()?.to_vec()).map_err(|_| CryptoError::InvalidEncoding)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn opt_text(&mut self) -> Result<Option<String>> {
        match self.take(1)?[0] {
            0 => Ok(None),
            1 => Ok(Some(self.text()?)),
            _ => Err(CryptoError::InvalidEncoding),
        }
    }
    fn end(&self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CryptoError::InvalidEncoding)
        }
    }
}

// --- wrapped-keys digest ----------------------------------------------------

/// One wrapped key paired with the DID it is addressed to, for the digest.
pub struct WrappedKeyDigestEntry<'a> {
    /// DID of the member this wrapped key is addressed to.
    pub member_did: &'a str,
    /// The wrapped epoch key produced for that member.
    pub wrapped: &'a WrappedEpochKey,
}

/// One wrapped key paired with the **device** it is addressed to, for the protocol-5 digest.
///
/// ⚠ The DID is covered, not only the key id. The key id alone identifies the key cryptographically —
/// but `did` is what the coverage rule reads with nothing fetched, so leaving it outside the digest
/// would let a wrap be refiled under someone else without breaking the bundle's own signature.
pub struct DeviceWrapDigestEntry<'a> {
    /// The recipient this wrap is addressed to.
    pub recipient: &'a DeviceRecipient<'a>,
    /// The wrapped epoch key produced for that device.
    pub wrapped: &'a WrappedEpochKey,
}

/// Base64 SHA-256 over the canonical, key-id-sorted device wrap list.
///
/// ⚡ Sorted by **key id**, which is globally unique, so there is always a total order — the v4 digest
/// sorts by DID and a person with two devices would otherwise have two entries with equal keys.
pub fn device_wraps_digest(entries: &[DeviceWrapDigestEntry]) -> String {
    let mut sorted: Vec<&DeviceWrapDigestEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.recipient.key_id.cmp(b.recipient.key_id));

    let mut w = transcript(DEVICE_WRAPS_DOMAIN).u64(sorted.len() as u64);
    for e in sorted {
        w = w
            .text(e.recipient.key_id)
            .text(e.recipient.did)
            .field(&e.wrapped.ephemeral_public)
            .field(&e.wrapped.iv)
            .field(&e.wrapped.encrypted_key)
            .opt_field(e.wrapped.kem_ciphertext.as_deref());
    }
    sha256_b64(&w.into_bytes())
}

/// Base64 SHA-256 over what the minter says it read about every member's devices, and about anyone it
/// could not address at all.
///
/// ⚡⚡ **This is the digest that makes an omission a statement.** Without it the two lists ride beside
/// the signature instead of under it, and a minter could deny having claimed anything — which is the
/// same failure as an absence speaking for itself, one level up. ⓘ [`NOT_WRAPPED_REASON`] is written
/// into the bytes although no type here can vary it: the wire has to *say* why, so that a reader in
/// another language is refusing the same thing rather than trusting our struct definition.
pub fn device_claims_digest(snapshots: &[DeviceSnapshot], not_wrapped: &[NotWrapped]) -> String {
    let mut seen: Vec<&DeviceSnapshot> = snapshots.iter().collect();
    seen.sort_by(|a, b| a.did.cmp(b.did));
    let mut missed: Vec<&NotWrapped> = not_wrapped.iter().collect();
    missed.sort_by(|a, b| a.did.cmp(b.did));

    let mut w = transcript(DEVICE_CLAIMS_DOMAIN).u64(seen.len() as u64);
    for s in seen {
        let mut ids: Vec<&str> = s.key_ids.to_vec();
        ids.sort_unstable();
        w = w.text(s.did).text(s.identity_cid).u64(s.identity_seq);
        w = w.u64(ids.len() as u64);
        for id in ids {
            w = w.text(id);
        }
    }
    w = w.u64(missed.len() as u64);
    for n in missed {
        w = w
            .text(n.did)
            .text(n.identity_cid)
            .u64(n.identity_seq)
            .text(NOT_WRAPPED_REASON);
    }
    sha256_b64(&w.into_bytes())
}

/// Base64 SHA-256 over the canonical, DID-sorted wrapped-key list. This digest is signed as part of
/// the bundle, binding the exact set of per-member wraps to the signature. Sorting by DID makes it
/// independent of the order the wraps were produced in.
pub fn wrapped_keys_digest(entries: &[WrappedKeyDigestEntry]) -> String {
    let mut sorted: Vec<&WrappedKeyDigestEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.member_did.cmp(b.member_did));

    let mut w = transcript(WRAPPED_KEYS_DOMAIN).u64(sorted.len() as u64);
    for e in sorted {
        w = w
            .text(e.member_did)
            .field(&e.wrapped.ephemeral_public)
            .field(&e.wrapped.iv)
            .field(&e.wrapped.encrypted_key)
            .opt_field(e.wrapped.kem_ciphertext.as_deref());
    }
    sha256_b64(&w.into_bytes())
}

// --- signed epoch bundle ----------------------------------------------------

/// The signed header of an epoch bundle — the fields every client reproduces to verify the signature.
/// The public keys and wraps themselves are bound in via [`wrapped_keys_digest`] and the member-set
/// hash, so they need not be repeated here.
pub struct BundleHeader<'a> {
    /// Protocol version (see [`crate::PROTOCOL_VERSION`]).
    pub protocol_version: u16,
    /// Channel identifier.
    pub channel_id: &'a str,
    /// Epoch identifier.
    pub epoch_id: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch's identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<&'a str>,
    /// DID of the provisioner who produced and signed the bundle.
    pub created_by: &'a str,
    /// Creation timestamp (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// Base64 SHA-256 of the member-set snapshot (see [`crate::member_set`]).
    pub member_set_hash: &'a str,
    /// Base64 SHA-256 of the wrapped-key list (see [`wrapped_keys_digest`]).
    pub wrapped_keys_digest: &'a str,
}

/// The canonical bytes an epoch-bundle signature covers.
pub fn bundle_signing_transcript(h: &BundleHeader) -> Vec<u8> {
    transcript(BUNDLE_DOMAIN)
        .u64(h.protocol_version as u64)
        .text(h.channel_id)
        .text(h.epoch_id)
        .u64(h.epoch_number)
        .opt_text(h.previous_epoch_id)
        .text(h.created_by)
        .u64(h.created_at)
        .text(h.member_set_hash)
        .text(h.wrapped_keys_digest)
        .into_bytes()
}

/// Sign an epoch-bundle header with the provisioner's Ed25519 key.
pub fn sign_bundle(signing: &Ed25519KeyPair, header: &BundleHeader) -> [u8; 64] {
    signing.sign(&bundle_signing_transcript(header))
}

/// The signed header of a **protocol-5** epoch bundle, whose recipients are device keys.
///
/// ⚡ A separate type rather than optional fields on [`BundleHeader`], because protocol 5 is a clean
/// break with no dual read: a v5 bundle signs two digests a v4 bundle has no notion of, and a v4 bundle
/// signs a wrapped-keys digest that v5 cannot produce. ⓘ [`BundleHeader`] and its transcript go away in
/// phase 5, when `PROTOCOL_VERSION` flips and 4 is refused the way 3 already is — until then both exist
/// so the engine keeps building while the pieces land one at a time.
pub struct DeviceBundleHeader<'a> {
    /// Protocol version (see [`crate::PROTOCOL_VERSION`]).
    pub protocol_version: u16,
    /// Channel identifier.
    pub channel_id: &'a str,
    /// Epoch identifier.
    pub epoch_id: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch's identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<&'a str>,
    /// DID of the provisioner who produced and signed the bundle.
    pub created_by: &'a str,
    /// Creation timestamp (milliseconds since the Unix epoch).
    ///
    /// ⚠⚠ **This is the instant every device-liveness verdict is relative to**, and it is signed for
    /// exactly that reason. A verifier that judged liveness at *its own* now would give a different
    /// answer on every re-read of the same chain; one that let the reader choose would let a minter
    /// choose too, and a minter who picks the instant can make a recipient `pending` or `expired` and
    /// exclude them while looking honest. ⓘ The engine bounds it by refusing a `createdAt` below the
    /// predecessor's; bounding it against the wall clock is the reader's, because the reader is the
    /// only party in this system that has one.
    pub created_at: u64,
    /// Base64 SHA-256 of the member-set snapshot (see [`crate::member_set`]).
    pub member_set_hash: &'a str,
    /// The **predecessor's** member-set hash, or `None` for the genesis epoch.
    ///
    /// ⚡⚡ Not the same statement as [`Self::previous_epoch_id`], which is only the channel and the
    /// height. This one names which of two rivals at that height the successor was built on, and it
    /// is the half of the pair a verifier can check offline against a predecessor already in hand.
    pub previous_member_set_hash: Option<&'a str>,
    /// Content address of the predecessor bundle, or `None` for the genesis epoch.
    ///
    /// ⚠ The engine **carries** this and cannot check it: computing a record's CID is the host's, and
    /// this crate has no IPLD. A caller that fetched the predecessor at a known CID must compare. What
    /// the engine does do is bind it — into the signature here, and into
    /// [`crate::epoch::epoch_key_commitment`], where a wrong one produces a commitment nothing opens.
    pub previous_bundle_cid: Option<&'a str>,
    /// Base64 commitment to this epoch's root key (see [`crate::epoch::epoch_key_commitment`]).
    pub epoch_key_commitment: &'a str,
    /// The channel's rules as this epoch states them (D42).
    pub policy: &'a Policy,
    /// Base64 SHA-256 of the device wrap list (see [`device_wraps_digest`]).
    pub device_wraps_digest: &'a str,
    /// Base64 SHA-256 of the minter's device claims (see [`device_claims_digest`]).
    pub device_claims_digest: &'a str,
}

/// The canonical bytes a protocol-5 epoch-bundle signature covers.
///
/// ⓘ The policy is written **inline** rather than as a digest. The two digests above exist because
/// their lists are large and variable; a policy is six small fixed fields, so a digest would add an
/// indirection with nothing behind it — and one more place two implementations can hash differently.
pub fn device_bundle_signing_transcript(h: &DeviceBundleHeader) -> Vec<u8> {
    let w = transcript(DEVICE_BUNDLE_DOMAIN)
        .u64(h.protocol_version as u64)
        .text(h.channel_id)
        .text(h.epoch_id)
        .u64(h.epoch_number)
        .opt_text(h.previous_epoch_id)
        .text(h.created_by)
        .u64(h.created_at)
        .text(h.member_set_hash)
        .opt_text(h.previous_member_set_hash)
        .opt_text(h.previous_bundle_cid)
        .text(h.epoch_key_commitment);
    policy_transcript(w, h.policy)
        .text(h.device_wraps_digest)
        .text(h.device_claims_digest)
        .into_bytes()
}

/// The policy's six fields, in the order D42 lists them.
///
/// ⚡ Each token comes from the type that owns it ([`Join::as_wire`], [`Authority::as_wire`],
/// [`Gate::kind_as_wire`]) rather than a literal here: a wire token written in two places is a wire
/// token two people can change one of.
fn policy_transcript(w: Writer, p: &Policy) -> Writer {
    w.u64(p.rules_version as u64)
        .text(p.join.as_wire())
        .opt_text(p.gate.as_ref().map(|g| g.kind_as_wire()))
        .opt_text(p.gate.as_ref().and_then(|g| g.public_key()))
        .text(p.may_mint.as_wire())
        .text(p.may_admit.as_wire())
        .text(p.may_change_policy.as_wire())
        .flag(p.self_admit)
}

/// Sign a protocol-5 epoch-bundle header with the provisioner's Ed25519 key.
pub fn sign_device_bundle(signing: &Ed25519KeyPair, header: &DeviceBundleHeader) -> [u8; 64] {
    signing.sign(&device_bundle_signing_transcript(header))
}

/// Verify a protocol-5 epoch-bundle signature against the claimed signing public key.
///
/// ⚠ This proves the bytes are intact and that whoever holds the key made them. Whether that key is
/// `createdBy`'s own is [`crate::coverage::verify_minter_key`], and whether `createdBy` was entitled to
/// mint at all is [`crate::transition::verify_epoch_transition`]. All three, or none of them means
/// anything.
pub fn verify_device_bundle(
    signing_public: &[u8; 32],
    header: &DeviceBundleHeader,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        signing_public,
        &device_bundle_signing_transcript(header),
        signature,
    )
}

/// Verify an epoch-bundle signature against the claimed signing public key. A trust layer still has
/// to decide whether that key is authorized — this only proves the bytes are intact and self-consistent.
pub fn verify_bundle(
    signing_public: &[u8; 32],
    header: &BundleHeader,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        signing_public,
        &bundle_signing_transcript(header),
        signature,
    )
}

// --- signed identity record -------------------------------------------------

/// The continuity block on a rotated identity, linking it to the previous one.
pub struct RotationHeader<'a> {
    /// Identity fingerprint of the previous identity.
    pub prev_identity_fp: &'a str,
    /// Base64 Ed25519 public key of the previous identity.
    pub prev_signing_public_key: &'a str,
    /// Base64 Ed25519 signature by the PREVIOUS key over [`rotation_proof_payload`].
    pub proof: &'a str,
}

/// The signed fields of a public crypto-identity record. Public keys are the RAW bytes the engine
/// holds (not a JWK); a binding maps them to whatever the record shape uses.
pub struct IdentityHeader<'a> {
    /// The subject DID.
    pub did: &'a str,
    /// Optional handle (display-only; never a trust input).
    pub handle: Option<&'a str>,
    /// Record schema version.
    pub version: u16,
    /// Hybrid suite tag.
    pub suite: &'a str,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    pub ecdh_public: &'a [u8; 65],
    /// Raw ML-KEM-768 public key bytes.
    pub mlkem_public: &'a [u8],
    /// Raw Ed25519 signing public key (32 bytes).
    pub signing_public: &'a [u8; 32],
    /// The four fingerprints (recomputed by a verifier from the keys above).
    pub fingerprints: &'a Fingerprints,
    /// Creation timestamp (an ISO-8601 string, opaque here).
    pub created_at: &'a str,
    /// Rotation timestamp, present only on a rotated record.
    pub rotated_at: Option<&'a str>,
    /// Continuity block, present only on a rotated record.
    pub rotation: Option<RotationHeader<'a>>,
    /// Monotonic counter over this identity's successive records (D43).
    ///
    /// ⚡ It is not a version of the *schema* — it is a version of *this account's device situation*,
    /// and it exists so that an epoch which cites a record can be compared with one that cites an
    /// older copy of it. See [`crate::device`] and D43.
    pub identity_seq: u64,
    /// This identity's device list: which keys are its own, and which of them it has revoked.
    pub device_keys: &'a [DeviceListEntry<'a>],
}

/// One line of an identity record's device list.
///
/// ⚡⚡ **The package body is not repeated here, and it does not need to be.** A key id is a hash of
/// the package's own signed bytes, so naming the id binds the body; what the record adds — and what
/// nothing else can say — is *which ids are mine* and *which of them I have revoked*. That is why
/// `revoked_at` is outside the package signature and inside this one: revoking is a later act, and a
/// package cannot sign a statement made after it was written.
pub struct DeviceListEntry<'a> {
    /// The device key's id.
    pub key_id: &'a str,
    /// When the owner revoked it, if they have.
    pub revoked_at: Option<u64>,
}

/// The canonical bytes an identity-record signature covers.
pub fn identity_signing_transcript(h: &IdentityHeader) -> Vec<u8> {
    let mut w = transcript(IDENTITY_DOMAIN)
        .text(h.did)
        .opt_text(h.handle)
        .u64(h.version as u64)
        .text(h.suite)
        .field(h.ecdh_public)
        .field(h.mlkem_public)
        .field(h.signing_public)
        .text(&h.fingerprints.ecdh)
        .text(&h.fingerprints.mlkem)
        .text(&h.fingerprints.signing)
        .text(&h.fingerprints.identity)
        .text(h.created_at)
        .opt_text(h.rotated_at);
    w = match &h.rotation {
        Some(r) => w
            .flag(true)
            .text(r.prev_identity_fp)
            .text(r.prev_signing_public_key)
            .text(r.proof),
        None => w.flag(false),
    };
    // Sorted by key id, so two clients holding the same device list sign the same bytes whatever
    // order they assembled it in — the same reason the wrapped-keys digest sorts by DID.
    let mut devices: Vec<&DeviceListEntry> = h.device_keys.iter().collect();
    devices.sort_by(|a, b| a.key_id.cmp(b.key_id));
    w = w.u64(h.identity_seq).u64(devices.len() as u64);
    for d in devices {
        w = w.text(d.key_id).opt_u64(d.revoked_at);
    }
    w.into_bytes()
}

/// Sign an identity record with its own Ed25519 key.
pub fn sign_identity(signing: &Ed25519KeyPair, header: &IdentityHeader) -> [u8; 64] {
    signing.sign(&identity_signing_transcript(header))
}

/// Verify an identity-record signature against its embedded signing public key. This proves the record
/// is internally consistent and untampered; binding `did` to a real person is out-of-band (Shadow Seal).
pub fn verify_identity(
    signing_public: &[u8; 32],
    header: &IdentityHeader,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        signing_public,
        &identity_signing_transcript(header),
        signature,
    )
}

/// The bytes the rotation proof signs: the PREVIOUS key attesting to a new identity fingerprint.
///
/// Kept as a plain pipe-delimited string (byte-identical to the reference client): the three inputs
/// contain no `|`, so the form is already unambiguous and interoperates with a v3 client unchanged.
pub fn rotation_proof_payload(did: &str, new_identity_fp: &str, rotated_at: &str) -> Vec<u8> {
    format!("sc|identity-rotation|v1|{did}|{new_identity_fp}|{rotated_at}").into_bytes()
}

// --- signed device key package (protocol 5, D33/D37) ------------------------

/// Domain for a device key package's own signature.
///
/// ⚠ **Already `wisy|v5|`, unlike the four domains above.** Device keys arrive with protocol 5, so
/// there is no v4 form of this transcript to stay byte-compatible with; writing it as `shadowcaster|v4|`
/// today would mean renaming a label that never shipped. The rest of the file is renamed in one move
/// with the KAT re-pin (D39 item 10).
const DEVICE_KEY_DOMAIN: &str = "wisy|v5|device-key";
/// Domain for the derivation of a key id from a package's own contents.
const DEVICE_KEY_ID_DOMAIN: &str = "wisy|v5|device-key-id";

/// The signed fields of one device key package. The `key_id` is deliberately **not** here: it is a
/// function of these bytes (see [`device_key_id`]), so signing it would be signing a hash of the
/// signature's own input.
pub struct DeviceKeyHeader<'a> {
    /// DID of the identity this device belongs to.
    pub did: &'a str,
    /// Stable, opaque per-device identifier — the same across that device's successive keys.
    pub device_id: &'a str,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    pub ecdh_public: &'a [u8; 65],
    /// Raw ML-KEM-768 public key bytes.
    pub mlkem_public: &'a [u8],
    /// Start of the validity window (milliseconds since the Unix epoch).
    pub not_before: u64,
    /// End of the validity window (milliseconds since the Unix epoch).
    pub not_after: u64,
    /// When the package was minted (milliseconds since the Unix epoch).
    pub created_at: u64,
}

/// The canonical bytes a device key package's signature covers.
pub fn device_key_signing_transcript(h: &DeviceKeyHeader) -> Vec<u8> {
    transcript(DEVICE_KEY_DOMAIN)
        .text(h.did)
        .text(h.device_id)
        .field(h.ecdh_public)
        .field(h.mlkem_public)
        .u64(h.not_before)
        .u64(h.not_after)
        .u64(h.created_at)
        .into_bytes()
}

/// The key id for a package: Base64 SHA-256 over its own signed contents.
///
/// ⚡⚡ **Derived rather than drawn, so a key id names exactly one key.** A random id could be reused
/// across two different key pairs by whoever issues it, and every check that says *"the wrap addressed
/// to this key id"* would then be a check about a name instead of about a key. Deriving it means a
/// package cannot be rewritten while keeping its id, and any party can recompute it from public bytes.
pub fn device_key_id(h: &DeviceKeyHeader) -> String {
    let mut w = transcript(DEVICE_KEY_ID_DOMAIN);
    w = w.field(&device_key_signing_transcript(h));
    sha256_b64(&w.into_bytes())
}

/// Sign a device key package with the **identity's** Ed25519 key.
///
/// ⚡ The device key itself never signs anything — it is an agreement key. This is what the identity
/// key is for under D33: it authorises devices and verifies history, and it no longer opens history.
pub fn sign_device_key(identity_signing: &Ed25519KeyPair, header: &DeviceKeyHeader) -> [u8; 64] {
    identity_signing.sign(&device_key_signing_transcript(header))
}

/// Verify a device key package's signature against the identity's signing public key. Whether that
/// identity key belongs to `did` is the identity record's job, exactly as for a bundle.
pub fn verify_device_key(
    identity_signing_public: &[u8; 32],
    header: &DeviceKeyHeader,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        identity_signing_public,
        &device_key_signing_transcript(header),
        signature,
    )
}

// --- the History Vault's two transcripts (protocol 5, D34/D38) --------------

/// Domain for an archive entry's identity signature.
const ARCHIVE_ENTRY_DOMAIN: &str = "wisy|v5|archive-entry";
/// Domain for the sealed body inside one.
const ARCHIVE_BODY_DOMAIN: &str = "wisy|v5|archive-body";

/// The sealed contents of one archive entry: **which epoch this is, and the root itself, as one
/// plaintext**.
///
/// ⚡⚡ One payload rather than D38's separate `epochRefEnc` and `wrap`. Two ciphertexts would have to
/// be checked against each other — the root of one entry beside the name of another is a thing a
/// reader would then have to refuse — and there is no case for opening either alone: the root is what
/// is wanted, and its epoch is how a restorer knows what they just got back. ⇒ **they cannot disagree,
/// because they are one ciphertext.**
///
/// ⚠ Returned zeroizing: this transcript contains an epoch root in the clear, which is why it exists
/// only between the caller and the AEAD.
pub fn archive_body_transcript(
    epoch: &crate::archive::ArchivedEpoch,
    root: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        transcript(ARCHIVE_BODY_DOMAIN)
            .text(&epoch.channel_id)
            .text(&epoch.epoch_id)
            .u64(epoch.epoch_number)
            .field(root)
            .into_bytes(),
    )
}

/// Read back an archive body. [`CryptoError::InvalidEncoding`] on anything malformed, including a
/// root that is not 32 bytes.
pub fn read_archive_body(
    bytes: &[u8],
) -> Result<(crate::archive::ArchivedEpoch, Zeroizing<[u8; 32]>)> {
    let mut r = Reader::new(bytes);
    if r.text()? != ARCHIVE_BODY_DOMAIN {
        return Err(CryptoError::InvalidEncoding);
    }
    let channel_id = r.text()?;
    let epoch_id = r.text()?;
    let epoch_number = r.u64()?;
    let raw = r.field()?;
    r.end()?;
    let mut root = Zeroizing::new([0u8; 32]);
    if raw.len() != root.len() {
        return Err(CryptoError::InvalidEncoding);
    }
    root.copy_from_slice(raw);
    Ok((
        crate::archive::ArchivedEpoch {
            channel_id,
            epoch_id,
            epoch_number,
        },
        root,
    ))
}

/// The signed fields of one archive entry.
///
/// ⓘ The signing public key is deliberately not among them: it is the key the signature is *checked
/// with*, so covering it would be a statement attesting to its own verifier. Whether that key is one
/// of this account's own is [`crate::archive::restore_epoch`]'s check, and it is a different question.
///
/// ⓘ Neither is the record key. The rkey is an index derived from a secret ([`crate::archive`]), and
/// the body already names the epoch it belongs to — so an entry moved to another rkey by a hostile
/// host restores as exactly what it always was, and binding the name would only bind a thing that
/// names itself.
pub struct ArchiveEntryHeader<'a> {
    /// Protocol version (see [`crate::PROTOCOL_VERSION`]).
    pub protocol_version: u16,
    /// The vault-addressed wrap of [`archive_body_transcript`].
    pub wrap: &'a WrappedEpochKey,
    /// When the entry was written (milliseconds since the Unix epoch).
    pub archived_at: u64,
}

/// The canonical bytes an archive entry's signature covers.
pub fn archive_entry_signing_transcript(h: &ArchiveEntryHeader) -> Vec<u8> {
    transcript(ARCHIVE_ENTRY_DOMAIN)
        .u64(h.protocol_version as u64)
        .field(&h.wrap.ephemeral_public)
        .field(&h.wrap.iv)
        .field(&h.wrap.encrypted_key)
        .opt_field(h.wrap.kem_ciphertext.as_deref())
        .u64(h.archived_at)
        .into_bytes()
}

/// Sign an archive entry with the **identity's** Ed25519 key.
///
/// ⚠⚠ **Not decoration, and the reason is sharper than "a write-only archive is write-into-able".**
/// In the ordinary hosting model the PDS holds the *repository's* signing key, so it can insert a
/// well-formed entry wrapped to a published vault public key. It does not hold the identity key, which
/// comes from the DNA — so this signature is what keeps a restore from being an oracle that displays
/// an attacker's chosen plaintext as your own history.
pub fn sign_archive_entry(identity_signing: &Ed25519KeyPair, h: &ArchiveEntryHeader) -> [u8; 64] {
    identity_signing.sign(&archive_entry_signing_transcript(h))
}

/// Verify an archive entry's signature against a claimed identity signing key.
pub fn verify_archive_entry(
    identity_signing_public: &[u8; 32],
    h: &ArchiveEntryHeader,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        identity_signing_public,
        &archive_entry_signing_transcript(h),
        signature,
    )
}

// --- encrypted channel reference (metadata privacy, B6b) --------------------

/// The channel-identifying fields moved OFF a public epoch record into an encrypted blob, so listing a
/// repo's epoch collection reveals no channel identity. Members-only: recovered only with the epoch key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRef {
    /// Channel identifier.
    pub channel_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<String>,
}

/// The encrypted-channel-reference blob as it sits on the public record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRefEnvelope {
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
}

/// AES-256-GCM subkey for the channel reference, domain-separated from message encryption.
fn epoch_ref_key(epoch_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let sub = hkdf_sha256(epoch_key, &[], &epoch_ref_info(), 32);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(sub.as_slice());
    key
}

/// Encrypt the channel reference under the epoch key → opaque blob for the public record.
pub fn encrypt_epoch_ref(epoch_key: &[u8; 32], r: &EpochRef) -> EpochRefEnvelope {
    let key = epoch_ref_key(epoch_key);
    let body = transcript(EPOCH_REF_DOMAIN)
        .text(&r.channel_id)
        .text(&r.epoch_id)
        .u64(r.epoch_number)
        .opt_text(r.previous_epoch_id.as_deref())
        .into_bytes();
    let mut iv = [0u8; NONCE_LEN];
    getrandom::fill(&mut iv).expect("OS randomness is available");
    let ciphertext = aead::seal(&key, &iv, &body, &[]);
    EpochRefEnvelope { iv, ciphertext }
}

/// Recover the channel reference (members-only: needs the epoch key). [`CryptoError::Decryption`] on a
/// wrong key, [`CryptoError::InvalidEncoding`] on a malformed body.
pub fn decrypt_epoch_ref(epoch_key: &[u8; 32], env: &EpochRefEnvelope) -> Result<EpochRef> {
    let key = epoch_ref_key(epoch_key);
    let body = aead::open(&key, &env.iv, &env.ciphertext, &[])?;
    let mut r = Reader::new(&body);
    if r.text()? != EPOCH_REF_DOMAIN {
        return Err(CryptoError::InvalidEncoding);
    }
    let channel_id = r.text()?;
    let epoch_id = r.text()?;
    let epoch_number = r.u64()?;
    let previous_epoch_id = r.opt_text()?;
    r.end()?;
    Ok(EpochRef {
        channel_id,
        epoch_id,
        epoch_number,
        previous_epoch_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Authority, Gate, Join};

    #[test]
    fn transcript_framing_is_byte_exact() {
        // domain "ab" -> [len=2 LE][a b], then u64(1) -> 8 bytes LE.
        let bytes = transcript("ab").u64(1).into_bytes();
        assert_eq!(bytes, [2, 0, 0, 0, 97, 98, 1, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn optional_absent_and_present_differ() {
        let absent = transcript("d").opt_text(None).into_bytes();
        let present = transcript("d").opt_text(Some("")).into_bytes();
        assert_eq!(absent, [1, 0, 0, 0, b'd', 0]);
        // present: tag 1, then an empty length-prefixed field (len 0).
        assert_eq!(present, [1, 0, 0, 0, b'd', 1, 0, 0, 0, 0]);
    }

    fn wrapped(member_byte: u8, kem: Option<Vec<u8>>) -> WrappedEpochKey {
        WrappedEpochKey {
            ephemeral_public: [member_byte; 65],
            iv: [member_byte; NONCE_LEN],
            encrypted_key: vec![member_byte; 48],
            kem_ciphertext: kem,
        }
    }

    #[test]
    fn wrapped_keys_digest_is_order_independent() {
        let a = wrapped(1, None);
        let b = wrapped(2, Some(vec![9u8; 1088]));
        let forward = wrapped_keys_digest(&[
            WrappedKeyDigestEntry {
                member_did: "did:plc:aaa",
                wrapped: &a,
            },
            WrappedKeyDigestEntry {
                member_did: "did:plc:bbb",
                wrapped: &b,
            },
        ]);
        let reversed = wrapped_keys_digest(&[
            WrappedKeyDigestEntry {
                member_did: "did:plc:bbb",
                wrapped: &b,
            },
            WrappedKeyDigestEntry {
                member_did: "did:plc:aaa",
                wrapped: &a,
            },
        ]);
        assert_eq!(forward, reversed);
    }

    #[test]
    fn wrapped_keys_digest_reflects_kem_presence() {
        let ecdh_only = wrapped(1, None);
        let hybrid = wrapped(1, Some(vec![7u8; 1088]));
        let d1 = wrapped_keys_digest(&[WrappedKeyDigestEntry {
            member_did: "did:plc:aaa",
            wrapped: &ecdh_only,
        }]);
        let d2 = wrapped_keys_digest(&[WrappedKeyDigestEntry {
            member_did: "did:plc:aaa",
            wrapped: &hybrid,
        }]);
        assert_ne!(d1, d2);
    }

    fn bundle<'a>(digest: &'a str, prev: Option<&'a str>) -> BundleHeader<'a> {
        BundleHeader {
            protocol_version: 4,
            channel_id: "chan",
            epoch_id: "ep2",
            epoch_number: 2,
            previous_epoch_id: prev,
            created_by: "did:plc:alice",
            created_at: 1_721_800_000_000,
            member_set_hash: "msh",
            wrapped_keys_digest: digest,
        }
    }

    #[test]
    fn bundle_sign_verify_roundtrip_and_tamper() {
        let signer = Ed25519KeyPair::from_seed(&[7u8; 32]);
        let header = bundle("wkd", Some("ep1"));
        let sig = sign_bundle(&signer, &header);
        assert!(verify_bundle(&signer.public_bytes(), &header, &sig).is_ok());

        // Any field change breaks the signature.
        let tampered = bundle("DIFFERENT", Some("ep1"));
        assert_eq!(
            verify_bundle(&signer.public_bytes(), &tampered, &sig).err(),
            Some(CryptoError::BadSignature)
        );
        // A different signer never verifies.
        let other = Ed25519KeyPair::from_seed(&[8u8; 32]);
        assert!(verify_bundle(&other.public_bytes(), &header, &sig).is_err());
    }

    #[test]
    fn bundle_previous_epoch_presence_changes_bytes() {
        let genesis = bundle_signing_transcript(&bundle("wkd", None));
        let chained = bundle_signing_transcript(&bundle("wkd", Some("ep1")));
        assert_ne!(genesis, chained);
    }

    fn fingerprints() -> Fingerprints {
        Fingerprints {
            ecdh: "ecdh-fp".into(),
            mlkem: "mlkem-fp".into(),
            signing: "signing-fp".into(),
            identity: "identity-fp".into(),
        }
    }

    fn identity<'a>(
        fp: &'a Fingerprints,
        rotation: Option<RotationHeader<'a>>,
    ) -> IdentityHeader<'a> {
        IdentityHeader {
            did: "did:plc:alice",
            handle: Some("alice.wisy.network"),
            version: 1,
            suite: "shadowcaster-hybrid-v1",
            ecdh_public: &[3u8; 65],
            mlkem_public: &[4u8; 1184],
            signing_public: &[5u8; 32],
            fingerprints: fp,
            created_at: "2026-07-24T00:00:00.000Z",
            rotated_at: rotation.as_ref().map(|_| "2026-07-24T01:00:00.000Z"),
            rotation,
            identity_seq: 1,
            device_keys: &[],
        }
    }

    #[test]
    fn identity_sign_verify_roundtrip_and_tamper() {
        let signer = Ed25519KeyPair::from_seed(&[11u8; 32]);
        let fp = fingerprints();
        let header = identity(&fp, None);
        let sig = sign_identity(&signer, &header);
        assert!(verify_identity(&signer.public_bytes(), &header, &sig).is_ok());

        // Changing a single fingerprint (as an attacker swapping keys would) breaks the signature.
        let mut swapped_fp = fingerprints();
        swapped_fp.ecdh = "attacker-key".into();
        let swapped = identity(&swapped_fp, None);
        assert_eq!(
            verify_identity(&signer.public_bytes(), &swapped, &sig).err(),
            Some(CryptoError::BadSignature)
        );
    }

    #[test]
    fn the_device_wrap_digest_covers_the_owner_as_well_as_the_key() {
        let wrapped = WrappedEpochKey {
            ephemeral_public: [3u8; 65],
            iv: [4u8; NONCE_LEN],
            encrypted_key: vec![5u8; 48],
            kem_ciphertext: Some(vec![6u8; 1088]),
        };
        let honest = DeviceRecipient {
            did: "did:plc:bob",
            key_id: "bob-laptop-key",
        };
        let base = device_wraps_digest(&[DeviceWrapDigestEntry {
            recipient: &honest,
            wrapped: &wrapped,
        }]);

        // ⚡ The key id is unchanged and the wrap bytes are unchanged, and the digest still moves:
        // relabelling whose device this is has to break the signature, because the coverage rule reads
        // exactly that field.
        let relabelled = DeviceRecipient {
            did: "did:plc:mallory",
            ..honest
        };
        assert_ne!(
            base,
            device_wraps_digest(&[DeviceWrapDigestEntry {
                recipient: &relabelled,
                wrapped: &wrapped,
            }])
        );
    }

    #[test]
    fn the_device_wrap_digest_is_order_independent() {
        let wrapped = WrappedEpochKey {
            ephemeral_public: [1u8; 65],
            iv: [2u8; NONCE_LEN],
            encrypted_key: vec![7u8; 48],
            kem_ciphertext: None,
        };
        let a = DeviceRecipient {
            did: "did:plc:bob",
            key_id: "aaa",
        };
        let b = DeviceRecipient {
            did: "did:plc:bob",
            key_id: "zzz",
        };
        let one = [
            DeviceWrapDigestEntry {
                recipient: &a,
                wrapped: &wrapped,
            },
            DeviceWrapDigestEntry {
                recipient: &b,
                wrapped: &wrapped,
            },
        ];
        let other = [
            DeviceWrapDigestEntry {
                recipient: &b,
                wrapped: &wrapped,
            },
            DeviceWrapDigestEntry {
                recipient: &a,
                wrapped: &wrapped,
            },
        ];
        assert_eq!(device_wraps_digest(&one), device_wraps_digest(&other));
    }

    #[test]
    fn an_omission_is_signed_and_cannot_be_denied_later() {
        // ⚡⚡ The whole reason `notWrapped` has a digest: the claim has to be under the signature, or
        // a minter can say afterwards that it never made one.
        let keys = ["bob-phone-key"];
        let snapshots = [DeviceSnapshot {
            did: "did:plc:bob",
            identity_cid: "bafy-bob",
            identity_seq: 7,
            key_ids: &keys,
        }];
        let covered = device_claims_digest(&snapshots, &[]);

        let missed = [NotWrapped {
            did: "did:plc:carol",
            identity_cid: "bafy-carol",
            identity_seq: 2,
        }];
        assert_ne!(covered, device_claims_digest(&snapshots, &missed));

        // And the same claim about a different record is a different claim.
        let elsewhere = [NotWrapped {
            identity_cid: "bafy-carol-older",
            ..missed[0]
        }];
        assert_ne!(
            device_claims_digest(&snapshots, &missed),
            device_claims_digest(&snapshots, &elsewhere)
        );
    }

    #[test]
    fn the_claims_digest_ignores_the_order_of_both_lists() {
        let bob_keys = ["zzz", "aaa"];
        let bob_keys_other = ["aaa", "zzz"];
        let one = [
            DeviceSnapshot {
                did: "did:plc:bob",
                identity_cid: "bafy-bob",
                identity_seq: 7,
                key_ids: &bob_keys,
            },
            DeviceSnapshot {
                did: "did:plc:alice",
                identity_cid: "bafy-alice",
                identity_seq: 3,
                key_ids: &[],
            },
        ];
        let other = [
            DeviceSnapshot {
                did: "did:plc:alice",
                identity_cid: "bafy-alice",
                identity_seq: 3,
                key_ids: &[],
            },
            DeviceSnapshot {
                did: "did:plc:bob",
                identity_cid: "bafy-bob",
                identity_seq: 7,
                key_ids: &bob_keys_other,
            },
        ];
        assert_eq!(
            device_claims_digest(&one, &[]),
            device_claims_digest(&other, &[])
        );
    }

    fn device_bundle(policy: &Policy) -> DeviceBundleHeader<'_> {
        DeviceBundleHeader {
            protocol_version: 5,
            channel_id: "chan",
            epoch_id: "chan_epoch_4",
            epoch_number: 4,
            previous_epoch_id: Some("chan_epoch_3"),
            created_by: "did:plc:alice",
            created_at: 1_721_800_000_000,
            member_set_hash: "member-hash",
            previous_member_set_hash: Some("member-hash-of-3"),
            previous_bundle_cid: Some("bafy-three"),
            epoch_key_commitment: "commit-to-the-root",
            policy,
            device_wraps_digest: "wrap-digest",
            device_claims_digest: "claim-digest",
        }
    }

    #[test]
    fn a_protocol_five_bundle_signs_both_digests_and_its_own_instant() {
        let signing = Ed25519KeyPair::from_seed(&[8u8; 32]);
        let policy = Policy::unrestricted();
        let header = device_bundle(&policy);
        let signature = sign_device_bundle(&signing, &header);
        assert!(verify_device_bundle(&signing.public_bytes(), &header, &signature).is_ok());

        // ⚠ The instant is signed because every liveness verdict is relative to it — moving it by one
        // millisecond has to invalidate the bundle, not silently re-date every device in it.
        let mut later = header;
        later.created_at += 1;
        assert!(verify_device_bundle(&signing.public_bytes(), &later, &signature).is_err());

        let mut denied = later;
        denied.created_at -= 1;
        denied.device_claims_digest = "no-claims-here";
        assert!(verify_device_bundle(&signing.public_bytes(), &denied, &signature).is_err());
    }

    #[test]
    fn everything_phase_three_added_to_the_bundle_is_under_the_signature() {
        let signing = Ed25519KeyPair::from_seed(&[8u8; 32]);
        let policy = Policy::unrestricted();
        let header = device_bundle(&policy);
        let signature = sign_device_bundle(&signing, &header);
        let public = signing.public_bytes();

        // Which predecessor it was built on, by member set and by record.
        let mut forked = device_bundle(&policy);
        forked.previous_member_set_hash = Some("member-hash-of-the-other-3");
        assert!(verify_device_bundle(&public, &forked, &signature).is_err());

        let mut elsewhere = device_bundle(&policy);
        elsewhere.previous_bundle_cid = Some("bafy-the-other-three");
        assert!(verify_device_bundle(&public, &elsewhere, &signature).is_err());

        // ⚡ And "states none" is a different statement from "states this one" — the transcript tags
        // an absent optional, so a genesis claim cannot be forged out of a non-genesis signature.
        let mut genesis_claim = device_bundle(&policy);
        genesis_claim.previous_bundle_cid = None;
        assert!(verify_device_bundle(&public, &genesis_claim, &signature).is_err());

        let mut relabelled_root = device_bundle(&policy);
        relabelled_root.epoch_key_commitment = "commit-to-a-different-root";
        assert!(verify_device_bundle(&public, &relabelled_root, &signature).is_err());
    }

    #[test]
    fn every_field_of_the_policy_is_signed() {
        // ⚡⚡ A policy that could be edited under the signature is a policy the record's host writes,
        // and D42's whole argument is that the chain is what makes a policy trustworthy.
        let signing = Ed25519KeyPair::from_seed(&[8u8; 32]);
        let public = signing.public_bytes();
        let base = Policy::unrestricted();
        let signature = sign_device_bundle(&signing, &device_bundle(&base));

        let mut versioned = base.clone();
        versioned.rules_version = 2;
        let mut closed = base.clone();
        closed.join = Join::Closed;
        let mut narrowed = base.clone();
        narrowed.may_mint = Authority::Operators;
        let mut narrowed_admit = base.clone();
        narrowed_admit.may_admit = Authority::Creator;
        // ⚠⚠ The governance field above all: an unsigned `mayChangePolicy` is an editable answer to
        // *who may edit this*, which would make every other field here signed in name only.
        let mut delegated = base.clone();
        delegated.may_change_policy = Authority::AnyMember;
        let mut opened = base.clone();
        opened.self_admit = true;
        let mut gated = base.clone();
        gated.gate = Some(Gate::EpochCode);
        let mut keyed = base.clone();
        keyed.gate = Some(Gate::Question {
            public_key: "a-gate-key".into(),
        });
        let mut other_key = base.clone();
        other_key.gate = Some(Gate::Question {
            public_key: "a-different-gate-key".into(),
        });

        for edited in [
            versioned,
            closed,
            narrowed,
            narrowed_admit,
            delegated,
            opened,
            gated,
            keyed.clone(),
            other_key,
        ] {
            assert!(
                verify_device_bundle(&public, &device_bundle(&edited), &signature).is_err(),
                "an edited policy verified against the original signature"
            );
        }

        // ⓘ And the two gate kinds are distinguishable from each other, not merely from "no gate":
        // a `question` gate whose key is stripped must not read as an `epoch-code` gate.
        let keyed_signature = sign_device_bundle(&signing, &device_bundle(&keyed));
        let mut stripped = base.clone();
        stripped.gate = Some(Gate::EpochCode);
        assert!(
            verify_device_bundle(&public, &device_bundle(&stripped), &keyed_signature).is_err()
        );
    }

    #[test]
    fn the_device_list_and_the_sequence_are_signed() {
        let signer = Ed25519KeyPair::from_seed(&[11u8; 32]);
        let fp = fingerprints();
        let listed = [
            DeviceListEntry {
                key_id: "key-b",
                revoked_at: None,
            },
            DeviceListEntry {
                key_id: "key-a",
                revoked_at: Some(7),
            },
        ];
        let mut header = identity(&fp, None);
        header.device_keys = &listed;
        header.identity_seq = 4;
        let sig = sign_identity(&signer, &header);
        assert!(verify_identity(&signer.public_bytes(), &header, &sig).is_ok());

        // Dropping a revoked device from the list is the attack the record signature exists to catch:
        // the package itself is untouched and its own signature still verifies.
        let kept = [DeviceListEntry {
            key_id: "key-b",
            revoked_at: None,
        }];
        let mut without = identity(&fp, None);
        without.device_keys = &kept;
        without.identity_seq = 4;
        assert!(verify_identity(&signer.public_bytes(), &without, &sig).is_err());

        // Un-revoking one is caught too, and so is winding the sequence back.
        let unrevoked = [
            DeviceListEntry {
                key_id: "key-b",
                revoked_at: None,
            },
            DeviceListEntry {
                key_id: "key-a",
                revoked_at: None,
            },
        ];
        let mut live_again = identity(&fp, None);
        live_again.device_keys = &unrevoked;
        live_again.identity_seq = 4;
        assert!(verify_identity(&signer.public_bytes(), &live_again, &sig).is_err());

        let mut wound_back = identity(&fp, None);
        wound_back.device_keys = &listed;
        wound_back.identity_seq = 3;
        assert!(verify_identity(&signer.public_bytes(), &wound_back, &sig).is_err());
    }

    #[test]
    fn the_device_list_signs_the_same_bytes_in_any_order() {
        let fp = fingerprints();
        let a = DeviceListEntry {
            key_id: "key-a",
            revoked_at: Some(7),
        };
        let b = DeviceListEntry {
            key_id: "key-b",
            revoked_at: None,
        };
        let one = [
            DeviceListEntry { ..a },
            DeviceListEntry {
                key_id: b.key_id,
                revoked_at: b.revoked_at,
            },
        ];
        let other = [
            DeviceListEntry {
                key_id: b.key_id,
                revoked_at: b.revoked_at,
            },
            DeviceListEntry { ..a },
        ];
        let mut first = identity(&fp, None);
        first.device_keys = &one;
        let mut second = identity(&fp, None);
        second.device_keys = &other;
        assert_eq!(
            identity_signing_transcript(&first),
            identity_signing_transcript(&second)
        );
    }

    #[test]
    fn identity_rotation_block_changes_the_signed_bytes() {
        let fp = fingerprints();
        let plain = identity_signing_transcript(&identity(&fp, None));
        let rotated = identity_signing_transcript(&identity(
            &fp,
            Some(RotationHeader {
                prev_identity_fp: "old-identity-fp",
                prev_signing_public_key: "old-signing-key",
                proof: "proof-sig",
            }),
        ));
        assert_ne!(plain, rotated);
    }

    #[test]
    fn rotation_proof_payload_is_byte_exact() {
        assert_eq!(
            rotation_proof_payload("did:plc:alice", "newfp", "2026-07-24T01:00:00.000Z"),
            b"sc|identity-rotation|v1|did:plc:alice|newfp|2026-07-24T01:00:00.000Z".to_vec()
        );
    }

    #[test]
    fn epoch_ref_roundtrip_and_wrong_key() {
        let key = [0x33u8; 32];
        let reference = EpochRef {
            channel_id: "chan".into(),
            epoch_id: "ep2".into(),
            epoch_number: 2,
            previous_epoch_id: Some("ep1".into()),
        };
        let env = encrypt_epoch_ref(&key, &reference);
        assert_eq!(decrypt_epoch_ref(&key, &env).unwrap(), reference);

        // A non-member (wrong epoch key) cannot recover it.
        let wrong = [0x44u8; 32];
        assert_eq!(
            decrypt_epoch_ref(&wrong, &env).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn epoch_ref_genesis_has_no_previous() {
        let key = [0x55u8; 32];
        let reference = EpochRef {
            channel_id: "chan".into(),
            epoch_id: "ep1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
        };
        let env = encrypt_epoch_ref(&key, &reference);
        let recovered = decrypt_epoch_ref(&key, &env).unwrap();
        assert_eq!(recovered.previous_epoch_id, None);
        assert_eq!(recovered, reference);
    }
}
