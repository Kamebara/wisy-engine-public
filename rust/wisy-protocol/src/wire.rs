//! The signed + encrypted wire contract: what a client produces, signs, and stores.
//!
//! This module owns the **byte-exact** parts of the protocol that must be reproduced identically by
//! every client (web, mobile, CLI, backend): the canonical bytes an Ed25519 signature covers, the
//! wrapped-keys digest that anchors those signatures, and the encrypted channel-reference blob.
//!
//! **Canonical encoding (v4).** Unlike the v3 reference client — which signs over `JSON.stringify`
//! output — v4 signs over a deterministic, length-prefixed byte transcript ([`crate::framing`], which
//! since protocol 5 also frames the parameterised HKDF labels). A serializer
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
//! ⓘ **No domain string is written in this file.** Every transcript head is a row in
//! [`crate::info`], reached through a named accessor exactly like an HKDF label — they are the same
//! class of thing (a constant two implementations must agree on byte for byte) and since protocol 5
//! both go through [`crate::framing`], so the only difference is which function consumes the bytes.

use crate::capability::{capability_signing_transcript, redemption_signing_transcript};
use crate::coverage::{DeviceRecipient, DeviceSnapshot, NotWrapped, NOT_WRAPPED_REASON};
use crate::epoch::WrappedEpochKey;
use crate::framing::{transcript, Reader, Writer};
use crate::identity::Fingerprints;
use crate::info::{
    admissions_domain, archive_body_domain, archive_entry_domain, branch_id_domain,
    device_claims_domain, device_key_domain, device_key_id_domain, device_renewal_domain,
    device_wraps_domain, enrollment_claim_domain, epoch_bundle_domain, epoch_ref_body_domain,
    epoch_ref_key_info, fork_vote_domain, fork_withdrawal_domain, identity_domain,
    identity_record_id_domain, identity_rotation_domain,
};
use crate::policy::{Policy, RULES_VERSION_ROTATING_GATE};
use crate::transition::Admission;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::hash::sha256_b64;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::random;
use wisy_crypto::sign::{verify, Ed25519KeyPair};
use zeroize::Zeroizing;

// ⓘ The domains this file writes are registry rows now, reached through named accessors exactly like
// the HKDF labels — see [`crate::info`] for why the two kinds live in one list.

// --- wrapped-keys digest ----------------------------------------------------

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

    let mut w = transcript(device_wraps_domain()).u64(sorted.len() as u64);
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

    let mut w = transcript(device_claims_domain()).u64(seen.len() as u64);
    for s in seen {
        let mut ids: Vec<&str> = s.key_ids.to_vec();
        ids.sort_unstable();
        w = w.text(s.did).text(s.identity_record_id).u64(s.identity_seq);
        w = w.u64(ids.len() as u64);
        for id in ids {
            w = w.text(id);
        }
    }
    w = w.u64(missed.len() as u64);
    for n in missed {
        w = w
            .text(n.did)
            .text(n.identity_record_id)
            .u64(n.identity_seq)
            .text(NOT_WRAPPED_REASON);
    }
    sha256_b64(&w.into_bytes())
}

/// Base64 SHA-256 over the admission exhibits an epoch carries, joiner-sorted.
///
/// ⚡⚡ **Each exhibit is digested as the exact bytes its own signature covers**, not as a re-listing of
/// its fields. A second enumeration of a capability's fields here would be a second place two
/// implementations can disagree about what the document is — and the one place they must not, because
/// this digest and that signature would then be talking about different records while both verifying.
///
/// ⚡ **The signatures are inside it.** Without them a minter could keep the documents and swap the
/// bytes that authorise them; with them the header commits to the whole proof.
///
/// ⓘ Sorted by joiner DID, which is unique across a bundle by rule — [`crate::transition`] refuses a
/// second exhibit for one newcomer rather than resolving it — so there is always a total order.
pub fn admissions_digest(admissions: &[Admission]) -> String {
    let mut sorted: Vec<&Admission> = admissions.iter().collect();
    sorted.sort_by(|a, b| a.capability.joiner_did.cmp(b.capability.joiner_did));

    let mut w = transcript(admissions_domain()).u64(sorted.len() as u64);
    for a in sorted {
        w = w
            .field(&capability_signing_transcript(&a.capability))
            .field(a.capability_signature)
            .field(&redemption_signing_transcript(&a.redemption))
            .field(a.redemption_signature);
    }
    sha256_b64(&w.into_bytes())
}

// --- signed epoch bundle ----------------------------------------------------

/// The signed header of a protocol-5 epoch bundle, whose recipients are device keys.
///
/// ⓘ The protocol-4 header stood beside this one while the pieces landed one at a time. It is gone with
/// the version flip: 4 signed a wrapped-keys digest v5 cannot produce, and v5 signs two digests 4 has
/// no notion of, so there was never a shape both could be read as — which is what *clean break* means
/// when it is written down rather than announced.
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
    /// [`branch_id`] of the predecessor bundle, or `None` for the genesis epoch.
    ///
    /// ⚡⚡ **It was the predecessor's content address until D64, and the engine could not check it.**
    /// Computing a record's CID is the host's and this crate has no IPLD, so *whether that address is
    /// really where the parent lives* was a claim the engine carried and adopted. A branch id is a
    /// claim it can settle: it recomputes the id of whatever record it is handed and compares, so the
    /// only thing that can satisfy this field is the parent's own signed bytes. ⇒ a host that serves
    /// the wrong record cannot substitute a branch; it can only fail to supply the one named.
    pub previous_branch_id: Option<&'a str>,
    /// Base64 commitment to this epoch's root key (see [`crate::epoch::epoch_key_commitment`]).
    pub epoch_key_commitment: &'a str,
    /// The channel's rules as this epoch states them (D42).
    pub policy: &'a Policy,
    /// Base64 SHA-256 of the device wrap list (see [`device_wraps_digest`]).
    pub device_wraps_digest: &'a str,
    /// Base64 SHA-256 of the minter's device claims (see [`device_claims_digest`]).
    pub device_claims_digest: &'a str,
    /// Base64 SHA-256 of the admission exhibits this epoch carries (see [`admissions_digest`]).
    ///
    /// ⚡⚡ **This is what turns a `join` mode from a rule the minter follows into one a reader
    /// enforces.** The exhibits rode beside the signature until now: a minter could strip the proof it
    /// was admitted under and the bundle still verified, so the door was checkable only by whoever
    /// happened to still be holding the documents. ⓘ Always present, and an epoch that admits nobody
    /// digests the **empty list** — *absent* and *none* must be different bytes, or stripping the field
    /// reads as an honest rotation.
    pub admissions_digest: &'a str,
    /// Which signing-authority rule this bundle is to be judged under
    /// ([`crate::delegation::rule_for`]), or `None` for the identity-only rule.
    ///
    /// ⚡⚡ **A device sets it and an account does not**, which is what makes the widening cost
    /// nothing to anybody who has not enrolled a second machine: a single-key session keeps emitting
    /// exactly the bytes it emitted before, and every reader already deployed keeps reading them.
    ///
    /// ⚠⚠ **Appended to the transcript only when present**, for the same reason as
    /// [`IdentityHeader::key_version`] — so the two forms are two lengths and never two readings of
    /// one length.
    pub authority_version: Option<u16>,
}

/// The canonical bytes an epoch-bundle signature covers, under protocol 5 or 6.
///
/// ⚠⚠ **The domain head still reads `v5`, and it must.** A domain separates a *purpose* from every
/// other purpose — it is not a version stamp — and the protocol version is written as the first field
/// after it, injectively, so 5 and 6 already cannot collide. Bumping the head to `v6` would change the
/// bytes under **every protocol-5 signature ever published**, which is the exact harm this whole
/// correction is about. ⓘ The two shapes differ only in [`policy_transcript`]'s tail.
///
/// ⓘ The policy is written **inline** rather than as a digest. The two digests above exist because
/// their lists are large and variable; a policy is six small fixed fields, so a digest would add an
/// indirection with nothing behind it — and one more place two implementations can hash differently.
pub fn device_bundle_signing_transcript(h: &DeviceBundleHeader) -> Vec<u8> {
    let w = transcript(epoch_bundle_domain())
        .u64(h.protocol_version as u64)
        .text(h.channel_id)
        .text(h.epoch_id)
        .u64(h.epoch_number)
        .opt_text(h.previous_epoch_id)
        .text(h.created_by)
        .u64(h.created_at)
        .text(h.member_set_hash)
        .opt_text(h.previous_member_set_hash)
        .opt_text(h.previous_branch_id)
        .text(h.epoch_key_commitment);
    let w = policy_transcript(w, h.policy, h.protocol_version)
        .text(h.device_wraps_digest)
        .text(h.device_claims_digest)
        .text(h.admissions_digest);
    w.declared_authority(h.authority_version).into_bytes()
}

/// The policy's fields, in the order D42 lists them.
///
/// ⚡ Each token comes from the type that owns it ([`Join::as_wire`], [`Authority::as_wire`],
/// [`crate::policy::GateKind::as_wire`]) rather than a literal here: a wire token written in two
/// places is a wire token two people can change one of.
///
/// ⚡⚡ **The gate's key is signed here, which is what makes a gate checkable at all** (D32.1a). It was
/// already covered — the old shape wrote a kind and an *optional* public key — and what changed is
/// that it is no longer optional and no longer an ECDH point: a verifier reads an **Ed25519 verify
/// key** off the predecessor's signed policy and checks a capability against it. ⓘ `selfAdmit` left
/// the transcript with the field; it was `invite` with the signature omitted.
///
/// ⚡⚡ **The rotating gate's three fields are written only at [`RULES_VERSION_ROTATING_GATE`] and
/// above, and that is the whole compatibility story** (D32.1j). Appending them unconditionally would
/// have changed the bytes under **every** signature already published, including protocol-4 records —
/// so the version that names the arithmetic also decides the shape, and it is the first field of this
/// transcript. ⓘ Not a downgrade surface: a policy cannot lower its own `rulesVersion`
/// ([`crate::transition::Refusal::RulesVersionWentBackwards`]), so the shorter shape is reachable only
/// by a channel that has always been on it.
fn policy_transcript(w: Writer, p: &Policy, protocol_version: u16) -> Writer {
    let w = w
        .u64(p.rules_version as u64)
        .text(p.join.as_wire())
        .opt_text(p.gate.as_ref().map(|g| g.kind.as_wire()))
        .opt_text(p.gate.as_ref().map(|g| g.verify_key.as_str()))
        .text(p.may_mint.as_wire())
        .text(p.may_admit.as_wire())
        .text(p.may_change_policy.as_wire());
    if p.rules_version < RULES_VERSION_ROTATING_GATE {
        return w;
    }
    let s = p.gate.as_ref().and_then(|g| g.secrets.as_ref());
    let w = w
        .opt_text(s.map(|s| s.sealed_seed.salt.as_str()))
        .opt_text(s.map(|s| s.sealed_seed.iv.as_str()))
        .opt_text(s.map(|s| s.sealed_seed.ciphertext.as_str()))
        .opt_text(s.map(|s| s.code.iv.as_str()))
        .opt_text(s.map(|s| s.code.ciphertext.as_str()))
        .u64(s.map_or(0, |s| s.not_after));
    // ⚡⚡ **The excluded set, and only from [`crate::PROTOCOL_VERSION_EXCLUSION`]** (Q32/D3.1). This
    // list is what a signature has to cover for a denial to be durable, so appending it changes the
    // bytes under every signature — which is why the gate is the **protocol** version and not the
    // rules version above it. ⛔ It was `rulesVersion` for one commit, and that left the outer version
    // reading 5 while the transcript had moved: the published verifier then reported a valid record as
    // `bad signature` instead of as a version it does not implement. ⓘ Written as a **count then its
    // elements**, because a list that ended where the transcript ended could be extended by whoever
    // hosts the record.
    if protocol_version < crate::PROTOCOL_VERSION_EXCLUSION {
        return w;
    }
    w.texts(&p.excluded)
}

/// Sign a protocol-5 epoch-bundle header with the provisioner's Ed25519 key.
pub fn sign_device_bundle(signing: &Ed25519KeyPair, header: &DeviceBundleHeader) -> [u8; 64] {
    signing.sign(&device_bundle_signing_transcript(header))
}

/// The branch id of an epoch bundle: a domain-separated hash of its own signed transcript.
///
/// ⚡⚡ **Derived, so a record's name is a fact about the record.** A chain keyed on a *storage* address
/// is keyed on a value chosen by whoever served the bytes — one signed bundle offered at two addresses
/// became two records nobody minted, a contested height with no minter behind it, and two of
/// everything downstream: two branch tags, two message chains, two rows against the evidence budget.
/// A branch id cannot be duplicated without duplicating what the signature is over, and any party can
/// recompute it from public bytes (D64).
///
/// ⚠⚠ **The claim is *unrelabelable*, not *unchooseable*.** A minter picks every field this transcript
/// is taken over and may re-mint until the digest pleases it; what nobody serving, indexing or
/// forwarding the record can do is give an **unchanged signed transcript** a second name. ⓘ The
/// grinding is harmless only because [`crate::fork::canonicalize`] breaks no tie on content — it
/// resolves by signature or stays contested — so a lowest-hash-wins rule anywhere downstream would
/// hand the grinder the thing it was grinding for.
///
/// ⓘ Two different signatures over one transcript collapse to one branch here, which is correct at
/// this layer: they say the same thing, and this layer never sees a signature. ⚠ The engine's
/// acceptance boundary is deliberately stricter — a record re-presented with different bytes under an
/// accepted name is refused rather than answered from the stored record, because *that document is
/// proven* is a report only the bytes actually verified may earn. What stays an argument in both
/// places is two *different* signed bundles at one height — including a founder's two genesis
/// bundles, which is a real equivocation and not an addressing one.
pub fn branch_id(h: &DeviceBundleHeader) -> String {
    derived_id(branch_id_domain(), &device_bundle_signing_transcript(h))
}

/// A record's derived name: a domain-separated hash of the transcript its author signed, written as a
/// **single length-prefixed field**.
///
/// ⚡⚡ **One construction, used three times** — [`device_key_id`], [`branch_id`],
/// [`identity_record_id`] — and it is stated here rather than repeated at each site. A second listing
/// of the record's fields would be a second place two implementations can disagree, and these bytes
/// already have exactly one canonical form.
///
/// ⓘ Public because it is what a fifth binding implements and what the reference oracle checks. It
/// cannot manufacture a name for something unsigned: the caller must already hold a transcript, and
/// producing one that anybody accepts means holding the key that signs it.
pub fn derived_id(domain: &str, signed_transcript: &[u8]) -> String {
    sha256_b64(&transcript(domain).field(signed_transcript).into_bytes())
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

// --- fork evidence: withdrawals and votes ------------------------------------

/// What a withdrawal or a vote is *about*: one height, on one parent, in one channel.
///
/// ⚠⚠ **The parent is in the transcript and the height alone is not enough.** Two rivals at height 5
/// each have children at height 6, and a withdrawal that named only *height 6* would apply to both
/// arguments at once — a signature harvested from one fork and replayed into the other.
pub struct ForkSlot<'a> {
    /// The channel's founder (D10's other half of the name).
    pub founded_by: &'a str,
    /// The channel id.
    pub channel_id: &'a str,
    /// The contested height.
    pub height: u64,
    /// The address of the record the rivals were built on. `None` only at genesis.
    pub parent: Option<&'a str>,
}

fn slot_transcript(head: &str, slot: &ForkSlot) -> Writer {
    transcript(head)
        .text(slot.founded_by)
        .text(slot.channel_id)
        .u64(slot.height)
        .opt_text(slot.parent)
}

/// The bytes a minter signs to disown whatever they minted at one slot.
///
/// ⚡⚡ **Targetless, since D63, and that is a statement about what a withdrawal *is*.** It named the
/// record its signer yielded to for as long as settlement existed to read that name; with settlement
/// gone the target had no reader that decided anything — `For(x)` and `Equivocated` killed exactly the
/// same records — while still being a preference the protocol ignores, carried inside a signature,
/// which every future implementer would have read as a rule.
///
/// ⚡ **And taking it out made the slot check stronger rather than weaker.** The engine used the target
/// as a *locator*, deriving the slot from the record it named; now the slot is signed directly and
/// checked as arithmetic on the parent, which depends on no third record a caller chose. ⓘ It also
/// means a minter can yield to end an argument they have only heard about, rather than having to fetch
/// the rival first.
///
/// ⚠⚠ **A withdrawal is irrevocable and there is no revocation transcript**, because a rule that can
/// be taken back is a rule a reader must ask *when* about — and *when* is exactly what no reader
/// agrees on. ⓘ It disowns the slot rather than a named record of the signer's, so a minter who
/// published two rivals cannot withdraw one and keep the other.
///
/// ⚠⚠ **The declared authority rides beside the slot rather than inside it**, and that is not a
/// style choice. A slot is a *position* two different members sign statements about, and it is
/// compared field for field; a version folded into it would make one signer's slot differ from
/// another's and turn a rule declaration into a disagreement about which argument they are in.
pub fn withdrawal_transcript(slot: &ForkSlot, authority_version: Option<u16>) -> Vec<u8> {
    slot_transcript(fork_withdrawal_domain(), slot)
        .declared_authority(authority_version)
        .into_bytes()
}

/// Sign a withdrawal with the withdrawing member's identity key.
pub fn sign_withdrawal(signing: &Ed25519KeyPair, slot: &ForkSlot) -> [u8; 64] {
    signing.sign(&withdrawal_transcript(slot, None))
}

/// Verify a withdrawal against the signing key of the member it names.
///
/// ⚠ Proves the bytes and the key. **Whether that key is the withdrawing DID's own** is the identity
/// anchor's answer, and whether that DID was authorised to mint at this slot is the parent record's —
/// a withdrawal by somebody who could not have minted here settles nothing and is not an error.
pub fn verify_withdrawal(
    signing_public: &[u8; 32],
    slot: &ForkSlot,
    authority_version: Option<u16>,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        signing_public,
        &withdrawal_transcript(slot, authority_version),
        signature,
    )
}

/// The bytes an authorised member signs to carry one rival at a contested height.
///
/// ⓘ Still targetful, and that is not an inconsistency with the withdrawal above: *which one to carry*
/// is the entire content of a vote, where *whom I prefer* was never the content of a renunciation.
pub fn fork_vote_transcript(
    slot: &ForkSlot,
    branch_id: &str,
    authority_version: Option<u16>,
) -> Vec<u8> {
    slot_transcript(fork_vote_domain(), slot)
        .text(branch_id)
        .declared_authority(authority_version)
        .into_bytes()
}

/// Sign a vote with the voting member's identity key.
pub fn sign_fork_vote(signing: &Ed25519KeyPair, slot: &ForkSlot, branch_id: &str) -> [u8; 64] {
    signing.sign(&fork_vote_transcript(slot, branch_id, None))
}

/// Verify a vote against the signing key of the member it names.
pub fn verify_fork_vote(
    signing_public: &[u8; 32],
    slot: &ForkSlot,
    branch_id: &str,
    authority_version: Option<u16>,
    signature: &[u8; 64],
) -> Result<()> {
    verify(
        signing_public,
        &fork_vote_transcript(slot, branch_id, authority_version),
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
    /// Raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    ///
    /// ⚡ Published although nothing wraps to it: since D46 an epoch key reaches a **device**, and this
    /// key only ever seals its owner's state to itself. What the record still owes is a *commitment* —
    /// the self-index and the acceptance checkpoint are sealed to a key restored from the DNA, and
    /// publishing its public half is how a restore can be shown to have produced the same key.
    pub ecdh_public: &'a [u8; 65],
    /// Raw Ed25519 signing public key (32 bytes).
    pub signing_public: &'a [u8; 32],
    /// The three fingerprints (recomputed by a verifier from the keys above).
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
    /// Which version of the account key this account's private state is sealed under
    /// ([`crate::keyring`]), or `None` on an account that has never published a keyring.
    ///
    /// ⚡⚡ **Four bytes here, and the keyring's kilobytes elsewhere, because they answer different
    /// questions.** The wraps are material only this account's own devices fetch; *which version is
    /// current* is an ordering claim, and an ordering claim carried on an unsigned record is a claim
    /// whoever stores the bytes gets to make. ⇒ it rides on the one structure that is signed, CAS-
    /// swapped and already monotonic in [`Self::identity_seq`], and a keyring below it is refused
    /// ([`crate::keyring::check_currentness`]).
    ///
    /// ⚠⚠ **Absent writes nothing at all into the transcript**, rather than a present-flag. A record
    /// from an account with no keyring therefore signs byte-for-byte what it signed before this field
    /// existed, so nothing already published has to be re-signed and no reader has to be told to
    /// expect two shapes. ⓘ The two forms cannot collide: the device count is length-prefixed ahead of
    /// them, so a header with the field is strictly longer than the same header without it and never
    /// equal to a header with a different device list.
    pub key_version: Option<u32>,
    /// Which signing-authority rule this record is to be judged under, or `None` for the
    /// identity-only rule.
    ///
    /// ⛔⛔ **An identity record is never device-signed**, so this is not about *who signed it* — it
    /// is about whether the reader implements the rest of the rule the record is written under.
    /// [`Self::key_version`] is the concrete case: a reader that has never heard of an account key
    /// version would otherwise meet a longer transcript, fail the signature and report a **forgery**
    /// about an honest record. ⇒ carrying the number turns that into *I do not implement this*, which
    /// is true, and which a person can be told.
    ///
    /// ⚠ Required present whenever `key_version` is — see [`verify_identity_record_shape`].
    pub authority_version: Option<u16>,
}

/// Whether an identity record declares the rule that its own contents were written under.
///
/// ⚡ A predicate beside [`crate::delegation::may_act`], and the sentence a person is shown belongs
/// to the caller — this crate has no error type that carries one, and inventing a second place to
/// phrase a refusal is how two clients end up telling somebody two different things.
///
/// ⛔ Today there is exactly one such content: [`IdentityHeader::key_version`]. A record carrying it
/// without declaring the rule is a record that will fail its signature on every reader old enough
/// not to know the field, and be reported as a **forgery** rather than as an unimplemented rule.
pub fn identity_record_declares_its_contents(h: &IdentityHeader) -> bool {
    h.key_version.is_none() || h.authority_version.is_some()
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
    let mut w = transcript(identity_domain())
        .text(h.did)
        .opt_text(h.handle)
        .u64(h.version as u64)
        .text(h.suite)
        .field(h.ecdh_public)
        .field(h.signing_public)
        .text(&h.fingerprints.ecdh)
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
    // ⚠⚠ Appended only when it is there — see [`IdentityHeader::key_version`]. This is the one place
    // in the protocol where an absent field costs no byte, and it is deliberate rather than an
    // oversight: it is what lets an account that has never had a keyring keep signing the bytes it
    // always signed.
    if let Some(version) = h.key_version {
        w = w.flag(true).u64(version as u64);
    }
    w.declared_authority(h.authority_version).into_bytes()
}

/// The record id of an identity record: a domain-separated hash of its own signed transcript.
///
/// ⚡⚡ **The mirror of [`branch_id`], and it fixes the opposite symptom from the same cause.** The
/// equal-sequence rule compared the record's *storage address*, so one signed record served at two
/// addresses read as **an equivocation its author never committed** — where the bundle path read one
/// signed record at two addresses as **two records**. One over-refused, one over-accepted, both
/// because the value being compared was chosen by whoever served the bytes.
///
/// ⓘ What must still refuse, and does: two genuinely different signed records at one `identity_seq`
/// have two record ids, which is a contradiction by their own author.
pub fn identity_record_id(h: &IdentityHeader) -> String {
    derived_id(identity_record_id_domain(), &identity_signing_transcript(h))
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

/// The bytes the rotation proof signs: the PREVIOUS key attesting that it is succeeded by a new one.
///
/// ⚠⚠ **`prev_identity_fp` is in here, and leaving it out was a hole.** The proof used to say *some
/// key vouches for this successor*, with the predecessor's own identity named only in the successor's
/// own signature — which the successor may rewrite at will. A holder of one genuine proof could
/// therefore re-publish it claiming to continue anybody. The old key now states **which identity is
/// being succeeded**, so the claim and the attestation are one signature or neither.
///
/// ⓘ This is still not the whole of a succession check: nothing in a single record ties
/// `prev_identity_fp` to the key that signed the proof. That takes the previous record too — see
/// `verify_identity_successor` in the engine.
///
/// ⚠ **The second `|`-joined string protocol 5 retires**, and it went for the same reason as the
/// identity fingerprint's: it was kept because *the inputs contain no `|`* — a rule held by being
/// remembered rather than by construction, on every implementation, forever.
pub fn rotation_proof_payload(
    did: &str,
    prev_identity_fp: &str,
    new_identity_fp: &str,
    rotated_at: &str,
) -> Vec<u8> {
    transcript(identity_rotation_domain())
        .text(did)
        .text(prev_identity_fp)
        .text(new_identity_fp)
        .text(rotated_at)
        .into_bytes()
}

// --- signed device key package (protocol 5, D33/D37) ------------------------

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
    /// Raw Ed25519 signing public key of this device (32 bytes).
    ///
    /// ⚡⚡ **The key that makes a message attributable to a device rather than to the channel.** Every
    /// member holds the epoch root and the message chain is derived from the root alone, so without
    /// this any member could seal at another member's coordinate and have it open and be credited to
    /// them (Q24). ⓘ It is in the signed transcript and therefore in the key id, which is what binds a
    /// verify key to the recipient a wrap is addressed to: one id, one device, one signing key.
    pub signing_public: &'a [u8; 32],
    /// Start of the validity window (milliseconds since the Unix epoch).
    pub not_before: u64,
    /// End of the validity window (milliseconds since the Unix epoch).
    pub not_after: u64,
    /// When the package was minted (milliseconds since the Unix epoch).
    pub created_at: u64,
}

/// The canonical bytes a device key package's signature covers.
pub fn device_key_signing_transcript(h: &DeviceKeyHeader) -> Vec<u8> {
    transcript(device_key_domain())
        .text(h.did)
        .text(h.device_id)
        .field(h.ecdh_public)
        .field(h.mlkem_public)
        .field(h.signing_public)
        .u64(h.not_before)
        .u64(h.not_after)
        .u64(h.created_at)
        .into_bytes()
}

/// The canonical bytes a device-key **renewal** is signed over, by both keys.
///
/// ⚡⚡ **The package's own transcript plus the predecessor it succeeds, under a different head.** The
/// same fields, so a renewed key's id is derived exactly as every other key id is and every path
/// downstream stays one path; the extra field, so a signature made about one succession can never be
/// replayed as a signature about another; the different head, so a renewal can never be presented as
/// a package and vice versa even where the two happened to share every field.
///
/// ⛔ `predecessor_key_id` is a key id and therefore a hash of the predecessor's whole signed
/// contents — naming it binds the body, so a renewal cannot be re-pointed at a different key that
/// merely calls itself the same thing.
pub fn device_renewal_transcript(h: &DeviceKeyHeader, predecessor_key_id: &str) -> Vec<u8> {
    transcript(device_renewal_domain())
        .text(h.did)
        .text(h.device_id)
        .text(predecessor_key_id)
        .field(h.ecdh_public)
        .field(h.mlkem_public)
        .field(h.signing_public)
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
    derived_id(device_key_id_domain(), &device_key_signing_transcript(h))
}

/// Sign a device key package with the **identity's** Ed25519 key.
///
/// ⚡ The device key itself never signs anything — it is an agreement key. This is what the identity
/// key is for under D33: it authorises devices and verifies history, and it no longer opens history.
pub fn sign_device_key(identity_signing: &Ed25519KeyPair, header: &DeviceKeyHeader) -> [u8; 64] {
    identity_signing.sign(&device_key_signing_transcript(header))
}

// --- the enrollment claim's transcript (protocol 5, D69) --------------------

/// What a proposing device signs when it asks an authorised one to endorse it.
///
/// ⚡⚡ **Every value the endorsement will act on is in here, and that is the point of the signature.**
/// A claim is carried by hand between two screens, so each field is one an attacker in the middle
/// would otherwise be free to edit: swap `ecdh_public` and the identity is sealed to their key; swap
/// `did` and an endorsement made for one account is presented as one for another; move `not_after` and
/// a claim never expires. Signed as one transcript, none of them can move without the signature
/// failing — and the private half that signs it never leaves the proposing device.
///
/// ⓘ The claim's own `nonce` is here rather than derived, because it is the value that makes an
/// endorsement single-use: see [`crate::info::enrollment_wrap_info`].
pub struct EnrollmentClaimHeader<'a> {
    /// The account this device is asking to join.
    pub did: &'a str,
    /// The stable per-device identifier the eventual package will carry.
    pub device_id: &'a str,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    pub ecdh_public: &'a [u8; 65],
    /// Raw ML-KEM-768 public key bytes.
    pub mlkem_public: &'a [u8],
    /// Raw Ed25519 signing public key of the proposing device (32 bytes).
    pub signing_public: &'a [u8; 32],
    /// The claim's own random bytes, Base64.
    pub nonce: &'a str,
    /// When the claim was made (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// When it stops being answerable (milliseconds since the Unix epoch).
    pub not_after: u64,
}

/// The canonical bytes an enrollment claim's signature covers.
pub fn enrollment_claim_transcript(h: &EnrollmentClaimHeader) -> Vec<u8> {
    transcript(enrollment_claim_domain())
        .text(h.did)
        .text(h.device_id)
        .field(h.ecdh_public)
        .field(h.mlkem_public)
        .field(h.signing_public)
        .text(h.nonce)
        .u64(h.created_at)
        .u64(h.not_after)
        .into_bytes()
}

/// Verify an enrollment claim against the signing public key it carries.
///
/// ⓘ There is no `sign_enrollment_claim` beside this. The signer is a
/// [`crate::device::DeviceKeyPair`], which exposes the *operation* and never the key — so the signing
/// happens in [`crate::enrollment::propose`] over this transcript, and the one thing that would
/// require a second exit from that type is deliberately absent.
pub fn verify_enrollment_claim(header: &EnrollmentClaimHeader, signature: &[u8; 64]) -> Result<()> {
    verify(
        header.signing_public,
        &enrollment_claim_transcript(header),
        signature,
    )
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
        transcript(archive_body_domain())
            .text(&epoch.founded_by)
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
    if r.text()? != archive_body_domain() {
        return Err(CryptoError::InvalidEncoding);
    }
    let founded_by = r.text()?;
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
            founded_by,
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
    transcript(archive_entry_domain())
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
    /// The DID that minted the channel's genesis.
    ///
    /// ⚠ Here because this blob is what turns an opaque record back into a channel, and a channel is
    /// the pair ([`crate::channel`]). Naming only the rkey would hand a reader an answer they have to
    /// complete from context — which is where the wrong channel gets named.
    pub founded_by: String,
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
    let sub = hkdf_sha256(epoch_key, &[], &epoch_ref_key_info(), 32);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(sub.as_slice());
    key
}

/// Encrypt the channel reference under the epoch key → opaque blob for the public record.
pub fn encrypt_epoch_ref(epoch_key: &[u8; 32], r: &EpochRef) -> Result<EpochRefEnvelope> {
    let key = epoch_ref_key(epoch_key);
    let body = transcript(epoch_ref_body_domain())
        .text(&r.founded_by)
        .text(&r.channel_id)
        .text(&r.epoch_id)
        .u64(r.epoch_number)
        .opt_text(r.previous_epoch_id.as_deref())
        .into_bytes();
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&key, &iv, &body, &[]);
    Ok(EpochRefEnvelope { iv, ciphertext })
}

/// Recover the channel reference (members-only: needs the epoch key). [`CryptoError::Decryption`] on a
/// wrong key, [`CryptoError::InvalidEncoding`] on a malformed body.
pub fn decrypt_epoch_ref(epoch_key: &[u8; 32], env: &EpochRefEnvelope) -> Result<EpochRef> {
    let key = epoch_ref_key(epoch_key);
    let body = aead::open(&key, &env.iv, &env.ciphertext, &[])?;
    let mut r = Reader::new(&body);
    if r.text()? != epoch_ref_body_domain() {
        return Err(CryptoError::InvalidEncoding);
    }
    let founded_by = r.text()?;
    let channel_id = r.text()?;
    let epoch_id = r.text()?;
    let epoch_number = r.u64()?;
    let previous_epoch_id = r.opt_text()?;
    r.end()?;
    Ok(EpochRef {
        founded_by,
        channel_id,
        epoch_id,
        epoch_number,
        previous_epoch_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{AdmitCapability, AdmitMode, Redemption};
    use crate::passphrase::PassphraseEnvelope;
    use crate::policy::{
        Authority, Gate, GateKind, GateSecrets, Join, SealedCode, RULES_VERSION_FLOOR,
    };

    fn wrapped(member_byte: u8, kem: Option<Vec<u8>>) -> WrappedEpochKey {
        WrappedEpochKey {
            ephemeral_public: [member_byte; 65],
            iv: [member_byte; NONCE_LEN],
            encrypted_key: vec![member_byte; 48],
            kem_ciphertext: kem,
        }
    }

    #[test]
    fn the_device_wrap_digest_reflects_kem_presence() {
        // ⓘ A device wrap is always hybrid, so this is not about a legitimate choice any more — it is
        // about the digest noticing when the post-quantum half is taken away.
        let recipient = DeviceRecipient {
            did: "did:plc:aaa",
            key_id: "aaa-key",
        };
        let stripped = wrapped(1, None);
        let whole = wrapped(1, Some(vec![7u8; 1088]));
        assert_ne!(
            device_wraps_digest(&[DeviceWrapDigestEntry {
                recipient: &recipient,
                wrapped: &stripped,
            }]),
            device_wraps_digest(&[DeviceWrapDigestEntry {
                recipient: &recipient,
                wrapped: &whole,
            }])
        );
    }

    fn fingerprints() -> Fingerprints {
        Fingerprints {
            ecdh: "ecdh-fp".into(),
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
            version: 2,
            suite: "wisy-identity-v2",
            ecdh_public: &[3u8; 65],
            signing_public: &[5u8; 32],
            fingerprints: fp,
            created_at: "2026-07-24T00:00:00.000Z",
            rotated_at: rotation.as_ref().map(|_| "2026-07-24T01:00:00.000Z"),
            rotation,
            identity_seq: 1,
            device_keys: &[],
            key_version: None,
            authority_version: None,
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
            identity_record_id: "bafy-bob",
            identity_seq: 7,
            key_ids: &keys,
        }];
        let covered = device_claims_digest(&snapshots, &[]);

        let missed = [NotWrapped {
            did: "did:plc:carol",
            identity_record_id: "bafy-carol",
            identity_seq: 2,
        }];
        assert_ne!(covered, device_claims_digest(&snapshots, &missed));

        // And the same claim about a different record is a different claim.
        let elsewhere = [NotWrapped {
            identity_record_id: "bafy-carol-older",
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
                identity_record_id: "bafy-bob",
                identity_seq: 7,
                key_ids: &bob_keys,
            },
            DeviceSnapshot {
                did: "did:plc:alice",
                identity_record_id: "bafy-alice",
                identity_seq: 3,
                key_ids: &[],
            },
        ];
        let other = [
            DeviceSnapshot {
                did: "did:plc:alice",
                identity_record_id: "bafy-alice",
                identity_seq: 3,
                key_ids: &[],
            },
            DeviceSnapshot {
                did: "did:plc:bob",
                identity_record_id: "bafy-bob",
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
            previous_branch_id: Some("bafy-three"),
            epoch_key_commitment: "commit-to-the-root",
            policy,
            device_wraps_digest: "wrap-digest",
            device_claims_digest: "claim-digest",
            admissions_digest: "admissions-digest",
            authority_version: None,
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
        elsewhere.previous_branch_id = Some("bafy-the-other-three");
        assert!(verify_device_bundle(&public, &elsewhere, &signature).is_err());

        // ⚡ And "states none" is a different statement from "states this one" — the transcript tags
        // an absent optional, so a genesis claim cannot be forged out of a non-genesis signature.
        let mut genesis_claim = device_bundle(&policy);
        genesis_claim.previous_branch_id = None;
        assert!(verify_device_bundle(&public, &genesis_claim, &signature).is_err());

        let mut relabelled_root = device_bundle(&policy);
        relabelled_root.epoch_key_commitment = "commit-to-a-different-root";
        assert!(verify_device_bundle(&public, &relabelled_root, &signature).is_err());

        // ⛔ **And the exhibits.** Without this line the `join` rule reads documents the signature
        // never covered, so a minter strips the proof it was admitted under and the bundle still
        // verifies — the door checkable only by whoever happens to still hold the papers.
        let mut stripped = device_bundle(&policy);
        stripped.admissions_digest = "the-digest-of-no-proofs-at-all";
        assert!(verify_device_bundle(&public, &stripped, &signature).is_err());
    }

    /// A capability and its redemption, with signatures these tests read as bytes rather than verify.
    fn exhibit<'a>(
        joiner: &'a str,
        capability_signature: &'a [u8; 64],
        redemption_signature: &'a [u8; 64],
    ) -> Admission<'a> {
        Admission {
            capability: AdmitCapability {
                v: 1,
                founded_by: "did:plc:alice",
                channel_id: "chan",
                joiner_did: joiner,
                mode: AdmitMode::Invite,
                issuer: "did:plc:bbb",
                issuer_signing_fp: "fp-of-bobs-signing-key",
                rules_version: 1,
                not_before: 0,
                not_after: u64::MAX,
                authority_version: None,
            },
            capability_signature,
            redemption: Redemption {
                v: 1,
                founded_by: "did:plc:alice",
                channel_id: "chan",
                joiner_did: joiner,
                capability_id: "cap-id",
                previous_branch_id: "branch-of-the-predecessor",
                epoch_number: 2,
                next_member_set_hash: "hash-of-2",
                authority_version: None,
            },
            redemption_signature,
        }
    }

    #[test]
    fn the_admissions_digest_covers_the_documents_their_signatures_and_the_set() {
        let (a, b, c, d) = ([1u8; 64], [2u8; 64], [3u8; 64], [4u8; 64]);
        let base = admissions_digest(&[exhibit("did:plc:zzz", &a, &b)]);

        // ⚡ **None is not absent.** An epoch that admits nobody still digests a list, so stripping the
        // exhibits cannot be made to look like an honest rotation.
        assert_ne!(base, admissions_digest(&[]));

        // ⛔ The signatures are inside it: keeping both documents and swapping the bytes that
        // authorise them must not produce the same digest.
        assert_ne!(base, admissions_digest(&[exhibit("did:plc:zzz", &c, &b)]));
        assert_ne!(base, admissions_digest(&[exhibit("did:plc:zzz", &a, &c)]));

        // ⓘ And it is a digest over the **set**: adding a second newcomer changes it.
        let two = [
            exhibit("did:plc:zzz", &a, &b),
            exhibit("did:plc:yyy", &c, &d),
        ];
        assert_ne!(base, admissions_digest(&two));

        // ⚡ Order is the joiner's, not the caller's — two clients holding the same set agree.
        let flipped = [
            exhibit("did:plc:yyy", &c, &d),
            exhibit("did:plc:zzz", &a, &b),
        ];
        assert_eq!(admissions_digest(&two), admissions_digest(&flipped));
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
        let mut gated = base.clone();
        gated.gate = Some(Gate {
            kind: GateKind::EpochCode,
            verify_key: "a-gate-key".into(),
            secrets: None,
        });
        let mut keyed = base.clone();
        keyed.gate = Some(Gate {
            kind: GateKind::Question,
            verify_key: "a-gate-key".into(),
            secrets: None,
        });
        // ⚡⚡ **The rotation case, and it is what makes a gate revocable at all** (D32.1a). A gate's
        // verify key is what every capability is checked against, so a policy carrying a different one
        // must be different bytes — otherwise rotating a gate would be an act the chain cannot see and
        // whoever held the old seed would keep admitting people for ever.
        let mut other_key = base.clone();
        other_key.gate = Some(Gate {
            kind: GateKind::Question,
            verify_key: "a-different-gate-key".into(),
            secrets: None,
        });

        for edited in [
            versioned,
            closed,
            narrowed,
            narrowed_admit,
            delegated,
            gated.clone(),
            keyed.clone(),
            other_key,
        ] {
            assert!(
                verify_device_bundle(&public, &device_bundle(&edited), &signature).is_err(),
                "an edited policy verified against the original signature"
            );
        }

        // ⓘ And the two gate kinds are distinguishable from each other, not merely from "no gate":
        // one verify key under two kinds is two policies. ⚠ The kind is advisory to a verifier — it
        // says how long the secret was meant to live — and it is signed anyway, because *advisory*
        // describes what this engine does with it and not what a client shows a person.
        let keyed_signature = sign_device_bundle(&signing, &device_bundle(&keyed));
        assert!(verify_device_bundle(&public, &device_bundle(&gated), &keyed_signature).is_err());
    }

    #[test]
    fn every_field_of_a_rotating_gate_is_signed_and_only_above_its_version() {
        // ⛔⛔ **The compatibility half, and it is the whole reason these fields are conditional.**
        // Appending them unconditionally would have moved the bytes under every signature already
        // published — so the shape is decided by `rulesVersion`, which is the transcript's first field.
        let signing = Ed25519KeyPair::from_seed(&[8u8; 32]);
        let public = signing.public_bytes();

        let secrets = |not_after: u64| GateSecrets {
            sealed_seed: PassphraseEnvelope {
                salt: "c2FsdA==".into(),
                iv: "aXY=".into(),
                ciphertext: "c2VlZA==".into(),
            },
            code: SealedCode {
                iv: "aXY=".into(),
                ciphertext: "Y29kZQ==".into(),
            },
            not_after,
        };
        let with = |version: u16, s: Option<GateSecrets>| Policy {
            rules_version: version,
            gate: Some(Gate {
                kind: GateKind::EpochCode,
                verify_key: "a-gate-key".into(),
                secrets: s,
            }),
            ..Policy::unrestricted()
        };

        // ⓘ At version 1 the fields are outside the transcript, so a policy carrying them signs the
        // same bytes as one that does not. That is not a hole: `rotates_its_gate` is false there and
        // nothing reads them — what would be a hole is the *reverse*, and it is asserted below.
        let old = with(RULES_VERSION_FLOOR, None);
        let old_signature = sign_device_bundle(&signing, &device_bundle(&old));
        assert!(verify_device_bundle(
            &public,
            &device_bundle(&with(RULES_VERSION_FLOOR, Some(secrets(9)))),
            &old_signature,
        )
        .is_ok());

        // ⚡⚡ At the rotating version every one of them is under the signature — the seed a joiner
        // opens, the code the members read, and the window nobody may widen.
        let base = with(RULES_VERSION_ROTATING_GATE, Some(secrets(9)));
        let signature = sign_device_bundle(&signing, &device_bundle(&base));
        let mut later = base.clone();
        later
            .gate
            .as_mut()
            .unwrap()
            .secrets
            .as_mut()
            .unwrap()
            .not_after = 10;
        let mut other_seed = base.clone();
        other_seed
            .gate
            .as_mut()
            .unwrap()
            .secrets
            .as_mut()
            .unwrap()
            .sealed_seed
            .ciphertext = "b3RoZXI=".into();
        let mut other_code = base.clone();
        other_code
            .gate
            .as_mut()
            .unwrap()
            .secrets
            .as_mut()
            .unwrap()
            .code
            .ciphertext = "b3RoZXI=".into();
        for edited in [
            later,
            other_seed,
            other_code,
            with(RULES_VERSION_ROTATING_GATE, None),
        ] {
            assert!(
                verify_device_bundle(&public, &device_bundle(&edited), &signature).is_err(),
                "an edited rotating gate verified against the original signature"
            );
        }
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
        let f = |s: &str| {
            let mut out = (s.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(s.as_bytes());
            out
        };
        assert_eq!(
            rotation_proof_payload(
                "did:plc:alice",
                "oldfp",
                "newfp",
                "2026-07-24T01:00:00.000Z"
            ),
            [
                f(identity_rotation_domain()),
                f("did:plc:alice"),
                f("oldfp"),
                f("newfp"),
                f("2026-07-24T01:00:00.000Z"),
            ]
            .concat()
        );
    }

    #[test]
    fn the_proof_names_the_identity_being_succeeded() {
        // ⚠⚠ What the fourth field bought. The old payload was `{did, newFp, rotatedAt}` — identical
        // bytes whichever predecessor the successor later claimed, so one genuine proof could be
        // re-published as a succession from anybody.
        assert_ne!(
            rotation_proof_payload("did:plc:alice", "old-a", "newfp", "t"),
            rotation_proof_payload("did:plc:alice", "old-b", "newfp", "t")
        );
    }

    #[test]
    fn a_rotation_proof_boundary_can_no_longer_be_moved() {
        // ⚠⚠ The reason the pipe-joined form went. Under `sc|identity-rotation|v1|did|fp|at` these two
        // signed identical bytes: a proof attesting to one fingerprint would have verified as a proof
        // attesting to another. ⓘ Nothing here refuses a `|`; the two are simply different bytes.
        assert_ne!(
            rotation_proof_payload("did:plc:alice", "old", "new|fp", "t"),
            rotation_proof_payload("did:plc:alice", "old", "new", "fp|t")
        );
    }

    #[test]
    fn epoch_ref_roundtrip_and_wrong_key() {
        let key = [0x33u8; 32];
        let reference = EpochRef {
            founded_by: "did:plc:alice".into(),
            channel_id: "chan".into(),
            epoch_id: "ep2".into(),
            epoch_number: 2,
            previous_epoch_id: Some("ep1".into()),
        };
        let env = encrypt_epoch_ref(&key, &reference).unwrap();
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
            founded_by: "did:plc:alice".into(),
            channel_id: "chan".into(),
            epoch_id: "ep1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
        };
        let env = encrypt_epoch_ref(&key, &reference).unwrap();
        let recovered = decrypt_epoch_ref(&key, &env).unwrap();
        assert_eq!(recovered.previous_epoch_id, None);
        assert_eq!(recovered, reference);
    }
}
