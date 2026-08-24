//! Every domain-separating string in the protocol, and the registry that is the only place they exist.
//!
//! Every derived key in the protocol is bound to a distinct context so that a key produced for one
//! purpose can never be replayed for another (a member wrap can't become a gate wrap, a channel tag
//! can't help derive a content key, and so on). These bytes are **on the wire** — they must be
//! byte-for-byte identical on the producing and consuming side, and across web, mobile, and CLI.
//!
//! ⚡⚡ **The registry is not a table beside the labels; it is where the labels are.** Manifest item 10
//! asks for *label · purpose · inputs · introduced-in, as a table a fifth binding could be written
//! from* — and a table written beside the functions is a second list of the same things, which is the
//! argument D42 makes against a separate policy record, one level down. So [`LABELS`] holds the
//! literal text and every accessor renders **from its row**: a label cannot exist without a registry
//! row, because the row is the label.
//!
//! ## How a label is rendered
//!
//! - A label with **no inputs** is its [`Label::head`], verbatim. There is nothing to frame, and
//!   re-framing nine live strings would change nine keys to say something already unambiguous.
//! - A label **with** inputs is a canonical [`crate::framing`] transcript: `text(head)` then one
//!   field per segment, typed by its [`InputSpec`].
//!
//! ⚡⚡ **The separator rule is gone, and not because it was wrong.** Until protocol 5 a parameterised
//! label was `head|seg|seg`, with a check refusing a `|` inside a segment — one input impersonating
//! two. That check worked *by being remembered*: every render performed it, and every label added
//! later had to keep performing it. Length-prefixing makes the collision **unrepresentable**: `("a|b",
//! "c")` and `("a", "b|c")` are different bytes because each field carries its own length. ⇒ the rule
//! is retired rather than centralised, a segment may now contain any UTF-8 at all, and four accessors
//! stop being fallible. ⓘ The same construction retired the rule about one head being another head
//! plus a segment: `text(head)` is self-delimiting, so **distinct heads now imply distinct bytes**.
//!
//! ⚠⚠ **Arity did not become impossible and stays a hard `assert`.** A wrong segment count is not a
//! hostile input; it is a caller that does not match the row, which is a build-time fault — and one
//! that fails *quietly*, because too few segments produce a shorter, perfectly well-formed transcript,
//! i.e. on one of five implementations a key nobody else derives. It is asserted at the render, tested
//! over the whole registry, and pinned per label by a known-answer test.
//!
//! ⚡⚡ **The brand rename happened here, in one move, with the KAT re-pin.** Every head reads
//! `wisy|v5|` — the `shadowcaster|v1|`, `|v2|`, `|v3|`, `|v4|` and `shadowcaster-signing-seed-v1`
//! spellings are gone, and with them the last case where a row carried protocol-5 *inputs* under a
//! head that said `v1`. The registry is what made that a diff in one column instead of a search across
//! six files. ⚠ It is the **protocol** token that moved, and it moved alone: an NSID is a published
//! record *name* and never enters a label or a transcript. ⓘ The record names later made the same move
//! — `ge.shadowcaster.*` to `network.wisy.*`, then to `network.wisy.alpha.*` (see
//! [`crate::identity::CRYPTO_IDENTITY_TYPE`]) — and **neither touched a single byte in this file**,
//! which is the check worth keeping: if a rename of an address had been able to move a derivation, the
//! address would have been in the label.
//!
//! ## `introduced_in`, and the one row-set it does not license dropping
//!
//! Every row reads `5`, because protocol 5 moved every byte shape. The column is not decoration: it
//! says when a shape arrived, and a shape that arrived is a shape somebody's stored bytes were written
//! under. ⚠⚠ For most of the protocol that is survivable — a live chain is refused across a version
//! break on purpose, since one chain read under two sets of rules is two answers to one question.
//! **The History Vault is the exception, and it is permanent**: `archive-entry` and `archive-body`
//! name bytes that are opened by one account, yield one root, and are compared with nothing, so
//! refusing them by version would refuse the only thing the archive exists to return. Their decoder is
//! never dropped — see [`crate::archive::READABLE_ARCHIVE_VERSIONS`].
//!
//! ## Two kinds of string, one list
//!
//! A row is HKDF `info` or the head of a canonical transcript — [`Label::feeds`] says which, because it
//! is the one thing a fifth binding cannot read off the string itself. They live in one list because
//! the property that matters spans both: ⚠⚠ **a head belongs to exactly one purpose.** The same text
//! used as a fixed HKDF label and as a transcript head produces *different* bytes (one is written
//! verbatim, the other length-prefixed), so nothing would have collided — and two purposes sharing a
//! name is still a mistake waiting for the day one of them changes how it is written. It happened
//! once already: `epoch-ref` named both the sub-key that seals a public epoch record's channel
//! reference and the transcript of the record itself, and the two are now `epoch-ref-key` and
//! `epoch-ref-body`.

use crate::channel::ChannelIdentity;
use crate::framing::transcript;
use wisy_crypto::error::{CryptoError, Result};

/// What one segment of a label carries. This is the part of the registry a fifth binding is written
/// from: the name alone does not say whether `epochNumber` is a decimal string or eight bytes, or
/// whether `previousBranchId` may be absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Free-form text — a DID, an rkey, a channel id, a Base64 hash. Framed as `len ‖ utf8`.
    Text,
    /// A number. Framed as 8 bytes little-endian, so no implementation's decimal formatting can differ.
    U64,
    /// Text that may be absent. Framed as a tag byte then the value — so **absent and empty are
    /// different statements**, which is the whole reason the kind exists (see [`EpochKeyCommitCtx`]).
    OptionalText,
}

/// One named, typed segment of a label.
#[derive(Clone, Copy, Debug)]
pub struct InputSpec {
    /// The segment's name, as the registry publishes it.
    pub name: &'static str,
    /// What it carries, and therefore how it is framed.
    pub kind: Kind,
}

const fn text(name: &'static str) -> InputSpec {
    InputSpec {
        name,
        kind: Kind::Text,
    }
}
const fn num(name: &'static str) -> InputSpec {
    InputSpec {
        name,
        kind: Kind::U64,
    }
}
const fn opt_text(name: &'static str) -> InputSpec {
    InputSpec {
        name,
        kind: Kind::OptionalText,
    }
}
/// One interpolated segment's value, at a call site.
///
/// ⓘ Crate-private, like [`Label::render`]: the registry publishes *what the labels are*, and the
/// accessors below are how they are derived. See [`Label::render`] for why the two are separated.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Seg<'a> {
    /// A [`Kind::Text`] value.
    Text(&'a str),
    /// A [`Kind::U64`] value.
    Num(u64),
    /// A [`Kind::OptionalText`] value.
    OptText(Option<&'a str>),
}

/// What consumes a row's bytes.
///
/// ⚡ The one property of a registry row that cannot be read off the string. Two rows with the same
/// text would not collide — a fixed HKDF label is written verbatim and a transcript head is written
/// length-prefixed — but they would be one name for two purposes, which is a mistake waiting for the
/// day either changes how it is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feeds {
    /// HKDF `info`. Rendered by [`Label::render`] through the accessors below.
    Hkdf,
    /// The head of a canonical [`crate::framing`] transcript whose fields are written at the call
    /// site — a signature's input, or a hash's. `inputs` is empty on these rows: the fields are lists
    /// and nested counts rather than a flat sequence, so `purpose` names the function that writes them.
    Transcript,
}

/// One row of the registry: what the string is, what reads it, what it is for, and what goes into it.
#[derive(Clone, Copy, Debug)]
pub struct Label {
    /// Stable name, for looking the row up and for naming its known-answer test.
    pub name: &'static str,
    /// The literal head — the whole label when `inputs` is empty, otherwise the first framed field.
    pub head: &'static str,
    /// Whether these bytes are HKDF `info` or a transcript head.
    pub feeds: Feeds,
    /// One line on what the derived key, signature or digest is for.
    pub purpose: &'static str,
    /// The interpolated segments, in order, named and typed. Empty for a fixed label, and for every
    /// [`Feeds::Transcript`] row.
    pub inputs: &'static [InputSpec],
    /// The protocol version this row's byte shape was introduced in.
    pub introduced_in: u16,
    /// The protocol version that stopped deriving anything under this head, if one has.
    ///
    /// ⚡⚡ **A retired row stays in the list, because the registry is a reservation and not an
    /// inventory.** Deleting the row would free the name, and a later version reusing it for different
    /// bytes is exactly the collision domain separation exists to prevent — the name would be new to
    /// this build and old to a stored record. ⓘ So the head keeps its pin and loses its accessor: there
    /// is no way to derive under it, and no way for anything else to be called it either.
    pub retired_in: Option<u16>,
}

impl Label {
    /// Render this label with `segs`.
    ///
    /// ⚠⚠ **Panics** if the segments do not match [`Label::inputs`] in count or in kind. Both are
    /// statements about the *caller*, not about a person's input: nothing a peer or a server can send
    /// reaches this function, so a mismatch is a build-time fault and returning a `Result` would only
    /// give it somewhere to be ignored.
    ///
    /// ⚡ **Crate-private for exactly that reason, and the two halves of this module divide there.**
    /// *A build-time fault* is only true of callers this crate compiles; a `pub fn` that panics hands
    /// an outside caller a runtime abort on an argument it was never in a position to check, and then
    /// the sentence above is false. ⇒ [`LABELS`] and its rows stay public — they are the published
    /// spec a fifth binding is written from — and **rendering is this crate's**, reached through the
    /// named accessors below.
    pub(crate) fn render(&self, segs: &[Seg]) -> Vec<u8> {
        assert_eq!(
            segs.len(),
            self.inputs.len(),
            "label {}: takes {} segments, given {}",
            self.name,
            self.inputs.len(),
            segs.len()
        );
        if self.inputs.is_empty() {
            return self.head.as_bytes().to_vec();
        }
        let mut w = transcript(self.head);
        for (seg, spec) in segs.iter().zip(self.inputs) {
            w = match (seg, spec.kind) {
                (Seg::Text(v), Kind::Text) => w.text(v),
                (Seg::Num(n), Kind::U64) => w.u64(*n),
                (Seg::OptText(v), Kind::OptionalText) => w.opt_text(*v),
                _ => panic!(
                    "label {}: {} is {:?}, given {seg:?}",
                    self.name, spec.name, spec.kind
                ),
            };
        }
        w.into_bytes()
    }
}

/// Every domain-separating string in the protocol, in one list.
///
/// ⚠⚠ **A string added anywhere else is one no binding can be written from and no KAT covers.** The
/// accessors below are the public surface; this is the source they render from.
pub const LABELS: &[Label] = &[
    Label {
        name: "epoch-wrap-v5",
        head: "wisy|v5|epoch-wrap",
        feeds: Feeds::Hkdf,
        purpose: "epoch-key wrap addressed to a device key",
        inputs: &[
            text("epochKeyCommitment"),
            text("epochId"),
            text("keyId"),
            text("createdBy"),
        ],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "epoch-key-commit",
        head: "wisy|v5|epoch-key-commit",
        feeds: Feeds::Hkdf,
        purpose: "published commitment to an epoch root, bound to the place it belongs to",
        inputs: &[
            text("foundedBy"),
            text("channelId"),
            num("epochNumber"),
            opt_text("previousBranchId"),
            text("memberSetHash"),
        ],
        introduced_in: 5,
        retired_in: None,
    },
    // ⛔⛔ **Retired in 5, and kept for the reason a reservation is kept.** This head derived the
    // wrapping key for an epoch key addressed to a channel's gate — the v4 arrangement where passing a
    // gate handed over a key, and so handed over the history. [[D32.1a]] reversed it: a gate authorises
    // entry and holds no key of the channel's. ⓘ The row keeps its pin and has no accessor: nothing can
    // derive under it, and nothing else can be called it either.
    Label {
        name: "gate-wrap",
        head: "wisy|v5|gate-wrap",
        feeds: Feeds::Hkdf,
        purpose: "RETIRED in 5: an epoch-key wrap addressed to a channel's gate, which a gate no longer receives",
        inputs: &[text("foundedBy"), text("channelId"), text("epochId")],
        introduced_in: 5,
        retired_in: Some(5),
    },
    // ⚡⚡ **What lets a member read the next code without the creator being awake** (D32.1j). The code
    // that opens the gate of epoch N+1 is sealed under N+1's own root, so exactly the people that root
    // was wrapped for can pass it on — and a rival branch at the same height, having drawn a different
    // root, produces a code that does not open rather than one that merely is not shown.
    Label {
        name: "gate-code",
        head: "wisy|v5|gate-code",
        feeds: Feeds::Hkdf,
        purpose: "the epoch's own gate code, sealed for the members that epoch was wrapped for",
        inputs: &[text("epochKeyCommitment"), text("createdBy")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "channel-tag",
        head: "wisy|v5|channel-tag",
        feeds: Feeds::Hkdf,
        purpose: "per-epoch opaque channel pseudonym, keyed on the epoch key (members only)",
        inputs: &[text("foundedBy"), text("channelId")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "branch-tag",
        head: "wisy|v5|branch-tag",
        feeds: Feeds::Hkdf,
        purpose: "per-branch opaque pseudonym a message is filed and selected under (members only)",
        inputs: &[text("foundedBy"), text("channelId"), text("branchId")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "channel-ref",
        head: "wisy|v5|channel-ref",
        feeds: Feeds::Hkdf,
        purpose: "per-channel opaque reference, derivable by anyone who knows the channel",
        inputs: &[text("foundedBy"), text("channelId")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "invitee-ref",
        head: "wisy|v5|invitee-ref",
        feeds: Feeds::Hkdf,
        purpose: "opaque per-(channel, invitee) reference keeping the invitation graph closed",
        inputs: &[text("foundedBy"), text("channelId")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "channel-name",
        head: "wisy|v5|channel-name",
        feeds: Feeds::Hkdf,
        purpose: "key that seals a channel's display fields, derived from the channel id",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "self-index",
        head: "wisy|v5|self-index",
        feeds: Feeds::Hkdf,
        purpose: "identity-derived key that seals a member's own channel index",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "epoch-ref-key",
        head: "wisy|v5|epoch-ref-key",
        feeds: Feeds::Hkdf,
        purpose: "epoch-key subkey that seals the channel reference on a public epoch record",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "identity-signing-seed",
        head: "wisy|v5|identity-signing-seed",
        feeds: Feeds::Hkdf,
        purpose: "identity Ed25519 signing seed, from the DNA's identitySeed",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "identity-ecdh-scalar",
        head: "wisy|v5|identity-ecdh-scalar",
        feeds: Feeds::Hkdf,
        purpose: "P-256 self-seal half of the identity, with the same rejection counter",
        inputs: &[num("counter")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-mlkem-seed",
        head: "wisy|v5|device-mlkem-seed",
        feeds: Feeds::Hkdf,
        purpose: "ML-KEM half of a device key, from that device's stored seed",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-ecdh-scalar",
        head: "wisy|v5|device-ecdh-scalar",
        feeds: Feeds::Hkdf,
        purpose:
            "P-256 half of a device key; the counter makes a rejected draw's retry deterministic",
        inputs: &[num("counter")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-signing-seed",
        head: "wisy|v5|device-signing-seed",
        feeds: Feeds::Hkdf,
        purpose: "Ed25519 signing half of a device key, from that device's stored seed",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡⚡ **The one wrap in the protocol whose plaintext is the identity seed**, and the reason it has
    // a label of its own rather than borrowing the epoch's: an epoch wrap and this one are the same
    // hybrid construction over the same kind of recipient, so without domain separation a ciphertext
    // written for one could be presented as the other. ⓘ The nonce is in the info, so a grant is bound
    // to the single claim that asked for it — replaying an endorsement against a second proposal
    // derives a different key and opens nothing.
    Label {
        name: "enrollment-wrap",
        head: "wisy|v5|enrollment-wrap",
        feeds: Feeds::Hkdf,
        purpose: "the account key an authorised device seals to a proposing device, bound to its claim",
        inputs: &[
            text("did"),
            text("keyId"),
            text("nonce"),
            text("identityFp"),
        ],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡⚡ **The three rows that make an account's own private state reachable by a device without
    // being reachable by the DNA.** A key *derived* from the identity scalar is a key that can never
    // rotate — which is why the self-index key could not simply be handed to a device: withdrawing it
    // again would have been impossible. The account key is **drawn**, carries a version, and is
    // re-drawn whenever a device is revoked, so `account-key-wrap` is the one place a scoped secret
    // reaches a device and `version` is what a revoke moves.
    Label {
        name: "account-key-wrap",
        head: "wisy|v5|account-key-wrap",
        feeds: Feeds::Hkdf,
        purpose: "hybrid wrap carrying one version of the account key to one device key",
        inputs: &[text("did"), text("keyId"), num("version")],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚠ Keyed on the identity scalar rather than on a device, because this is the copy a **restore**
    // opens: an account whose devices are all gone is still an account, and the DNA has to reach its
    // own index. ⓘ That is not a device secret and does not weaken the withdrawal above — the DNA
    // holder is the account, not one of its machines.
    Label {
        name: "account-key-owner",
        head: "wisy|v5|account-key-owner",
        feeds: Feeds::Hkdf,
        purpose: "the account key sealed to the identity's own scalar, so a DNA restore recovers it",
        inputs: &[text("did"), num("version")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "account-index",
        head: "wisy|v5|account-index",
        feeds: Feeds::Hkdf,
        purpose: "the self-index content key, derived from one version of the account key",
        inputs: &[num("version")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "account-checkpoint",
        head: "wisy|v5|account-checkpoint",
        feeds: Feeds::Hkdf,
        purpose: "a channel's acceptance state, sealed under one version of the account key",
        inputs: &[num("version")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "account-authority",
        head: "wisy|v5|account-authority",
        feeds: Feeds::Hkdf,
        purpose: "a proved Space authority floor, sealed under one version of the account key",
        inputs: &[num("version")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "vault-mlkem-seed",
        head: "wisy|v5|vault-mlkem-seed",
        feeds: Feeds::Hkdf,
        purpose: "ML-KEM half of the archival key, from the DNA's vaultSeed",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "vault-ecdh-scalar",
        head: "wisy|v5|vault-ecdh-scalar",
        feeds: Feeds::Hkdf,
        purpose: "P-256 half of the archival key, with the same rejection counter",
        inputs: &[num("counter")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "archive-ref-key",
        head: "wisy|v5|archive-ref-key",
        feeds: Feeds::Hkdf,
        purpose:
            "the archive's pointer sub-key: enough to write and find an entry, never to read one",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "archive-ref",
        head: "wisy|v5|archive-ref",
        feeds: Feeds::Hkdf,
        purpose: "one channel's opaque archive reference — the rkey prefix deletion lists by",
        inputs: &[text("foundedBy"), text("channelId")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "archive-wrap",
        head: "wisy|v5|archive-wrap",
        feeds: Feeds::Hkdf,
        purpose: "the wrap sealing one archived epoch to the vault key",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "acceptance-checkpoint",
        head: "wisy|v5|acceptance-checkpoint",
        feeds: Feeds::Hkdf,
        purpose: "identity-derived key that seals a channel's acceptance state across a restart",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-authority-checkpoint",
        head: "wisy|v5|space-authority-checkpoint",
        feeds: Feeds::Hkdf,
        purpose: "identity-derived key that seals what a reader has proved about a space's founding \
                  authority, so a later read cannot un-prove it (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "msg-chain",
        head: "wisy|v5|msg-chain",
        feeds: Feeds::Hkdf,
        purpose: "chainKey[0] of one (branch, sender, key) message ratchet, from the epoch root",
        inputs: &[text("branchId"), text("senderDid"), text("keyId")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "msg-key",
        head: "wisy|v5|msg-key",
        feeds: Feeds::Hkdf,
        purpose: "chainKey[i] -> the AES-256-GCM key for that position",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "msg-next",
        head: "wisy|v5|msg-next",
        feeds: Feeds::Hkdf,
        purpose: "chainKey[i] -> chainKey[i+1]",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // --- transcripts: signatures, digests, and one AAD ----------------------
    Label {
        name: "epoch-bundle",
        head: "wisy|v5|epoch-bundle",
        feeds: Feeds::Transcript,
        purpose: "the bytes an epoch bundle's signature covers (crate::wire::bundle_transcript)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-wraps",
        head: "wisy|v5|device-wraps",
        feeds: Feeds::Transcript,
        purpose: "digest over the key-id-sorted device wrap list (crate::wire::device_wraps_digest)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-claims",
        head: "wisy|v5|device-claims",
        feeds: Feeds::Transcript,
        purpose:
            "digest over what a minter says it read about every member's devices, and whom it could \
             not address (crate::wire::device_claims_digest)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "fork-withdrawal",
        head: "wisy|v5|fork-withdrawal",
        feeds: Feeds::Transcript,
        purpose: "a minter disowning what they minted at one height on one parent, and yielding to \
                  one record (crate::wire::withdrawal_transcript)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "fork-vote",
        head: "wisy|v5|fork-vote",
        feeds: Feeds::Transcript,
        purpose: "one authorised member carrying one rival at a contested height \
                  (crate::wire::fork_vote_transcript)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "member-set",
        head: "wisy|v5|member-set",
        feeds: Feeds::Transcript,
        purpose: "the canonical member-set snapshot that is hashed (crate::member_set)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "identity",
        head: "wisy|v5|identity",
        feeds: Feeds::Transcript,
        purpose: "the bytes an identity record's signature covers (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "identity-rotation",
        head: "wisy|v5|identity-rotation",
        feeds: Feeds::Transcript,
        purpose: "the previous key's attestation to a successor identity fingerprint (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "identity-fingerprint",
        head: "wisy|v5|identity-fingerprint",
        feeds: Feeds::Transcript,
        purpose: "the hashed source of the identity fingerprint and the Shadow Seal (crate::identity)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-key",
        head: "wisy|v5|device-key",
        feeds: Feeds::Transcript,
        purpose: "the bytes a device key package's own signature covers (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡⚡ The same fields as `device-key` under a second head, and the head is the whole separation:
    // a renewal names a predecessor and is signed by two device keys, where a package names nobody
    // and is signed by the identity. Two documents that can share every field must never share a
    // head, or one signature serves as the other. See [`crate::renewal`].
    Label {
        name: "device-renewal",
        head: "wisy|v5|device-renewal",
        feeds: Feeds::Transcript,
        purpose: "the bytes a device key's succession is signed over, by both keys (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "device-key-id",
        head: "wisy|v5|device-key-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a key id from a package's own signed contents (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡ Signed by the **proposing** device's own signing key, which is the whole of what this
    // transcript proves: whoever wrote the claim holds the private half of the signing key in it. ⓘ
    // The other two halves cannot be proved this way at all — an agreement key and a KEM key sign
    // nothing — so possession of those is settled where it can be, at the far end, by the grant
    // failing to open. See [`crate::enrollment`].
    Label {
        name: "enrollment-claim",
        head: "wisy|v5|enrollment-claim",
        feeds: Feeds::Transcript,
        purpose: "the bytes a device's enrollment claim signs over (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "branch-id",
        head: "wisy|v5|branch-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a branch id from an epoch bundle's own signed transcript (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "identity-record-id",
        head: "wisy|v5|identity-record-id",
        feeds: Feeds::Transcript,
        purpose:
            "derivation of a record id from an identity record's own signed transcript (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "admit-cap",
        head: "wisy|v5|admit-cap",
        feeds: Feeds::Transcript,
        purpose: "an admission capability: who may enter one channel, through which door, issued by \
                  whom, inside which window (crate::capability)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "admissions",
        head: "wisy|v5|admissions",
        feeds: Feeds::Transcript,
        purpose: "digest over every admission exhibit an epoch carries, signatures included \
                  (crate::wire::admissions_digest)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "capability-id",
        head: "wisy|v5|capability-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a capability id from the capability's own signed transcript \
                  (crate::capability)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "admit-redeem",
        head: "wisy|v5|admit-redeem",
        feeds: Feeds::Transcript,
        purpose: "a joiner spending one capability at exactly one transition (crate::capability)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "epoch-ref-body",
        head: "wisy|v5|epoch-ref-body",
        feeds: Feeds::Transcript,
        purpose: "the plaintext sealed as a public epoch record's channel reference (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "archive-entry",
        head: "wisy|v5|archive-entry",
        feeds: Feeds::Transcript,
        purpose: "the bytes an archive entry's identity signature covers (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "archive-body",
        head: "wisy|v5|archive-body",
        feeds: Feeds::Transcript,
        purpose: "the sealed body of an archive entry, which names the epoch it is (crate::wire)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "msg-aad",
        head: "wisy|v5|msg-aad",
        feeds: Feeds::Transcript,
        purpose: "the wire coordinates AES-GCM binds to a sealed message (crate::message)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "msg-sig",
        head: "wisy|v5|msg-sig",
        feeds: Feeds::Transcript,
        purpose: "the whole sealed message its sending device's Ed25519 signature covers \
                  (crate::message)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡⚡ **The three rows a quote adds, and why a quote is not a message.** A reply lives on the
    // chain's current tip, where a newcomer can read it; the fragment of the old message it quotes has
    // to stay under the epoch that old message was written in, or quoting is a way of republishing
    // history to people the forward secrecy rule had excluded. So a snippet is sealed under the
    // *parent's* branch — and it deliberately does not travel on that branch's ratchet: a ratchet
    // position is a place in a conversation, and writing one into an epoch the chain has left is the
    // one thing [`crate::message`]'s send rule refuses. ⇒ a snippet draws a salt, derives its own key
    // from the historical root, and spends nothing.
    Label {
        name: "quote-key",
        head: "wisy|v5|quote-key",
        feeds: Feeds::Hkdf,
        purpose: "the one-off key sealing a quoted fragment under the epoch it was written in \
                  (crate::quote)",
        inputs: &[text("branchId"), text("salt")],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "quote-aad",
        head: "wisy|v5|quote-aad",
        feeds: Feeds::Transcript,
        purpose: "the parent coordinate and author AES-GCM binds to a quoted fragment (crate::quote)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "quote-sig",
        head: "wisy|v5|quote-sig",
        feeds: Feeds::Transcript,
        purpose: "the whole sealed quote its author's device signature covers (crate::quote)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡⚡ **The four rows a Space adds, and why a place needs any at all.** A Space carries no key and
    // admits nobody, so nothing here derives a secret — all four are transcripts. What they buy is the
    // one property a place made of other people's repositories has to have: **its name is computed
    // from what its founder signed, so every copy of that signature recomputes the same name.** A
    // Space whose identity were an address, a row or a live founder would stop existing when the
    // address moved, the row was dropped or the founder left.
    Label {
        name: "space-genesis",
        head: "wisy|v5|space-genesis",
        feeds: Feeds::Transcript,
        purpose: "the immutable bytes a Space's founding signature covers (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-id",
        head: "wisy|v5|space-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a Space's durable id from its own signed genesis transcript \
                  (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-profile",
        head: "wisy|v5|space-profile",
        feeds: Feeds::Transcript,
        purpose: "the bytes a Space's mutable display record signs — name, description, logo \
                  (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-profile-id",
        head: "wisy|v5|space-profile-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a Space display record's own name, which is what breaks a tie \
                  between two revisions without consulting arrival order (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-policy",
        head: "wisy|v5|space-policy",
        feeds: Feeds::Transcript,
        purpose: "the bytes a Space's authority record signs — which keys may speak for it \
                  (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-policy-id",
        head: "wisy|v5|space-policy-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a Space authority record's own name — what the next policy names \
                  as its parent, so the chain is a chain (crate::space)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-founder",
        head: "wisy|v5|space-founder",
        feeds: Feeds::Transcript,
        purpose: "the bytes a Space founder-authority transition signs — the founder retiring their \
                  own key in favour of a named successor (crate::founding)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⛔⛔ **The successor's own head, and the reason a transition needs two signatures at all.** The
    // predecessor's signature says *I hand this on*; a rival differing only in `atProfile`, `atPolicy`
    // or `rotatedAt` says the same thing about a different position, and the retired key can mint
    // those all day. This head is signed by the key being handed **to**, over the whole of what the
    // predecessor signed — so a position nobody accepted is not a transition. ⚠ A separate head rather
    // than the same one: two roles signing identical bytes is a signature that can be replayed into
    // the other role.
    Label {
        name: "space-founder-accept",
        head: "wisy|v5|space-founder-accept",
        feeds: Feeds::Transcript,
        purpose: "the successor key's acceptance of the exact transition its predecessor signed — the \
                  effect, not merely the successor (crate::founding)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    Label {
        name: "space-founder-id",
        head: "wisy|v5|space-founder-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a founder transition's own name — what the next transition names as \
                  its predecessor, and what settles two rivals (crate::founding)",
        inputs: &[],
        introduced_in: 5,
        retired_in: None,
    },
    // ⚡⚡ **The five rows below keep the `wisy|v5|` namespace token although they were introduced at
    // 6, and that is the Q32.4 finding applied rather than contradicted.** A domain head separates a
    // **purpose** from every other purpose; it is not a version stamp. Two spellings of the namespace
    // would say the opposite — that the token tracks the protocol — and the next reader would have to
    // decide which of the two an unfamiliar head belongs to. ⇒ the version fact lives in
    // `introduced_in`, which is the field defined to carry it.
    Label {
        name: "authz-claim",
        head: "wisy|v5|authz-claim",
        feeds: Feeds::Transcript,
        purpose: "a signed statement by one party about another, inside a scope and a window — the \
                  product-neutral shape a Role, a Label and an Entitlement are all made of \
                  (crate::authz::Claim)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-claim-id",
        head: "wisy|v5|authz-claim-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a claim's own name from its signed transcript — what a supersession \
                  and a withdrawal name (crate::authz::claim_id)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-grant",
        head: "wisy|v5|authz-grant",
        feeds: Feeds::Transcript,
        purpose: "a scoped permission and the delegation link above it — separate from authz-claim \
                  because *you may* and *this is so of you* must not be replayable as each other \
                  (crate::authz::Grant)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-grant-id",
        head: "wisy|v5|authz-grant-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a grant's own name — what the delegation beneath it names as its \
                  parent (crate::authz::grant_id)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-revoke",
        head: "wisy|v5|authz-revoke",
        feeds: Feeds::Transcript,
        purpose: "withdrawal of one previously signed claim or grant by its derived id — one head for \
                  both families, because it is one act (crate::authz::Revocation)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-policy",
        head: "wisy|v5|authz-policy",
        feeds: Feeds::Transcript,
        purpose: "a policy expression bound to its issuer, the resource path it governs and the \
                  revision it replaces — the envelope that makes a bare predicate stop being a \
                  suggestion the caller chose (crate::authz::PolicyStatement)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-policy-id",
        head: "wisy|v5|authz-policy-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a policy statement's own name — what a collection head commits to, so \
                  that a rotation checkpoint can carry one policy forward and not another \
                  (crate::authz::policy_id)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-head",
        head: "wisy|v5|authz-head",
        feeds: Feeds::Transcript,
        purpose: "one account's signed statement of what a collection of its own currently contains: \
                  a monotonic revision, the previous head it continues, a commitment over the live \
                  set and its count (crate::authz::CollectionHead)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-head-id",
        head: "wisy|v5|authz-head-id",
        feeds: Feeds::Transcript,
        purpose: "derivation of a collection head's own name — what the next head names as its \
                  predecessor and what a rotation checkpoint commits to (crate::authz::head_id)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-live-set",
        head: "wisy|v5|authz-live-set",
        feeds: Feeds::Transcript,
        purpose: "commitment over the canonical live set of a collection — sorted, de-duplicated and \
                  counted, so that two readers holding the same members compute one root \
                  (crate::authz::live_set_commitment)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-succession",
        head: "wisy|v5|authz-succession",
        feeds: Feeds::Transcript,
        purpose: "the retiring half of a rotation checkpoint: the account, the position being left, \
                  the position being taken, and every collection head the retiring key hands forward \
                  (crate::authz::SuccessionCheckpoint)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "authz-succession-accept",
        head: "wisy|v5|authz-succession-accept",
        feeds: Feeds::Transcript,
        purpose: "the successor's half of a rotation checkpoint, over the whole of the retiring \
                  half — the signature a retired key cannot author afterwards \
                  (crate::authz::accept_succession)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    // ⚡⚡ **The four rows below are the sealed-envelope family, and they keep the `wisy|v5|`
    // namespace token for the reason the eleven `authz-*` rows above it do**: a domain head separates
    // a purpose, and the version fact lives in `introduced_in`.
    //
    // ⛔⛔ **Nothing here may ever be derivable from a Channel epoch's material, and nothing there
    // from this.** An epoch root and a content key are both 32 drawn bytes and would be
    // interchangeable if a label were shared — so the separation is not tidiness, it is the whole of
    // *a channel key cannot open a social object and a social key cannot open a channel*.
    Label {
        name: "social-envelope",
        head: "wisy|v5|social-envelope",
        feeds: Feeds::Transcript,
        // ⛔⛔ **These bytes moved behind the key on Q40's ruling, and the head is the same head.** It
        // was the *public* metadata of a sealed object; it is now the **private header**, sealed
        // under the content key and authenticated against `social-routing`. Nothing published ever
        // derived under it in the old arrangement, so the row keeps its name, its number and its
        // bytes — what changed is who can read the transcript, which no head can state.
        purpose: "the sealed private header of an envelope: format and suite, purpose, proved \
                  issuer, the exact resource path, the immutable object and revision, the audience \
                  identity, its revision and generation, the representation marker, the author and \
                  the exact target — encrypted under the content key and authenticated beside it, so \
                  none of it is a coordinate a relay can read or correlate on \
                  (crate::envelope::private_header_bytes)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-routing",
        head: "wisy|v5|social-routing",
        feeds: Feeds::Transcript,
        // ⛔⛔ **Three fields, and the shortness is the whole design.** Everything a relay is given
        // has to be here, so every field added is a field a relay can correlate on. The envelope id
        // is **drawn** per envelope and derived from nothing, so two objects of one audience share
        // no value at all in the clear.
        purpose: "the public routing bytes of a sealed envelope — format version, cipher suite and \
                  a per-envelope drawn locator, and nothing else. Authenticates the sealed private \
                  header beside it, and is the complete list of what a relay may see \
                  (crate::envelope::routing_aad)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-delivery",
        head: "wisy|v5|social-delivery",
        feeds: Feeds::Transcript,
        // ⛔⛔ **Keyed under the content key, and the unkeyed first cut was an oracle.** It was a
        // plain SHA-256 over the envelope's drawn locator, the private header's bytes and the device
        // key id. Two of those three are published and the third is a **guess**: a relay that can
        // propose the coordinates — a policy chain, a resource, an object and revision, a reporter
        // and a target — recomputes the tag and compares. A hit confirms the whole header. ⇒ the same
        // dictionary oracle `social-payload` was retired for, one layer down and against the
        // metadata instead of the body.
        //
        // ⚡ So the transcript is an **HKDF info** under the content key rather than a hash input:
        // whoever holds the key can compute it, and nobody else can test a guess against it.
        purpose: "the per-envelope, per-device delivery label a wrap is filed under — derived from \
                  the content key through HKDF over the envelope's drawn locator and the addressed \
                  device key id, so a sealer or a reader that holds the key can audit delivery and \
                  nobody holding only published material can compute or confirm one \
                  (crate::envelope::delivery_tag)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-payload",
        head: "wisy|v5|social-payload",
        feeds: Feeds::Transcript,
        // ⛔⛔ **Retired in the version that introduced it, and it never derived a shipped byte.** It
        // was an unkeyed SHA-256 of a sealed object's plaintext, carried in the *public* metadata so
        // that a sealer could not name one body and carry another. A digest anybody can recompute is
        // a **verifier for guesses**: a relay holding a short or guessable body hashes its candidates
        // and reads the answer off the header, without the key. ⇒ the field came out of
        // `envelope_aad` entirely; the AES-GCM tag already binds the plaintext to the whole of that
        // metadata, which is the property this was there for.
        //
        // ⓘ The row stays so the name stays taken — the same rule `gate-wrap` is kept under. Deleting
        // it would free the string for a later version to reuse for different bytes, which is the
        // collision domain separation exists to prevent.
        purpose: "RETIRED: an unkeyed commitment to a sealed object's plaintext, carried in the \
                  public envelope metadata. Withdrawn because a recomputable digest of a private \
                  body is a dictionary oracle for a relay, and the AEAD tag already binds the \
                  plaintext to the metadata",
        inputs: &[],
        introduced_in: 6,
        retired_in: Some(6),
    },
    Label {
        name: "social-audience",
        head: "wisy|v5|social-audience",
        feeds: Feeds::Transcript,
        purpose: "the identity of a resolved audience: a commitment over the ordered derived names \
                  of every policy in the inheritance chain, so a ciphertext is bound to the audience \
                  that decided it and not merely to a revision number \
                  (crate::envelope::audience_identity)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-generation",
        head: "wisy|v5|social-generation",
        feeds: Feeds::Transcript,
        // ⛔⛔ **A commitment because there is no single number to be had.** The first cut made a
        // generation the revision of *one* membership head, which is only true of an audience whose
        // admission reads exactly one claim family. A real audience reads several — membership and
        // supporter, a role, a label — and a change in **any** of them changes who the next key may
        // reach. A number taken from one of them is a re-key that does not follow the others.
        //
        // ⛔⛔ **And a leaf is not a kind.** The second cut keyed a leaf on its claim kind alone, so
        // two issuers' `membership` were one lookup, one issuer's `membership` at two scopes were
        // one lookup, and two rival heads at one revision were indistinguishable. ⇒ six coordinates
        // per leaf — issuer, kind, exact scope, collection, the head's derived name and its
        // revision — and the derived name is what separates rivals a revision cannot.
        //
        // ⚡ Ordered by the leaf coordinates and never by the order evidence was handed in, so two
        // readers holding the same heads in different orders commit to the same value.
        purpose: "the identity of one audience generation: a commitment over the audience's own \
                  derived identity, its policy revision, and every claim leaf its admission reads — \
                  each leaf's issuer, claim kind and exact scope, and the collection, derived head \
                  name and head revision of the verified family that answers it, in canonical order \
                  (crate::envelope::generation_commitment)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-wrap",
        head: "wisy|v5|social-wrap",
        feeds: Feeds::Hkdf,
        purpose: "hybrid wrap that carries one envelope's content key to one device key of one \
                  admitted recipient — bound to the envelope's drawn locator and the digest of its \
                  sealed bytes, the recipient account, the identity record its device list was read \
                  from, and the device key itself (crate::envelope::wrap_content_key)",
        inputs: &[
            num("suite"),
            text("envelopeId"),
            text("envelopeDigest"),
            text("recipient"),
            text("identityRecordId"),
            text("keyId"),
        ],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-attachment",
        head: "wisy|v5|social-attachment",
        feeds: Feeds::Transcript,
        // ⛔⛔ **These bytes are never published.** The manifest is what a caller puts *inside* the
        // object's own sealed payload, so it is encrypted by the envelope that carries it — and it
        // holds the filename, the media type, the exact length and the wrapped file key. Handing it
        // to a store is handing over everything this layer hides.
        purpose: "one attachment's manifest, carried inside the parent object's sealed payload: \
                  format and suite, the parent envelope's locator, the attachment's own drawn \
                  locator, the chunk size, the total and the exact plaintext length, the filename \
                  and media type, and the file key sealed under a key derived from the content key \
                  together with the drawn nonce that seal used (crate::attachment::manifest_bytes)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-attachment-plan",
        head: "wisy|v5|social-attachment-plan",
        feeds: Feeds::Transcript,
        // ⚡⚡ **Separate from the manifest because a chunk cannot reconstruct a filename.** Every
        // chunk is authenticated against this commitment, so it may only cover values both sides
        // hold; the descriptive half stays in the manifest, which only a reader sees.
        purpose: "the derived name of one attachment's shape — format, suite, the parent envelope's \
                  locator, the attachment's locator, the chunk size, the total and the exact \
                  plaintext length. Every chunk is authenticated against it, so restating any part \
                  of the plan stops every chunk opening (crate::attachment::manifest_id)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-attachment-chunk",
        head: "wisy|v5|social-attachment-chunk",
        feeds: Feeds::Transcript,
        // ⛔⛔ **The index is in here and nowhere else.** A chunk that carried its own index could
        // rename itself; asserted by the caller and checked by the cipher, a reorder, an omission, a
        // duplicate and a chunk of another file are all one refusal.
        //
        // ⚠⚠ The chunk's nonce is **not** in here, and could not be: it is the nonce this very
        // transcript is the associated data for. AES-GCM binds it, and a chunk carries it beside its
        // own ciphertext because a drawn nonce has to be published to be usable.
        purpose: "the authenticated data of one attachment chunk: format and suite, the parent \
                  envelope's locator, the attachment's locator, the manifest's derived name, this \
                  chunk's index, the total, the exact plaintext length and the chunk size \
                  (crate::attachment::AttachmentSealer::seal_chunk)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-attachment-wrap",
        head: "wisy|v5|social-attachment-wrap",
        feeds: Feeds::Hkdf,
        // ⚡ One rule, and it is the only way a file key reaches anybody: derived from the **object's
        // content key**, named by this envelope, this attachment and this manifest. ⇒ an object's key
        // cannot be replayed against another attachment, and a manifest that escaped its body yields
        // nothing.
        purpose: "the key one attachment's file key is sealed under, derived from the parent \
                  object's content key and bound to this envelope, this attachment and this \
                  manifest (crate::attachment::manifest_bytes)",
        inputs: &[
            text("envelopeId"),
            text("attachmentId"),
            text("manifestId"),
        ],
        introduced_in: 6,
        retired_in: None,
    },
    Label {
        name: "social-attachment-key",
        head: "wisy|v5|social-attachment-key",
        feeds: Feeds::Transcript,
        // ⛔⛔ **The drawn nonce is inside the associated data it is the nonce for.** AES-GCM binds a
        // nonce anyway; naming it here is what makes *this wrap was sealed under this nonce* a
        // statement the manifest carries rather than a coincidence of the cipher, so a nonce moved
        // between two manifests of one attachment fails on the binding and not only on the tag.
        purpose: "the authenticated data of one attachment's file-key wrap: format and suite, the \
                  parent envelope's locator, the attachment's locator, the manifest's derived name \
                  and the drawn wrap nonce (crate::attachment::manifest_bytes)",
        inputs: &[],
        introduced_in: 6,
        retired_in: None,
    },
    // ⛔⛔ **Retired in the version that introduced it, and kept for the reason a reservation is
    // kept.** This label derived a chunk's nonce from the file key and the index. Deterministic is
    // safe only while `(file key, manifest, index)` never seals two different plaintexts — and the
    // producer took the file key and the index as *arguments*, so a caller re-sealing one index was
    // a two-time pad the type system permitted. ⇒ nonces are drawn now, and the name stays taken:
    // this head was published in `tests/kat/catalog.json`, so a later version reusing the string for
    // different bytes is exactly the collision domain separation exists to prevent.
    Label {
        name: "social-attachment-nonce",
        head: "wisy|v5|social-attachment-nonce",
        feeds: Feeds::Hkdf,
        purpose: "RETIRED in 6: a chunk nonce derived from the file key, the manifest name and the \
                  index — uniqueness the low-level producer's caller had to supply and could not be \
                  made to",
        inputs: &[text("manifestId"), num("index")],
        introduced_in: 6,
        retired_in: Some(6),
    },
];

/// Look a row up by [`Label::name`]. Panics if the name is not registered, or is registered for the
/// other kind of reader — both are build-time facts rather than runtime ones, since every caller below
/// passes a literal that a test asserts exists.
fn row(name: &'static str, feeds: Feeds) -> &'static Label {
    match LABELS.iter().find(|l| l.name == name) {
        Some(l) if l.feeds == feeds => l,
        Some(l) => panic!("{name} is a {:?} row, read as {feeds:?}", l.feeds),
        None => panic!("unregistered label: {name}"),
    }
}

fn label(name: &'static str) -> &'static Label {
    row(name, Feeds::Hkdf)
}

/// The head of a canonical transcript, for a caller that writes its own fields.
///
/// ⓘ Returns the string rather than rendering, because that is the whole difference between the two
/// kinds of row: a transcript's fields are lists and nested counts that no `&[InputSpec]` describes.
/// What the registry still guarantees is that this text belongs to exactly one purpose.
fn domain(name: &'static str) -> &'static str {
    row(name, Feeds::Transcript).head
}

/// Context passed to [`epoch_wrap_info_v5`] — the wrap is addressed to a **device key**, not a person.
pub struct EpochWrapCtxV5<'a> {
    /// Base64 commitment to the epoch root this wrap carries.
    ///
    /// ⚡⚡ **This replaced the bundle's storage rkey, and the reason is D64's whole sentence.** A
    /// record's address is chosen by whoever serves it, so a storage name inside a key derivation is a
    /// derivation an outsider has a hand in. The commitment is a fact about the *root* — and one that
    /// already binds the channel, the height, the predecessor and the member set
    /// ([`epoch_key_commit_info`]), so this context inherits all four without listing any of them.
    ///
    /// ⚠⚠ **And it is the value that breaks the circle.** `branchId` would have been the obvious
    /// substitute and cannot be: the wraps feed `deviceWrapsDigest`, which is inside the transcript a
    /// branch id hashes. The order here has no cycle in it —
    /// `root → commitment → wraps → digest → signed transcript → branchId`.
    pub epoch_key_commitment: &'a str,
    /// The epoch's own identifier, which the bundle signs.
    pub epoch_id: &'a str,
    /// The addressed device key id.
    pub key_id: &'a str,
    /// DID of the provisioner who produced the wrap.
    pub created_by: &'a str,
}

/// Member epoch-key wrap, v5 — bound to the recipient **device key**.
///
/// ⚡⚡ **The key id is the only recipient field here, and that is not an omission.** A device key id is
/// a hash of a package that already names the DID and the device
/// ([`crate::wire::device_key_id`]), so naming either of them again binds nothing the key id does not
/// already bind — and every extra field is one more thing the two sides can encode differently. ⚠ They
/// are still in the *bundle*, where a reader needs them to say whose laptop was missed; they are simply
/// not in the HKDF context, where they would only be a second chance to disagree.
///
/// ⚡ There is no `suite` marker either. Every device key carries both halves and both are validated at
/// publication ([`crate::device::verify_device_set`]), so a device wrap is **always** hybrid — the
/// optionality that v3 and v4 encode was a property of the old identity recipient, never of the wrap.
pub fn epoch_wrap_info_v5(ctx: &EpochWrapCtxV5) -> Vec<u8> {
    label("epoch-wrap-v5").render(&[
        Seg::Text(ctx.epoch_key_commitment),
        Seg::Text(ctx.epoch_id),
        Seg::Text(ctx.key_id),
        Seg::Text(ctx.created_by),
    ])
}

/// Context passed to [`epoch_key_commit_info`] (manifest item 11).
pub struct EpochKeyCommitCtx<'a> {
    /// Which channel this is, founder and all. Stops a commitment being valid in another channel —
    /// ⚠ and `channelId` alone would not have, because an rkey is only unique in one repository
    /// ([`crate::channel`]).
    pub channel: ChannelIdentity<'a>,
    /// Monotonic epoch number. `1` is the genesis epoch, and the only height that may cite no
    /// predecessor bundle.
    pub epoch_number: u64,
    /// Branch id of the bundle this epoch follows; `None` **only** at genesis.
    ///
    /// ⚠⚠ **This is what closes the contested height.** Without it two rival records at height `N`
    /// commit over identical inputs, and *"a number is not an identifier"* would defeat the very check
    /// that was added to enforce it.
    ///
    /// ⚡ It was the predecessor's *content address* until D64. The reason it could not stay is that a
    /// commitment is a value two readers must agree on, and an address is a value whoever served the
    /// bytes chose — so the same signed predecessor offered twice produced two commitments over one
    /// history.
    pub previous_branch_id: Option<&'a str>,
    /// The epoch's own signed member-set hash.
    pub member_set_hash: &'a str,
}

/// Commitment to an epoch's root key, bound to the place it belongs to (manifest item 11, D44).
///
/// ⚡⚡ **Publishing a commitment to a secret is safe here only because an epoch root is 32 CSPRNG
/// bytes** (`crate::epoch::generate_epoch_key`) — the commitment is a KDF output over a
/// full-entropy input, so it is not a guessing target. ⚠⚠ That makes *"a root must never be derived
/// from anything a person types"* a load-bearing property of the whole protocol rather than a
/// stylistic preference. A join code **wraps** a root today (`crate::admission`); it must never
/// produce one.
///
/// ⚡ **The one refusal left here, and one that went.** A non-genesis height citing no predecessor is
/// still refused: that is D44's rule about *heights*, and no encoding can supply a missing statement.
/// But `Some("")` was refused too, and only ever because it rendered identically to `None` under the
/// old separator form — with [`Kind::OptionalText`] an absent predecessor and an empty one are
/// different bytes by construction, so the refusal has lost its reason and goes. ⓘ An empty branch id
/// is still a bad id; it is simply not this function's to know.
pub fn epoch_key_commit_info(ctx: &EpochKeyCommitCtx) -> Result<Vec<u8>> {
    if ctx.previous_branch_id.is_none() && ctx.epoch_number != 1 {
        return Err(CryptoError::InvalidInput);
    }
    Ok(label("epoch-key-commit").render(&[
        Seg::Text(ctx.channel.founded_by),
        Seg::Text(ctx.channel.channel_id),
        Seg::Num(ctx.epoch_number),
        Seg::OptText(ctx.previous_branch_id),
        Seg::Text(ctx.member_set_hash),
    ]))
}

/// The two fields that stand for a channel wherever a label names one (D10).
///
/// ⓘ Both are rendered even where the channel id is also the derivation's `ikm` or `salt`
/// ([`channel_ref_info`], [`channel_name_key_info`], [`invitee_ref_info`]). The duplication buys one
/// rule instead of four: **a label that names a channel takes the pair, in this order** — and a fifth
/// binding never has to remember which three labels put half of it somewhere else.
fn channel_segs<'a>(channel: &ChannelIdentity<'a>) -> [Seg<'a>; 2] {
    [Seg::Text(channel.founded_by), Seg::Text(channel.channel_id)]
}

// ⛔ `gate_wrap_info` stood here. Its row is retired rather than removed, and it has no accessor: a
// gate receives no epoch key, so nothing may derive under that head again.

/// The key one epoch's gate code is sealed under, for the members that epoch was wrapped for.
///
/// ⚠⚠ **Keyed on the epoch root and bound to the commitment, which has no cycle in it.** The
/// commitment already names the channel, the height, the predecessor branch and the member set
/// ([`epoch_key_commit_info`]), and it is computed from the root *before* any policy exists — so
/// `root → commitment → code seal → policy → signed transcript → branchId` runs one way, where
/// binding to the branch id could not.
pub fn gate_code_info(epoch_key_commitment: &str, created_by: &str) -> Vec<u8> {
    label("gate-code").render(&[Seg::Text(epoch_key_commitment), Seg::Text(created_by)])
}

/// Per-epoch opaque channel pseudonym ("channelTag").
pub fn channel_tag_info(channel: &ChannelIdentity) -> Vec<u8> {
    label("channel-tag").render(&channel_segs(channel))
}

/// Per-branch opaque pseudonym a message is filed and selected under ("branchTag").
///
/// ⚠⚠ **Not a rename of [`channel_tag_info`] and not a replacement for it.** The two answer different
/// questions and both are needed: an epoch record is filed under the channel tag because *a record
/// cannot name its own address*, and a message is filed under the branch tag because by then the
/// address exists and is the only thing that separates two records one root was used for.
pub fn branch_tag_info(channel: &ChannelIdentity, branch_id: &str) -> Vec<u8> {
    let [a, b] = channel_segs(channel);
    label("branch-tag").render(&[a, b, Seg::Text(branch_id)])
}

/// Per-channel opaque reference ("channelRef").
pub fn channel_ref_info(channel: &ChannelIdentity) -> Vec<u8> {
    label("channel-ref").render(&channel_segs(channel))
}

/// Opaque per-(channel, invitee) reference ("inviteeRef").
pub fn invitee_ref_info(channel: &ChannelIdentity) -> Vec<u8> {
    label("invitee-ref").render(&channel_segs(channel))
}

/// Key that encrypts an invite/secret channel's display fields (channelId-derived).
///
/// ⚠ **The one channel-naming derivation D10 deliberately left alone** — see [`crate::sealing`] for
/// why separating two same-rkey channels here would protect nothing that is not already public.
pub fn channel_name_key_info() -> Vec<u8> {
    label("channel-name").render(&[])
}

/// Identity-derived key that encrypts a member's own channel index (self-discovery).
///
/// ⚠⚠ **Version 0 of the account keyring, and it is kept for exactly that.** A key derived from the
/// identity scalar cannot rotate, so an index sealed under it can never be withdrawn from a device
/// that has read it — which is why [`account_index_key_info`] replaced it the moment a device was
/// allowed to read one at all. Every write moves an index off this key; the accessor stays until the
/// last v0 record has been rewritten, and the version that selects it is a plaintext field so a reader
/// never has to guess. See [`crate::keyring`].
pub fn self_index_key_info() -> Vec<u8> {
    label("self-index").render(&[])
}

/// Hybrid wrap that carries one version of the account key to one device key.
pub fn account_key_wrap_info(did: &str, key_id: &str, version: u64) -> Vec<u8> {
    label("account-key-wrap").render(&[Seg::Text(did), Seg::Text(key_id), Seg::Num(version)])
}

/// The account key sealed to the identity's own ECDH scalar, so a DNA restore recovers it.
pub fn account_key_owner_info(did: &str, version: u64) -> Vec<u8> {
    label("account-key-owner").render(&[Seg::Text(did), Seg::Num(version)])
}

/// The self-index content key, derived from one version of the account key.
///
/// ⚡ The version is in the derivation as well as in the wrap. Both wraps of one version already
/// produce the same secret, so this buys nothing against an attacker — what it buys is that a
/// mislabelled version is a key that opens nothing, instead of one that quietly opens the wrong epoch
/// of the account's own history.
pub fn account_index_key_info(version: u64) -> Vec<u8> {
    label("account-index").render(&[Seg::Num(version)])
}

/// The acceptance-checkpoint key, derived from one version of the account key.
///
/// ⚡⚡ **The versioned twin of [`acceptance_checkpoint_info`], and it exists because a checkpoint is
/// account-private state like any other.** A device that could act in a channel but could not keep
/// what accepting the chain established would re-walk from genesis on every reload — correct, and slow
/// enough that a client would be tempted to cache the verdict somewhere nothing verifies.
pub fn account_checkpoint_key_info(version: u64) -> Vec<u8> {
    label("account-checkpoint").render(&[Seg::Num(version)])
}

/// The Space-authority-floor key, derived from one version of the account key.
///
/// ⚠⚠ **A floor is sealed for authorship, so a key more than one device holds is exactly the question
/// worth asking.** It is answered by what the floor *is*: a monotonic memory of facts this account's
/// engine already proved from signed records, which grants nothing on its own
/// ([`crate::founding::SpaceFounderStanding`]). ⇒ every device of one account sharing it is every
/// device of one account remembering the same thing, and the merge is forwards-only either way.
pub fn account_authority_key_info(version: u64) -> Vec<u8> {
    label("account-authority").render(&[Seg::Num(version)])
}

/// Identity-derived key that seals a channel's acceptance state across a restart (D48).
///
/// Keyed on the identity scalar for [`self_index_key_info`]'s reason — the state must survive a
/// restore from the DNA on a machine that has never seen the channel — and a distinct label so a
/// sealed checkpoint can never be opened as a self-index field or the reverse.
pub fn acceptance_checkpoint_info() -> Vec<u8> {
    label("acceptance-checkpoint").render(&[])
}

/// Identity-derived key that seals what a reader has proved about a Space's founding authority.
///
/// ⚡⚡ **A different question from [`acceptance_checkpoint_info`], so a different label.** That one
/// seals a chain this identity *walked*; this one seals a floor this identity *proved* — which key
/// held a Space, up to which display revision, at which policy link. The two must never open as each
/// other, because a channel's acceptance state read as an authority floor would raise a floor nobody
/// established.
pub fn space_authority_checkpoint_info() -> Vec<u8> {
    label("space-authority-checkpoint").render(&[])
}

/// Epoch-key-derived subkey that encrypts the channel reference on a public epoch record.
///
/// ⚠⚠ `-key`, because the transcript it seals is `epoch-ref-body`. Until protocol 5 both were called
/// `epoch-ref`, and a rename would have given the sealing key and the sealed plaintext one name.
pub fn epoch_ref_key_info() -> Vec<u8> {
    label("epoch-ref-key").render(&[])
}

/// Ed25519 signing-seed derivation label (separate signing keypair, never the self-seal ECDH key).
///
/// ⓘ Until protocol 5 this read `shadowcaster-signing-seed-v1` — the one label with no `|` in it at
/// all, kept verbatim because tidying a label is changing a key. The identity is now derived from the
/// DNA's `identitySeed` rather than from a stored scalar, so this derivation's *input* changed anyway
/// and there is nothing left for the old spelling to stay compatible with.
pub fn identity_signing_seed_info() -> Vec<u8> {
    label("identity-signing-seed").render(&[])
}

/// P-256 scalar for the identity's **self-seal** key, with the same rejection counter a device key
/// uses ([`wisy_crypto::ecdh::EcdhKeyPair::derive_from_seed`]).
///
/// ⚡ *Self-seal*, not agreement: since protocol 5 nobody wraps an epoch key to this key — that is what
/// device keys are for (D46). It seals this identity's own state to itself — the self-index, the
/// channel-name key, the acceptance checkpoint — which is why it must be reproducible from the DNA on
/// a machine that has never seen any of them, and why it is published as a commitment all the same.
pub fn identity_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    label("identity-ecdh-scalar").render(&[Seg::Num(counter as u64)])
}

/// ML-KEM seed for a **device** key, derived from that device's stored seed.
///
/// ⚠ Already `wisy|v5|`, unlike some labels above: device keys arrive with protocol 5, so there is no
/// v4 form of this derivation to stay byte-compatible with. The rest is renamed in one move with the
/// KAT re-pin (D39 item 10).
pub fn device_mlkem_seed_info() -> Vec<u8> {
    label("device-mlkem-seed").render(&[])
}

/// P-256 scalar for a **device** key. The counter is in the label so that the retry a rejected draw
/// forces is deterministic, rather than a second, unrecorded source of randomness.
pub fn device_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    label("device-ecdh-scalar").render(&[Seg::Num(counter as u64)])
}

/// Ed25519 signing seed for a **device** key, derived from that device's stored seed.
///
/// ⚡⚡ **The third key of a device, and it is what makes a message attributable.** The other two
/// receive; this one speaks. Deriving it from the same stored seed is what keeps the DNA, the seed
/// format and every keychain slot exactly as they were — one more label, and no new secret for a host
/// to lose. ⚠ Its private half never leaves the device and is not reachable from the DNA, so it dies
/// with the device key it belongs to (D33).
pub fn device_signing_seed_info() -> Vec<u8> {
    label("device-signing-seed").render(&[])
}

/// The wrap that carries an identity to a device its owner has just endorsed.
///
/// ⚠⚠ **`nonce` is what makes an endorsement single-use.** Every other segment is a value that repeats
/// — one account, one key id per package, one fingerprint for the life of the identity — so without
/// the claim's own random bytes a grant captured once would open a second, later proposal that
/// happened to reuse a key. ⓘ `identity_fp` is in here as well as in the plaintext's own check: it
/// binds the ciphertext to *which* identity is being handed over, so a grant cannot be replayed
/// across a re-key.
pub fn enrollment_wrap_info(did: &str, key_id: &str, nonce: &str, identity_fp: &str) -> Vec<u8> {
    label("enrollment-wrap").render(&[
        Seg::Text(did),
        Seg::Text(key_id),
        Seg::Text(nonce),
        Seg::Text(identity_fp),
    ])
}

/// ML-KEM seed for the **vault** key, derived from the DNA's `vaultSeed` (D34, D36).
pub fn vault_mlkem_seed_info() -> Vec<u8> {
    label("vault-mlkem-seed").render(&[])
}

/// P-256 scalar for the **vault** key, with the same rejection counter a device key uses.
pub fn vault_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    label("vault-ecdh-scalar").render(&[Seg::Num(counter as u64)])
}

/// The archive's **pointer** sub-key, derived from the `vaultSeed`.
///
/// ⚡⚡ Separated from the vault key pair on purpose: naming an archive entry and opening one are two
/// capabilities, and HKDF already tells them apart. A working device holds this and the two public
/// halves, which is enough to write and to find an entry and not enough to read one — whereas
/// deriving a record key straight from the `vaultSeed` would put the seed itself into ordinary
/// operation, which is the one thing [`crate::archive`] exists to avoid.
pub fn archive_ref_key_info() -> Vec<u8> {
    label("archive-ref-key").render(&[])
}

/// One channel's opaque archive reference — the rkey prefix that makes deletion a prefix listing.
pub fn archive_ref_info(channel: &ChannelIdentity) -> Vec<u8> {
    label("archive-ref").render(&channel_segs(channel))
}

/// The wrap that seals one archived epoch to the vault key.
///
/// ⚡ No context segments, and that is not an omission. The sealed payload **names the epoch it is**
/// and the entry's identity signature covers the whole of it, so there is nothing left for a context
/// binding to disambiguate — see [`crate::archive::archive_epoch`]. What the label still does is what
/// every label does: keep a wrap addressed to a device from ever being opened as an archive entry.
pub fn archive_wrap_info() -> Vec<u8> {
    label("archive-wrap").render(&[])
}

/// `chainKey[0]` label for one `(branch, sender, key)` message ratchet.
pub fn message_chain_info(branch_id: &str, sender_did: &str, key_id: &str) -> Vec<u8> {
    label("msg-chain").render(&[
        Seg::Text(branch_id),
        Seg::Text(sender_did),
        Seg::Text(key_id),
    ])
}

/// `chainKey[i]` -> the message key for that position.
pub fn message_key_info() -> Vec<u8> {
    label("msg-key").render(&[])
}

/// `chainKey[i]` -> `chainKey[i+1]`.
pub fn message_next_info() -> Vec<u8> {
    label("msg-next").render(&[])
}

/// The one-off key sealing one quoted fragment, from the historical epoch root.
///
/// ⚠⚠ **The salt is what keeps the key one-off, and it is not decoration.** Several people may quote
/// one message, and one person may quote it twice; under a key that was a function of the coordinate
/// alone those would be AES-GCM encryptions under one key with independently drawn nonces, which is
/// the one arrangement this protocol never wants to be counting collisions in. A fresh 16-byte salt
/// per snippet makes each key its own.
pub fn quote_key_info(branch_id: &str, salt: &str) -> Vec<u8> {
    label("quote-key").render(&[Seg::Text(branch_id), Seg::Text(salt)])
}

// --- transcript heads -------------------------------------------------------
//
// ⓘ One accessor per row, exactly as above. The registry publishes the string; these are how it is
// reached, so a domain still cannot exist without a row.

/// Head of the transcript an epoch bundle's signature covers.
pub fn epoch_bundle_domain() -> &'static str {
    domain("epoch-bundle")
}

/// Head of the digest over a bundle's key-id-sorted device wrap list.
pub fn device_wraps_domain() -> &'static str {
    domain("device-wraps")
}

/// Head of the digest over a minter's claims about every member's devices.
pub fn device_claims_domain() -> &'static str {
    domain("device-claims")
}

/// Head of the canonical member-set snapshot that is hashed.
pub fn member_set_domain() -> &'static str {
    domain("member-set")
}

/// Head of the transcript an identity record's signature covers.
pub fn identity_domain() -> &'static str {
    domain("identity")
}

/// Head of the previous key's attestation to a successor identity fingerprint.
pub fn identity_rotation_domain() -> &'static str {
    domain("identity-rotation")
}

/// Head of the hashed source of the identity fingerprint and the Shadow Seal.
pub fn identity_fingerprint_domain() -> &'static str {
    domain("identity-fingerprint")
}

/// Head of the transcript a device key package's own signature covers.
pub fn device_key_domain() -> &'static str {
    domain("device-key")
}

/// Head of the transcript a device key's succession is signed over, by both keys.
pub fn device_renewal_domain() -> &'static str {
    domain("device-renewal")
}

/// Head of the transcript an enrollment claim's signature covers.
pub fn enrollment_claim_domain() -> &'static str {
    domain("enrollment-claim")
}

/// Head of the transcript a fork withdrawal's signature covers.
pub fn fork_withdrawal_domain() -> &'static str {
    domain("fork-withdrawal")
}

/// Head of the transcript a fork vote's signature covers.
///
/// ⚠ **A second head over the same coordinates, and it must be a second one.** A withdrawal says *I
/// give this height up*; a vote says *carry this one*, and names which. ⓘ Since [[D63]] took the
/// target off a withdrawal the two transcripts differ in length as well, but the separation must not
/// rest on that: a shape is a fact about today's fields, and a head is a statement about meaning.
pub fn fork_vote_domain() -> &'static str {
    domain("fork-vote")
}

/// Head of the derivation of a key id from a package's own signed contents.
pub fn device_key_id_domain() -> &'static str {
    domain("device-key-id")
}

/// Head of the derivation of a branch id from an epoch bundle's own signed transcript.
///
/// ⚡⚡ **This is what makes a record's name a fact about the record.** A chain keyed on a *storage*
/// address is keyed on a value whoever served the bytes chose — so one signed bundle offered at two
/// addresses became two records nobody minted, and the reader could not tell by looking. A branch id
/// is derived from the bytes the minter signed, so no party but that minter has a say in it, it cannot
/// be duplicated without duplicating the signature's subject, and any party can recompute it (D64).
/// ⓘ [`crate::wire::branch_id`] states the boundary of that claim — unrelabelable, not unchooseable.
pub fn branch_id_domain() -> &'static str {
    domain("branch-id")
}

/// Head of the derivation of a record id from an identity record's own signed transcript.
///
/// ⚡ The same construction as [`branch_id_domain`], one collection along, and it closes the mirror
/// fault: an equal-sequence comparison on a *storage* address refused one signed record served at two
/// addresses as an equivocation its author never committed.
pub fn identity_record_id_domain() -> &'static str {
    domain("identity-record-id")
}

/// Head of the transcript an admission capability's signature covers.
///
/// ⚡ **The door, and never the transition.** A capability names no height and no predecessor, so it
/// survives a delay and a **rebase** — which is what makes [[D62.1]]'s portable admission performable
/// at all. What binds it to one transition is the redemption ([`admit_redeem_domain`]), signed by the
/// joiner and by nobody else.
///
/// ⚠ **It does not survive a rotation, and this said it did.** A capability lives exactly as long as
/// the authority that signed it: rotating a gate key out of the policy, or the issuer's identity key
/// out of their record, ends every invitation outstanding under it. ⇒ they are reissued, which is the
/// price of the alternatives — *verify under the current key* has the same effect by accident, and
/// *accept any key ever held* lets a stolen retired key issue new ones for ever.
///
/// ⛔ **A rotation, and nothing wider.** The field naming the key was drafted as a record id, which
/// moves whenever the issuer adds or revokes a *device* — so *survives everything but a rotation*
/// would have been false in the ordinary case of somebody buying a phone. It is the signing key's
/// fingerprint, and that is the value whose change is the rotation.
pub fn admit_cap_domain() -> &'static str {
    domain("admit-cap")
}

/// Head of the digest over every admission exhibit an epoch carries.
///
/// ⚡⚡ **Signatures are inside it, which is the whole point.** The two documents are already named by
/// their own heads; what this covers is *the set of exhibits this bundle carries* — so a minter cannot
/// drop a proof, add one, or swap the signature on one for another and still produce a header the
/// predecessor's members will verify. ⓘ An epoch with no newcomers digests an empty list rather than
/// omitting the field: *absent* and *none* have to be different bytes, or a stripped list reads as an
/// honest epoch that admitted nobody.
pub fn admissions_domain() -> &'static str {
    domain("admissions")
}

/// Head of the derivation of a capability id from the capability's own signed transcript.
///
/// ⚡⚡ **[`branch_id_domain`]'s construction, a fourth time, and here it replaced sixteen random
/// bytes.** The draft made `capabilityId` a value the issuer picked and called it *the anti-replay
/// handle* — a name a caller can choose, in the one structure whose entire job is to be a proof, doing
/// exactly the work [[D64]] took names off records for. ⓘ Two capabilities agreeing on channel,
/// joiner, mode, issuer, **the issuer key that signed it**, version and window collapse to one id,
/// which is right: they say the same thing. ⚡ And the issuer's key is in that list, so one member
/// under two **signing keys** issues two capabilities — without it, the field distinguishing a live key
/// from a retired one would be invisible to the name a redemption spends. ⓘ Under two identity
/// *records* they issue one, which is also right: a device added is not an authority changed.
pub fn capability_id_domain() -> &'static str {
    domain("capability-id")
}

/// Head of the transcript a redemption's signature covers.
///
/// ⚠⚠ **A second head over an overlapping subject, and it must be a second one** — the same reason a
/// vote and a withdrawal have two. A capability says *this person may enter*; a redemption says *I am
/// entering here, once*, and names the exact transition. One head for both would let either be
/// replayed as the other.
pub fn admit_redeem_domain() -> &'static str {
    domain("admit-redeem")
}

/// Head of the plaintext sealed as a public epoch record's channel reference.
pub fn epoch_ref_body_domain() -> &'static str {
    domain("epoch-ref-body")
}

/// Head of the transcript an archive entry's identity signature covers.
pub fn archive_entry_domain() -> &'static str {
    domain("archive-entry")
}

/// Head of the sealed body of an archive entry.
pub fn archive_body_domain() -> &'static str {
    domain("archive-body")
}

/// Head of the wire coordinates AES-GCM binds to a sealed message.
pub fn message_aad_domain() -> &'static str {
    domain("msg-aad")
}

/// Head of the transcript a sending device's Ed25519 signature covers.
///
/// ⚠ **A second head over nearly the same fields, and it must be a second one.** The AAD is what one
/// key's AES-GCM binds; this is what another key signs. One head for both would let a value produced
/// for one purpose be presented as the other, which is the whole of why every head in this registry is
/// distinct.
pub fn message_signature_domain() -> &'static str {
    domain("msg-sig")
}

/// Head of the transcript AES-GCM binds to a quoted fragment.
pub fn quote_aad_domain() -> &'static str {
    domain("quote-aad")
}

/// Head of the transcript a quote's author device signature covers.
pub fn quote_signature_domain() -> &'static str {
    domain("quote-sig")
}

/// Head of the immutable transcript a Space's founding signature covers.
pub fn space_genesis_domain() -> &'static str {
    domain("space-genesis")
}

/// Head of the derivation of a Space's id from its own signed genesis transcript.
///
/// ⚡⚡ **The same construction as [`branch_id_domain`] and [`identity_record_id_domain`], and it is
/// here for the third time because the alternative was tried and failed.** A Space used to be named
/// `<founderDid>~<rkey>` — derived from *where its record sat*, which is a fact about a repository
/// and an address rather than about anything its author signed. That name could not be recomputed
/// from a copy, so a copy could not prove it was a copy, so nothing but the founder's own repository
/// could ever attest that the Space existed.
pub fn space_id_domain() -> &'static str {
    domain("space-id")
}

/// Head of the transcript a Space's mutable display record signs.
pub fn space_profile_domain() -> &'static str {
    domain("space-profile")
}

/// Head of the derivation of a Space display record's own name.
///
/// ⚡ It exists so that two revisions claiming one `seq` are separated by something both readers
/// compute rather than by which one reached them first.
pub fn space_profile_id_domain() -> &'static str {
    domain("space-profile-id")
}

/// Head of the transcript a Space's authority record signs.
pub fn space_policy_domain() -> &'static str {
    domain("space-policy")
}

/// Head of the derivation of a Space authority record's own name.
///
/// ⚡⚡ **This is what makes the policy chain a chain.** A successor names its parent by this id, so
/// "which policy is in force" is a walk over the records held rather than a memory of the order they
/// turned up in.
pub fn space_policy_id_domain() -> &'static str {
    domain("space-policy-id")
}

/// Head of the transcript a Space founder-authority transition signs.
///
/// ⚡⚡ **Its own domain, and never the policy one.** A transition and a policy both say *who may
/// speak for this Space*, and they say it with different force: a policy adds managers, a transition
/// retires the founder. Sharing a domain would let bytes signed as one be read as the other.
pub fn space_founder_domain() -> &'static str {
    domain("space-founder")
}

/// Head of the successor key's acceptance of a founder transition.
///
/// ⛔⛔ **What makes a transition a decision by the account rather than by one of its keys.** The
/// predecessor's signature names a position — a pinned policy link, a pinned revision, a stamp — and a
/// key that has been retired can sign as many positions as it likes. The successor signs the whole of
/// that transcript, so a position it never accepted is not a transition at all.
pub fn space_founder_accept_domain() -> &'static str {
    domain("space-founder-accept")
}

/// Head of the derivation of a founder transition's own name.
pub fn space_founder_id_domain() -> &'static str {
    domain("space-founder-id")
}

/// Head of the transcript a generic signed claim covers ([`crate::authz::Claim`]).
pub fn authz_claim_domain() -> &'static str {
    domain("authz-claim")
}

/// Head of the derivation of a claim's own name.
pub fn authz_claim_id_domain() -> &'static str {
    domain("authz-claim-id")
}

/// Head of the transcript a scoped capability grant covers ([`crate::authz::Grant`]).
///
/// ⚡⚡ **A separate head from [`authz_claim_domain`], and the reason is the same one that gives a vote
/// and a withdrawal two heads.** A claim says *this is so of you*; a grant says *you may*. One head for
/// both would let a statement somebody signed about a person be spent as a permission for them.
pub fn authz_grant_domain() -> &'static str {
    domain("authz-grant")
}

/// Head of the derivation of a grant's own name — what a delegation names as its parent.
pub fn authz_grant_id_domain() -> &'static str {
    domain("authz-grant-id")
}

/// Head of the transcript a withdrawal covers ([`crate::authz::Revocation`]).
///
/// ⓘ **One head for withdrawing either family**, because it is one act. A revocation names its target
/// by derived id and never says what kind of thing that is, so two heads would be one rule written
/// twice — and the divergence would arrive the first time only one of them was amended.
pub fn authz_revocation_domain() -> &'static str {
    domain("authz-revoke")
}

/// Head of the transcript a policy statement covers ([`crate::authz::PolicyStatement`]).
///
/// ⚡ Its own head rather than a claim's: a policy is not a statement *about* anybody, it is the rule
/// by which statements are weighed. One head for both would let a policy be spent as evidence for the
/// subject it names.
pub fn authz_policy_domain() -> &'static str {
    domain("authz-policy")
}

/// Head of the derivation of a policy statement's own name.
///
/// ⚡ A policy needs a derived name for the same reason a claim does, and the reason arrived late: a
/// collection head commits to **ids**, so a rotation checkpoint can only carry one policy forward and
/// not another if a policy has a name derived from its own signed bytes.
pub fn authz_policy_id_domain() -> &'static str {
    domain("authz-policy-id")
}

/// Head of the transcript a signed collection head covers ([`crate::authz::CollectionHead`]).
///
/// ⚡ Its own head rather than a policy's. A policy is the rule statements are weighed by; a head says
/// *what my collection contains right now*. One head for both would let a reader spend a statement
/// about a collection's contents as the rule governing it.
pub fn authz_head_domain() -> &'static str {
    domain("authz-head")
}

/// Head of the derivation of a collection head's own name.
pub fn authz_head_id_domain() -> &'static str {
    domain("authz-head-id")
}

/// Head of the commitment over a collection's canonical live set.
///
/// ⚡⚡ **Separate from the head transcript that carries it**, so the commitment can be recomputed by a
/// reader from the ids it enumerated without reconstructing anything the issuer signed. That
/// recomputation is the whole of a coverage witness.
pub fn authz_live_set_domain() -> &'static str {
    domain("authz-live-set")
}

/// Head of the retiring half of a rotation checkpoint ([`crate::authz::SuccessionCheckpoint`]).
pub fn authz_succession_domain() -> &'static str {
    domain("authz-succession")
}

/// Head of the successor's accepting half of a rotation checkpoint.
///
/// ⚡⚡ **A second head, and it is the entire point of the ceremony.** The retiring key can sign its
/// own half at any time, before or after it is retired, and the bytes are identical either way. What
/// it can never author is a signature under the successor's key — so the acceptance is what dates the
/// checkpoint, and the two halves must not be confusable for one another.
pub fn authz_succession_accept_domain() -> &'static str {
    domain("authz-succession-accept")
}

/// Head of the **sealed private header** of an envelope
/// ([`crate::envelope::private_header_bytes`]).
///
/// ⛔⛔ **These bytes are encrypted, and that is Q40's ruling rather than a detail.** Anything a
/// reader must reconstruct in order to open an object is something a relay can see, so for as long as
/// the coordinates lived in the clear the field list was a privacy decision made by whoever added a
/// field. ⇒ they moved behind the content key; what stays in the clear is
/// [`social_routing_domain`], which names no object, no audience, no author and no target.
pub fn social_envelope_domain() -> &'static str {
    domain("social-envelope")
}

/// Head of the **public routing bytes** of a sealed envelope ([`crate::envelope::routing_aad`]).
///
/// ⛔⛔ **This transcript is the whole of what a relay is given, so a field added here is a field a
/// relay can correlate on.** It carries a format version, a suite tag and a locator **drawn** per
/// envelope — derived from nothing, so two objects of one audience have no value in common.
pub fn social_routing_domain() -> &'static str {
    domain("social-routing")
}

/// Head of the per-envelope, per-device delivery label ([`crate::envelope::delivery_tag`]).
///
/// ⛔⛔ **Keyed under the content key, and the unkeyed version was a verifier for guesses.** Hashing
/// the locator, the private header's bytes and the device key id looks private because the header is
/// sealed — but a hash is a **test**, not a secret: a relay proposes a header, recomputes, and a hit
/// confirms every coordinate at once. Two of the three inputs were published outright. ⇒ this is an
/// HKDF **info** under the content key, so computing it costs the key and a guess cannot be checked.
pub fn social_delivery_domain() -> &'static str {
    domain("social-delivery")
}

/// Head of the commitment that names one audience generation
/// ([`crate::envelope::generation_commitment`]).
///
/// ⛔⛔ **A commitment rather than a counter, because more than one family decides a recipient set.**
/// An audience admitting on membership **and** supporter re-keys when either moves; a generation taken
/// from one head is a re-key that ignores the other. ⇒ every family the policy reads is inside this
/// value, in canonical order, so a change anywhere in the set changes the name of the generation.
pub fn social_generation_domain() -> &'static str {
    domain("social-generation")
}

// ⛔⛔ `social-payload` has **no accessor**, and that is the retirement rather than a tidy-up. The row
// is published so the name stays taken; an accessor beside it would be a live route to a head this
// build must not derive under. See the row itself for why the commitment was withdrawn.

/// Head of the commitment that names a resolved audience ([`crate::envelope::audience_identity`]).
///
/// ⚡⚡ **An audience is a chain of policies, not a number.** A revision alone is one authority's
/// counter, so two different inheritance chains ending at revision 3 would be one name — and a
/// ciphertext bound to that name would open under an audience nobody resolved. ⇒ the identity is a
/// commitment over the ordered derived names of every policy in the chain, outermost first.
pub fn social_audience_domain() -> &'static str {
    domain("social-audience")
}

/// Hybrid wrap that carries one content key to one device key of one admitted recipient.
///
/// ⚡⚡ **Six fields, and the three that left are the whole of Q40 at this layer.** The object id, its
/// revision, the audience identity and the generation used to be here, and every one of them is a
/// private coordinate — so a recipient could not have computed this context before unwrapping unless
/// those values were published beside the ciphertext, which is exactly the correlation the ruling
/// removes.
///
/// ⇒ what replaces all four is a pair a recipient **can** compute from the published bytes alone: the
/// envelope's **drawn locator** and the **digest of its sealed bytes**. The locator is unique per
/// envelope, so binding to it is binding to this object at this revision for this audience at this
/// generation — without naming any of them. The digest closes the one thing a locator cannot: a
/// sealer that reused a locator across two envelopes of its own.
///
/// ⚠⚠ **The key id alone would still not be enough**, and that is the difference from
/// [`epoch_wrap_info_v5`]: there a key id is a hash of a package that already names the DID and the
/// device, while here the same device key legitimately receives wraps for many envelopes.
pub fn social_wrap_info(ctx: &SocialWrapCtx) -> Vec<u8> {
    label("social-wrap").render(&[
        Seg::Num(ctx.suite),
        Seg::Text(ctx.envelope_id),
        Seg::Text(ctx.envelope_digest),
        Seg::Text(ctx.recipient),
        Seg::Text(ctx.identity_record_id),
        Seg::Text(ctx.key_id),
    ])
}

/// Head of one attachment's **manifest** (`crate::attachment::manifest_bytes`).
///
/// ⛔⛔ **Never published.** The manifest lives inside the parent object's sealed payload, so the
/// envelope encrypts it; it names the file and carries its key.
pub fn social_attachment_domain() -> &'static str {
    domain("social-attachment")
}

/// Head of the commitment that names one attachment's shape (`crate::attachment::manifest_id`).
///
/// ⚡⚡ Kept apart from the manifest because a chunk has to reconstruct it and a chunk cannot know a
/// filename. ⇒ this covers only what both sides hold, and restating any of it stops every chunk of
/// the attachment opening.
pub fn social_attachment_plan_domain() -> &'static str {
    domain("social-attachment-plan")
}

/// Head of one attachment chunk's authenticated data
/// ([`crate::attachment::AttachmentSealer::seal_chunk`]).
///
/// ⛔⛔ **The index lives here and nowhere else.** A chunk carrying its own index could rename itself;
/// asserted by the caller and checked by the cipher, reorder, omission, duplication and a chunk of
/// another file are one refusal.
pub fn social_attachment_chunk_domain() -> &'static str {
    domain("social-attachment-chunk")
}

/// The key one attachment's file key is sealed under, derived from the parent object's content key.
///
/// ⚡ One rule, and the only route a file key ever takes: there is no second wrap to devices and no
/// second recipient set. ⇒ an attachment cannot get a re-keying rule wrong, because it has none.
pub fn social_attachment_wrap_info(
    envelope_id: &str,
    attachment_id: &str,
    manifest_id: &str,
) -> Vec<u8> {
    label("social-attachment-wrap").render(&[
        Seg::Text(envelope_id),
        Seg::Text(attachment_id),
        Seg::Text(manifest_id),
    ])
}

/// Head of the authenticated data of one attachment's file-key wrap.
///
/// ⛔⛔ **It names the drawn nonce the wrap used.** A fixed nonce here was sound only for as long as
/// the wrapping key sealed one message in its whole life — and the wrapping key is derived from
/// coordinates a caller could restate, so *one message* was a caller's promise rather than a
/// property. ⇒ the nonce is drawn, published inside the manifest, and bound here.
pub fn social_attachment_key_domain() -> &'static str {
    domain("social-attachment-key")
}

/// The coordinates one content-key wrap is bound to — see [`social_wrap_info`].
///
/// ⓘ Every field is either published or the recipient's own knowledge about itself. That is a
/// requirement and not an observation: a recipient has to derive this **before** it holds the content
/// key, so anything private in here would have to be published to be usable.
pub struct SocialWrapCtx<'a> {
    /// The cipher suite's closed-enum tag.
    pub suite: u64,
    /// The envelope's per-envelope drawn locator.
    pub envelope_id: &'a str,
    /// Base64 SHA-256 over the envelope's routing bytes and its sealed private header.
    pub envelope_digest: &'a str,
    /// The recipient account.
    pub recipient: &'a str,
    /// The identity record the recipient's device list was read from.
    pub identity_record_id: &'a str,
    /// The addressed device key id.
    pub key_id: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A length-prefixed text field, written out by hand rather than through the encoder — so these
    /// tests fail if the encoder changes, instead of agreeing with it.
    fn f(s: &str) -> Vec<u8> {
        let mut out = (s.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(s.as_bytes());
        out
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    const CHAN: ChannelIdentity = ChannelIdentity {
        founded_by: "did:plc:alice",
        channel_id: "chan",
    };

    #[test]
    fn a_fixed_label_is_its_head_verbatim() {
        assert_eq!(channel_name_key_info(), b"wisy|v5|channel-name");
        assert_eq!(self_index_key_info(), b"wisy|v5|self-index");
        assert_eq!(
            acceptance_checkpoint_info(),
            b"wisy|v5|acceptance-checkpoint"
        );
        assert_eq!(
            space_authority_checkpoint_info(),
            b"wisy|v5|space-authority-checkpoint"
        );
        assert_eq!(epoch_ref_key_info(), b"wisy|v5|epoch-ref-key");
        assert_eq!(
            identity_signing_seed_info(),
            b"wisy|v5|identity-signing-seed"
        );
        assert_eq!(device_mlkem_seed_info(), b"wisy|v5|device-mlkem-seed");
        assert_eq!(vault_mlkem_seed_info(), b"wisy|v5|vault-mlkem-seed");
        assert_eq!(archive_ref_key_info(), b"wisy|v5|archive-ref-key");
        assert_eq!(archive_wrap_info(), b"wisy|v5|archive-wrap");
        assert_eq!(message_key_info(), b"wisy|v5|msg-key");
        assert_eq!(message_next_info(), b"wisy|v5|msg-next");
    }

    #[test]
    fn the_two_epoch_ref_purposes_are_two_rows() {
        // ⚠⚠ The collision the rename would have created. Both were called `epoch-ref`: one is the
        // HKDF sub-key that seals a public epoch record's channel reference, the other is the head of
        // the plaintext it seals. Under one name a later change to either would have moved both.
        assert_ne!(epoch_ref_key_info().as_slice(), b"wisy|v5|epoch-ref-body");
        assert_eq!(epoch_ref_body_domain(), "wisy|v5|epoch-ref-body");
    }

    #[test]
    fn every_head_belongs_to_exactly_one_row() {
        // ⚡⚡ The property the two kinds share, and the reason they are one list. A fixed HKDF label is
        // written verbatim and a transcript head length-prefixed, so a shared string would not collide
        // *today* — it would be one name for two purposes, waiting for the day either is written
        // differently. `epoch-ref` was that name.
        for (i, a) in LABELS.iter().enumerate() {
            for b in &LABELS[i + 1..] {
                assert_ne!(a.head, b.head, "{} and {} share a head", a.name, b.name);
            }
        }
    }

    #[test]
    fn no_head_carries_a_retired_brand_token() {
        // ⚠ The rename is a fact about every row, not about the ten that happened to move. ⓘ It is the
        // PROTOCOL token. NSIDs are published record names and are not in here — which is why moving
        // the record authority to `network.wisy.*`, and then to `network.wisy.alpha.*`, left every
        // head below untouched.
        for spec in LABELS {
            assert!(
                spec.head.starts_with("wisy|v5|"),
                "{} still reads {}",
                spec.name,
                spec.head
            );
        }
    }

    #[test]
    fn a_transcript_row_read_as_a_label_is_a_fault() {
        // ⓘ The two kinds are one list, so the lookup is what keeps them apart — and reading a
        // signing domain as HKDF `info` would be a key derived under a string nothing else derives
        // under, which is silent rather than wrong-looking.
        assert_eq!(
            row("member-set", Feeds::Transcript).head,
            "wisy|v5|member-set"
        );
    }

    #[test]
    #[should_panic(expected = "member-set is a Transcript row, read as Hkdf")]
    fn a_transcript_row_cannot_be_rendered_as_a_label() {
        label("member-set").render(&[]);
    }

    #[test]
    fn a_parameterised_label_is_a_canonical_transcript() {
        // Spelled out to the byte: the head as a length-prefixed field, then one field per segment.
        let mut want = vec![19u8, 0, 0, 0];
        want.extend_from_slice(b"wisy|v5|channel-tag");
        want.extend_from_slice(&[13, 0, 0, 0]);
        want.extend_from_slice(b"did:plc:alice");
        want.extend_from_slice(&[4, 0, 0, 0, b'c', b'h', b'a', b'n']);
        assert_eq!(channel_tag_info(&CHAN), want);

        // ⚡ A channel is two fields wherever one is named (D10) — including the three labels whose
        // channel id is also the derivation's own ikm or salt.
        assert_eq!(
            channel_ref_info(&CHAN),
            cat(&[f("wisy|v5|channel-ref"), f("did:plc:alice"), f("chan")])
        );
        assert_eq!(
            invitee_ref_info(&CHAN),
            cat(&[f("wisy|v5|invitee-ref"), f("did:plc:alice"), f("chan")])
        );
        assert_eq!(
            archive_ref_info(&CHAN),
            cat(&[f("wisy|v5|archive-ref"), f("did:plc:alice"), f("chan")])
        );
        assert_eq!(
            message_chain_info("ep1", "did:plc:bob", "dev1"),
            cat(&[
                f("wisy|v5|msg-chain"),
                f("ep1"),
                f("did:plc:bob"),
                f("dev1"),
            ])
        );
    }

    #[test]
    fn a_number_has_exactly_one_form() {
        // ⚡ Eight bytes little-endian, never the decimal string — so no implementation can pad, sign,
        // or locale-format a counter into a different key.
        let mut want = f("wisy|v5|device-ecdh-scalar");
        want.extend_from_slice(&7u64.to_le_bytes());
        assert_eq!(device_ecdh_scalar_info(7), want);
    }

    #[test]
    fn a_separator_can_no_longer_shift_a_boundary() {
        // ⚡⚡ The reason the check is gone rather than centralised. Under the old form both of these
        // rendered `…|a|b|c`; a `|` in a segment had to be refused because it was one input
        // impersonating two. Now the two are simply different byte strings, and neither is refused.
        let left = channel_ref_info(&ChannelIdentity::new("a|b", "c"));
        let right = channel_ref_info(&ChannelIdentity::new("a", "b|c"));
        assert_ne!(left, right);

        // And the same holds for every parameterised, all-text label at once.
        for spec in LABELS
            .iter()
            .filter(|l| l.inputs.len() >= 2 && l.inputs.iter().all(|i| i.kind == Kind::Text))
        {
            let mut first: Vec<Seg> = spec.inputs.iter().map(|_| Seg::Text("x")).collect();
            let mut second = first.clone();
            first[0] = Seg::Text("a|b");
            first[1] = Seg::Text("c");
            second[0] = Seg::Text("a");
            second[1] = Seg::Text("b|c");
            assert_ne!(
                spec.render(&first),
                spec.render(&second),
                "{} lets a boundary move",
                spec.name
            );
        }
    }

    #[test]
    fn absent_and_empty_are_different_statements() {
        // ⚠⚠ The genesis case. `None` at height 1 is a claim; `Some("")` is a different one, and under
        // the old form they were the same bytes — which is why one of them had to be refused.
        let genesis = epoch_key_commit_info(&EpochKeyCommitCtx {
            channel: CHAN,
            epoch_number: 1,
            previous_branch_id: None,
            member_set_hash: "msh",
        })
        .unwrap();
        let empty = epoch_key_commit_info(&EpochKeyCommitCtx {
            channel: CHAN,
            epoch_number: 1,
            previous_branch_id: Some(""),
            member_set_hash: "msh",
        })
        .unwrap();
        assert_ne!(genesis, empty);

        assert_eq!(
            genesis,
            cat(&[
                f("wisy|v5|epoch-key-commit"),
                f("did:plc:alice"),
                f("chan"),
                1u64.to_le_bytes().to_vec(),
                vec![0],
                f("msh"),
            ])
        );
    }

    #[test]
    fn a_height_above_genesis_must_name_its_predecessor() {
        // ⓘ The rule the encoding cannot supply: a missing statement stays missing however it is framed.
        assert!(epoch_key_commit_info(&EpochKeyCommitCtx {
            channel: CHAN,
            epoch_number: 2,
            previous_branch_id: None,
            member_set_hash: "msh",
        })
        .is_err());
    }

    #[test]
    fn the_wrap_label_carries_its_whole_context() {
        // ⓘ There is one wrap label now. v3 bound the plaintext channel and v4 the member's DID; both
        // addressed an identity, which is the recipient protocol 5 replaced, so they ship nothing and
        // are gone rather than deprecated — a label kept past its use is a label something can still
        // derive under.
        assert_eq!(
            epoch_wrap_info_v5(&EpochWrapCtxV5 {
                epoch_key_commitment: "commit-of-the-root",
                epoch_id: "chan_epoch_5",
                key_id: "bob-laptop-key",
                created_by: "did:plc:alice",
            }),
            cat(&[
                f("wisy|v5|epoch-wrap"),
                f("commit-of-the-root"),
                f("chan_epoch_5"),
                f("bob-laptop-key"),
                f("did:plc:alice"),
            ])
        );
    }

    #[test]
    fn the_vault_labels_are_distinct_from_the_device_ones() {
        // ⚡ The device key and the vault key are the same construction over different seeds; what makes
        // them different *keys* is these four strings, so a copy-paste between them is not a typo but a
        // key hierarchy collapsing.
        assert_eq!(
            vault_ecdh_scalar_info(0),
            cat(&[f("wisy|v5|vault-ecdh-scalar"), 0u64.to_le_bytes().to_vec()])
        );
        assert_ne!(vault_mlkem_seed_info(), device_mlkem_seed_info());
        assert_ne!(vault_ecdh_scalar_info(0), device_ecdh_scalar_info(0));
        assert_ne!(identity_ecdh_scalar_info(0), device_ecdh_scalar_info(0));
        assert_ne!(identity_ecdh_scalar_info(0), vault_ecdh_scalar_info(0));
    }

    #[test]
    fn every_registered_name_is_unique() {
        // ⚡ Two rows with one name would make `label()` return whichever came first, and the second
        // label would silently be the first one — a key hierarchy collapsing by a copy-paste, which is
        // the failure the registry exists to make impossible rather than merely unlikely.
        for (i, a) in LABELS.iter().enumerate() {
            for b in &LABELS[i + 1..] {
                assert_ne!(a.name, b.name, "duplicate registry name: {}", a.name);
            }
        }
    }

    #[test]
    fn no_two_labels_can_render_to_the_same_bytes() {
        // ⚠⚠ The heads are the domain separation, and this is the property they exist for, stated
        // directly instead of through the shapes that used to threaten it.
        //
        // ⓘ It replaces a test asserting that no head was another head **plus a segment** — the one
        // collision distinct heads did not rule out, because `…|archive` rendered with `"ref"` *was*
        // `…|archive|ref`. Framing retires it: a parameterised label writes its head as a
        // self-delimiting field, and a fixed label writes text with no NUL in it, so distinct heads now
        // imply distinct bytes and a fixed label can never read as a framed one. The rule is not
        // dropped, it is discharged by construction — which is why this test quantifies over renders
        // rather than over heads.
        let mut seen: Vec<(&str, Vec<u8>)> = Vec::new();
        for spec in LABELS {
            let segs: Vec<Seg> = spec
                .inputs
                .iter()
                .map(|i| match i.kind {
                    Kind::Text => Seg::Text("x"),
                    Kind::U64 => Seg::Num(0),
                    Kind::OptionalText => Seg::OptText(Some("x")),
                })
                .collect();
            let bytes = spec.render(&segs);
            for (name, other) in &seen {
                assert_ne!(&bytes, other, "{} and {} render alike", spec.name, name);
            }
            seen.push((spec.name, bytes));
        }
    }

    #[test]
    fn a_framed_render_can_never_be_read_as_a_fixed_label() {
        // ⓘ Why the two forms can coexist without a mode flag: a framed render begins with a u32 length
        // of a short head, so its second byte is 0, and no head is text containing a NUL.
        for spec in LABELS {
            if spec.inputs.is_empty() {
                assert!(!spec.head.as_bytes().contains(&0), "{}", spec.name);
            } else {
                assert!(spec.head.len() < 256, "{} head is too long", spec.name);
            }
        }
    }

    #[test]
    fn every_row_is_described() {
        // ⓘ The registry is meant to be what a fifth binding is written from, so a row with no purpose
        // or an unnamed input is a row that does not do its job.
        for spec in LABELS {
            assert!(!spec.name.is_empty());
            assert!(!spec.head.is_empty());
            assert!(!spec.purpose.is_empty(), "{} has no purpose", spec.name);
            assert!(spec.introduced_in >= 1, "{} has no version", spec.name);
            for input in spec.inputs {
                assert!(!input.name.is_empty(), "{} has an unnamed input", spec.name);
            }
            if let Some(gone) = spec.retired_in {
                assert!(
                    gone >= spec.introduced_in,
                    "{} was retired before it existed",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn a_retired_head_keeps_its_reservation_and_loses_its_accessor() {
        // ⛔⛔ **The row is why the name cannot come back.** `gate-wrap` derived the wrapping key for an
        // epoch key addressed to a channel's gate — the v4 arrangement D32.1a reversed, where passing a
        // gate bought the history. Deleting the row would have freed the string, and a later version
        // reusing it for different bytes is the collision domain separation exists to prevent: new to
        // this build, old to a record somebody stored.
        //
        // ⚡ So it is pinned and unusable at once. The pin is this list; the unusability is that no
        // accessor renders it, which the module's `pub(crate) render` makes structural rather than a
        // convention — an outside caller has no route to a head at all, and this crate has no function
        // that takes this one.
        let retired = row("gate-wrap", Feeds::Hkdf);
        assert_eq!(retired.retired_in, Some(5));
        assert_eq!(retired.head, "wisy|v5|gate-wrap");
        assert!(
            retired.purpose.starts_with("RETIRED"),
            "a retired row must say so where a binding author reads it"
        );
    }

    #[test]
    #[should_panic(expected = "takes 3 segments, given 1")]
    fn too_few_segments_is_a_fault_and_not_a_shorter_label() {
        // ⚠⚠ The failure that would otherwise be silent: the render is well-formed, and wrong. ⓘ And
        // it is exactly the shape a caller passing a bare channel id would produce now that a channel
        // is two fields — half an identity renders as a shorter, perfectly valid transcript.
        label("gate-wrap").render(&[Seg::Text("c")]);
    }

    #[test]
    #[should_panic(expected = "takes 2 segments, given 3")]
    fn too_many_segments_is_a_fault() {
        label("channel-tag").render(&[Seg::Text("f"), Seg::Text("c"), Seg::Text("e")]);
    }

    #[test]
    #[should_panic(expected = "epochNumber is U64")]
    fn a_segment_of_the_wrong_kind_is_a_fault() {
        // ⓘ Read off `epoch-key-commit` since D64 emptied the wrap label of numbers: its context is
        // four texts now, because the commitment it takes carries the height it used to state.
        label("epoch-key-commit").render(&[
            Seg::Text("did:plc:alice"),
            Seg::Text("chan"),
            Seg::Text("5"),
            Seg::OptText(Some("bafy-four")),
            Seg::Text("hash"),
        ]);
    }

    #[test]
    #[should_panic(expected = "previousBranchId is OptionalText")]
    fn an_optional_segment_given_as_plain_text_is_a_fault() {
        // ⓘ The kind that replaced the enum as the interesting one. `Text("x")` and `OptText(Some("x"))`
        // are different bytes by one tag byte, so passing the first where the second belongs would be a
        // silently different key rather than a compile error — the arity failure's quieter sibling.
        label("epoch-key-commit").render(&[
            Seg::Text("did:plc:alice"),
            Seg::Text("chan"),
            Seg::Num(1),
            Seg::Text("bafy"),
            Seg::Text("msh"),
        ]);
    }
}
