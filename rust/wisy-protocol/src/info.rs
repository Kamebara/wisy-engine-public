//! Domain-separated HKDF `info` labels, and the registry that is the only place they exist.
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
//! ⚠ **Provisional brand token.** The literals below still begin with `shadowcaster` where they
//! shipped that way. Renaming that token to the `wisy` namespace is part of the protocol-5 break and
//! is made in **one move** with the KAT re-pin — never piecemeal, and never one label at a time.
//! ⓘ The registry is what makes that move a diff in one column instead of a search across six files.
//!
//! ⬜ **Not yet in the registry:** the signing-transcript domains in [`crate::wire`]. They are the same
//! class of thing — a constant string two implementations must agree on byte for byte — and since both
//! now go through [`crate::framing`] the difference is only which function consumes the bytes. They
//! join the registry with the KATs, in this phase.

use crate::framing::transcript;
use wisy_crypto::error::{CryptoError, Result};

/// What one segment of a label carries. This is the part of the registry a fifth binding is written
/// from: the name alone does not say whether `epochNumber` is a decimal string or eight bytes, or
/// whether `previousBundleCid` may be absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Free-form text — a DID, an rkey, a channel id, a Base64 hash. Framed as `len ‖ utf8`.
    Text,
    /// A number. Framed as 8 bytes little-endian, so no implementation's decimal formatting can differ.
    U64,
    /// Text that may be absent. Framed as a tag byte then the value — so **absent and empty are
    /// different statements**, which is the whole reason the kind exists (see [`EpochKeyCommitCtx`]).
    OptionalText,
    /// Text drawn from a fixed set of canonical tokens, listed here. Framed as [`Kind::Text`]; what the
    /// kind adds is that the set is *published* rather than hidden in whichever function builds it.
    Enum(&'static [&'static str]),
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
const fn token(name: &'static str, allowed: &'static [&'static str]) -> InputSpec {
    InputSpec {
        name,
        kind: Kind::Enum(allowed),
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
    /// A [`Kind::Enum`] value. Asserted to be one of the row's registered tokens.
    Token(&'a str),
}

/// One row of the label registry: what the string is, what it is for, and what goes into it.
#[derive(Clone, Copy, Debug)]
pub struct Label {
    /// Stable name, for looking the row up and for naming its known-answer test.
    pub name: &'static str,
    /// The literal head — the whole label when `inputs` is empty, otherwise the first framed field.
    pub head: &'static str,
    /// One line on what the derived key is for.
    pub purpose: &'static str,
    /// The interpolated segments, in order, named and typed. Empty for a fixed label.
    pub inputs: &'static [InputSpec],
    /// The protocol version this label was introduced in.
    pub introduced_in: u16,
}

impl Label {
    /// Render this label with `segs`.
    ///
    /// ⚠⚠ **Panics** if the segments do not match [`Label::inputs`] in count, in kind, or — for a
    /// [`Kind::Enum`] — in registered token. All three are statements about the *caller*, not about a
    /// person's input: nothing a peer or a server can send reaches this function, so a mismatch is a
    /// build-time fault and returning a `Result` would only give it somewhere to be ignored.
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
                (Seg::Token(t), Kind::Enum(allowed)) => {
                    assert!(
                        allowed.contains(t),
                        "label {}: {t:?} is not a registered token for {}",
                        self.name,
                        spec.name
                    );
                    w.text(t)
                }
                _ => panic!(
                    "label {}: {} is {:?}, given {seg:?}",
                    self.name, spec.name, spec.kind
                ),
            };
        }
        w.into_bytes()
    }
}

/// Every HKDF `info` label in the protocol, in one list.
///
/// ⚠⚠ **A label added anywhere else is a label no binding can be written from and no KAT covers.** The
/// accessors below are the public surface; this is the source they render from.
pub const LABELS: &[Label] = &[
    Label {
        name: "epoch-wrap-v3",
        head: "shadowcaster|v3|epoch-wrap",
        purpose: "epoch-key wrap addressed to a member identity, bound to the plaintext channel",
        inputs: &[
            text("channelId"),
            text("epochId"),
            num("epochNumber"),
            text("memberDid"),
            text("createdBy"),
            token("suite", SUITES),
        ],
        introduced_in: 3,
    },
    Label {
        name: "epoch-wrap-v4",
        head: "shadowcaster|v4|epoch-wrap",
        purpose: "epoch-key wrap addressed to a member identity, bound to the opaque bundle rkey",
        inputs: &[
            text("bundleRkey"),
            num("epochNumber"),
            text("memberDid"),
            text("createdBy"),
            token("suite", SUITES),
        ],
        introduced_in: 4,
    },
    Label {
        name: "epoch-wrap-v5",
        head: "wisy|v5|epoch-wrap",
        purpose: "epoch-key wrap addressed to a device key",
        inputs: &[
            text("bundleRkey"),
            num("epochNumber"),
            text("keyId"),
            text("createdBy"),
        ],
        introduced_in: 5,
    },
    Label {
        name: "epoch-key-commit",
        head: "wisy|v5|epoch-key-commit",
        purpose: "published commitment to an epoch root, bound to the place it belongs to",
        inputs: &[
            text("channelId"),
            num("epochNumber"),
            opt_text("previousBundleCid"),
            text("memberSetHash"),
        ],
        introduced_in: 5,
    },
    Label {
        name: "gate-wrap",
        head: "shadowcaster|v3|gate-wrap",
        purpose: "epoch-key wrap addressed to a channel's join-policy gate",
        inputs: &[text("channelId"), text("epochId")],
        introduced_in: 3,
    },
    Label {
        name: "channel-tag",
        head: "shadowcaster|v1|channel-tag",
        purpose: "per-epoch opaque channel pseudonym, keyed on the epoch key (members only)",
        inputs: &[text("channelId")],
        introduced_in: 1,
    },
    Label {
        name: "channel-ref",
        head: "shadowcaster|v1|channel-ref",
        purpose: "per-channel opaque reference, derivable by anyone who knows the channel id",
        inputs: &[],
        introduced_in: 1,
    },
    Label {
        name: "invitee-ref",
        head: "shadowcaster|v1|invitee-ref",
        purpose: "opaque per-(channel, invitee) reference keeping the invitation graph closed",
        inputs: &[],
        introduced_in: 1,
    },
    Label {
        name: "channel-name",
        head: "shadowcaster|v1|channel-name",
        purpose: "key that seals a channel's display fields, derived from the channel id",
        inputs: &[],
        introduced_in: 1,
    },
    Label {
        name: "self-index",
        head: "shadowcaster|v1|self-index",
        purpose: "identity-derived key that seals a member's own channel index",
        inputs: &[],
        introduced_in: 1,
    },
    Label {
        name: "epoch-ref",
        head: "shadowcaster|v1|epoch-ref",
        purpose: "epoch-key subkey that seals the channel reference on a public epoch record",
        inputs: &[],
        introduced_in: 1,
    },
    Label {
        name: "mlkem-independent-seed",
        head: "shadowcaster|v2|mlkem768-independent-seed",
        purpose:
            "identity ML-KEM seed, keyed on a dedicated root so it is independent of the scalar",
        inputs: &[],
        introduced_in: 2,
    },
    Label {
        name: "signing-seed",
        head: "shadowcaster-signing-seed-v1",
        purpose: "identity Ed25519 signing seed, separate from the ECDH key",
        inputs: &[],
        introduced_in: 1,
    },
    Label {
        name: "device-mlkem-seed",
        head: "wisy|v5|device-mlkem-seed",
        purpose: "ML-KEM half of a device key, from that device's stored seed",
        inputs: &[],
        introduced_in: 5,
    },
    Label {
        name: "device-ecdh-scalar",
        head: "wisy|v5|device-ecdh-scalar",
        purpose:
            "P-256 half of a device key; the counter makes a rejected draw's retry deterministic",
        inputs: &[num("counter")],
        introduced_in: 5,
    },
    Label {
        name: "vault-mlkem-seed",
        head: "wisy|v5|vault-mlkem-seed",
        purpose: "ML-KEM half of the archival key, from the DNA's vaultSeed",
        inputs: &[],
        introduced_in: 5,
    },
    Label {
        name: "vault-ecdh-scalar",
        head: "wisy|v5|vault-ecdh-scalar",
        purpose: "P-256 half of the archival key, with the same rejection counter",
        inputs: &[num("counter")],
        introduced_in: 5,
    },
    Label {
        name: "archive-ref-key",
        head: "wisy|v5|archive-ref-key",
        purpose:
            "the archive's pointer sub-key: enough to write and find an entry, never to read one",
        inputs: &[],
        introduced_in: 5,
    },
    Label {
        name: "archive-ref",
        head: "wisy|v5|archive-ref",
        purpose: "one channel's opaque archive reference — the rkey prefix deletion lists by",
        inputs: &[text("channelId")],
        introduced_in: 5,
    },
    Label {
        name: "archive-wrap",
        head: "wisy|v5|archive-wrap",
        purpose: "the wrap sealing one archived epoch to the vault key",
        inputs: &[],
        introduced_in: 5,
    },
    Label {
        name: "msg-chain",
        head: "shadowcaster|v2|msgchain",
        purpose: "chainKey[0] of one (epoch, sender, device) message ratchet, from the epoch root",
        inputs: &[text("epochId"), text("senderDid"), text("deviceId")],
        introduced_in: 2,
    },
    Label {
        name: "msg-key",
        head: "shadowcaster|v2|msgkey",
        purpose: "chainKey[i] -> the AES-256-GCM key for that position",
        inputs: &[],
        introduced_in: 2,
    },
    Label {
        name: "msg-next",
        head: "shadowcaster|v2|msgnext",
        purpose: "chainKey[i] -> chainKey[i+1]",
        inputs: &[],
        introduced_in: 2,
    },
];

/// The two wrapping suites a v3/v4 member wrap can be built with.
///
/// ⓘ Published here rather than left inside [`suite`] because the registry is meant to be enough to
/// write a binding from, and *"one of exactly these two spellings"* is part of the label. ⚠ Both rows
/// that use it are the identity-keyed wrap paths protocol 5 removes — a device wrap is always hybrid
/// ([`epoch_wrap_info_v5`]) — so [`Kind::Enum`] is expected to leave with them rather than linger as a
/// kind nothing has.
const SUITES: &[&str] = &["ecdh", "hybrid"];

/// Look a label up by [`Label::name`]. Panics if the name is not registered, which is a build-time
/// fact rather than a runtime one — every caller below passes a literal that a test asserts exists.
fn label(name: &'static str) -> &'static Label {
    match LABELS.iter().find(|l| l.name == name) {
        Some(l) => l,
        None => panic!("unregistered label: {name}"),
    }
}

/// Context passed to [`epoch_wrap_info_v3`].
pub struct EpochWrapCtx<'a> {
    /// Channel identifier (rkey / invite secret).
    pub channel_id: &'a str,
    /// Epoch identifier.
    pub epoch_id: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// DID of the member this wrap is addressed to.
    pub member_did: &'a str,
    /// DID of the provisioner who produced the wrap.
    pub created_by: &'a str,
    /// Whether the wrapping key includes the ML-KEM shared secret.
    pub hybrid: bool,
}

/// Context passed to [`epoch_wrap_info_v4`] (metadata-privacy variant, bound to the opaque rkey).
pub struct EpochWrapCtxV4<'a> {
    /// Opaque, unique record rkey of the signed bundle.
    pub bundle_rkey: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// DID of the member this wrap is addressed to.
    pub member_did: &'a str,
    /// DID of the provisioner who produced the wrap.
    pub created_by: &'a str,
    /// Whether the wrapping key includes the ML-KEM shared secret.
    pub hybrid: bool,
}

fn suite(hybrid: bool) -> &'static str {
    if hybrid {
        "hybrid"
    } else {
        "ecdh"
    }
}

/// Member epoch-key wrap, v3 — binds channel, epoch, member, and provisioner.
pub fn epoch_wrap_info_v3(ctx: &EpochWrapCtx) -> Vec<u8> {
    label("epoch-wrap-v3").render(&[
        Seg::Text(ctx.channel_id),
        Seg::Text(ctx.epoch_id),
        Seg::Num(ctx.epoch_number),
        Seg::Text(ctx.member_did),
        Seg::Text(ctx.created_by),
        Seg::Token(suite(ctx.hybrid)),
    ])
}

/// Member epoch-key wrap, v4 — binds the opaque bundle rkey instead of the plaintext channel/epoch.
pub fn epoch_wrap_info_v4(ctx: &EpochWrapCtxV4) -> Vec<u8> {
    label("epoch-wrap-v4").render(&[
        Seg::Text(ctx.bundle_rkey),
        Seg::Num(ctx.epoch_number),
        Seg::Text(ctx.member_did),
        Seg::Text(ctx.created_by),
        Seg::Token(suite(ctx.hybrid)),
    ])
}

/// Context passed to [`epoch_wrap_info_v5`] — the wrap is addressed to a **device key**, not a person.
pub struct EpochWrapCtxV5<'a> {
    /// Opaque, unique record rkey of the signed bundle.
    pub bundle_rkey: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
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
        Seg::Text(ctx.bundle_rkey),
        Seg::Num(ctx.epoch_number),
        Seg::Text(ctx.key_id),
        Seg::Text(ctx.created_by),
    ])
}

/// Context passed to [`epoch_key_commit_info`] (manifest item 11).
pub struct EpochKeyCommitCtx<'a> {
    /// Channel identifier. Stops a commitment being valid in another channel.
    pub channel_id: &'a str,
    /// Monotonic epoch number. `1` is the genesis epoch, and the only height that may cite no
    /// predecessor bundle.
    pub epoch_number: u64,
    /// Content address of the bundle this epoch follows; `None` **only** at genesis.
    ///
    /// ⚠⚠ **This is what closes the contested height.** Without it two rival records at height `N`
    /// commit over identical inputs, and *"a number is not an identifier"* would defeat the very check
    /// that was added to enforce it.
    pub previous_bundle_cid: Option<&'a str>,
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
/// different bytes by construction, so the refusal has lost its reason and goes. ⓘ An empty cid is
/// still a bad cid; it is simply not this function's to know, the same way the engine carries
/// `previousBundleCid` everywhere else without being able to check it.
pub fn epoch_key_commit_info(ctx: &EpochKeyCommitCtx) -> Result<Vec<u8>> {
    if ctx.previous_bundle_cid.is_none() && ctx.epoch_number != 1 {
        return Err(CryptoError::InvalidInput);
    }
    Ok(label("epoch-key-commit").render(&[
        Seg::Text(ctx.channel_id),
        Seg::Num(ctx.epoch_number),
        Seg::OptText(ctx.previous_bundle_cid),
        Seg::Text(ctx.member_set_hash),
    ]))
}

/// Epoch-key wrap addressed to a channel's join-policy gate (question-gate pseudo-member).
pub fn gate_wrap_info(channel_id: &str, epoch_id: &str) -> Vec<u8> {
    label("gate-wrap").render(&[Seg::Text(channel_id), Seg::Text(epoch_id)])
}

/// Per-epoch opaque channel pseudonym ("channelTag").
pub fn channel_tag_info(channel_id: &str) -> Vec<u8> {
    label("channel-tag").render(&[Seg::Text(channel_id)])
}

/// Per-channel opaque reference ("channelRef").
pub fn channel_ref_info() -> Vec<u8> {
    label("channel-ref").render(&[])
}

/// Opaque per-(channel, invitee) reference ("inviteeRef").
pub fn invitee_ref_info() -> Vec<u8> {
    label("invitee-ref").render(&[])
}

/// Key that encrypts an invite/secret channel's display fields (channelId-derived).
pub fn channel_name_key_info() -> Vec<u8> {
    label("channel-name").render(&[])
}

/// Identity-derived key that encrypts a member's own channel index (self-discovery).
pub fn self_index_key_info() -> Vec<u8> {
    label("self-index").render(&[])
}

/// Epoch-key-derived subkey that encrypts the channel reference on a public epoch record.
pub fn epoch_ref_info() -> Vec<u8> {
    label("epoch-ref").render(&[])
}

/// Independent ML-KEM seed derivation label — keyed on a dedicated root seed (the HNDL fix). Keeping
/// the `v2` marker distinguishes it from the retired scalar-keyed label so the two can never collide.
pub fn mlkem_independent_seed_info() -> Vec<u8> {
    label("mlkem-independent-seed").render(&[])
}

/// Ed25519 signing-seed derivation label (separate signing keypair, never the ECDH key).
///
/// ⓘ The one label with no `|` in it at all — it predates the convention and the registry records
/// that rather than tidying it, because tidying a label is changing a key.
pub fn signing_seed_info() -> Vec<u8> {
    label("signing-seed").render(&[])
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
pub fn archive_ref_info(channel_id: &str) -> Vec<u8> {
    label("archive-ref").render(&[Seg::Text(channel_id)])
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

/// `chainKey[0]` label for one `(epoch, sender, device)` message ratchet.
pub fn message_chain_info(epoch_id: &str, sender_did: &str, device_id: &str) -> Vec<u8> {
    label("msg-chain").render(&[
        Seg::Text(epoch_id),
        Seg::Text(sender_did),
        Seg::Text(device_id),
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

    #[test]
    fn a_fixed_label_is_its_head_verbatim() {
        assert_eq!(channel_ref_info(), b"shadowcaster|v1|channel-ref");
        assert_eq!(invitee_ref_info(), b"shadowcaster|v1|invitee-ref");
        assert_eq!(channel_name_key_info(), b"shadowcaster|v1|channel-name");
        assert_eq!(self_index_key_info(), b"shadowcaster|v1|self-index");
        assert_eq!(epoch_ref_info(), b"shadowcaster|v1|epoch-ref");
        assert_eq!(
            mlkem_independent_seed_info(),
            b"shadowcaster|v2|mlkem768-independent-seed"
        );
        assert_eq!(signing_seed_info(), b"shadowcaster-signing-seed-v1");
        assert_eq!(device_mlkem_seed_info(), b"wisy|v5|device-mlkem-seed");
        assert_eq!(vault_mlkem_seed_info(), b"wisy|v5|vault-mlkem-seed");
        assert_eq!(archive_ref_key_info(), b"wisy|v5|archive-ref-key");
        assert_eq!(archive_wrap_info(), b"wisy|v5|archive-wrap");
        assert_eq!(message_key_info(), b"shadowcaster|v2|msgkey");
        assert_eq!(message_next_info(), b"shadowcaster|v2|msgnext");
    }

    #[test]
    fn a_parameterised_label_is_a_canonical_transcript() {
        // Spelled out to the byte: the head as a length-prefixed field, then one field per segment.
        let mut want = vec![27u8, 0, 0, 0];
        want.extend_from_slice(b"shadowcaster|v1|channel-tag");
        want.extend_from_slice(&[4, 0, 0, 0, b'c', b'h', b'a', b'n']);
        assert_eq!(channel_tag_info("chan"), want);

        assert_eq!(
            gate_wrap_info("c", "e"),
            cat(&[f("shadowcaster|v3|gate-wrap"), f("c"), f("e")])
        );
        assert_eq!(
            archive_ref_info("chan"),
            cat(&[f("wisy|v5|archive-ref"), f("chan")])
        );
        assert_eq!(
            message_chain_info("ep1", "did:plc:bob", "dev1"),
            cat(&[
                f("shadowcaster|v2|msgchain"),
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
        let left = gate_wrap_info("a|b", "c");
        let right = gate_wrap_info("a", "b|c");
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
            channel_id: "chan",
            epoch_number: 1,
            previous_bundle_cid: None,
            member_set_hash: "msh",
        })
        .unwrap();
        let empty = epoch_key_commit_info(&EpochKeyCommitCtx {
            channel_id: "chan",
            epoch_number: 1,
            previous_bundle_cid: Some(""),
            member_set_hash: "msh",
        })
        .unwrap();
        assert_ne!(genesis, empty);

        assert_eq!(
            genesis,
            cat(&[
                f("wisy|v5|epoch-key-commit"),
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
            channel_id: "chan",
            epoch_number: 2,
            previous_bundle_cid: None,
            member_set_hash: "msh",
        })
        .is_err());
    }

    #[test]
    fn the_wrap_labels_carry_their_whole_context() {
        let ctx = EpochWrapCtx {
            channel_id: "chan1",
            epoch_id: "ep1",
            epoch_number: 2,
            member_did: "did:plc:bob",
            created_by: "did:plc:alice",
            hybrid: true,
        };
        assert_eq!(
            epoch_wrap_info_v3(&ctx),
            cat(&[
                f("shadowcaster|v3|epoch-wrap"),
                f("chan1"),
                f("ep1"),
                2u64.to_le_bytes().to_vec(),
                f("did:plc:bob"),
                f("did:plc:alice"),
                f("hybrid"),
            ])
        );
        let ecdh_ctx = EpochWrapCtx {
            hybrid: false,
            ..ctx
        };
        assert_ne!(epoch_wrap_info_v3(&ecdh_ctx), epoch_wrap_info_v3(&ctx));

        assert_eq!(
            epoch_wrap_info_v4(&EpochWrapCtxV4 {
                bundle_rkey: "3kabc",
                epoch_number: 5,
                member_did: "did:plc:bob",
                created_by: "did:plc:alice",
                hybrid: false,
            }),
            cat(&[
                f("shadowcaster|v4|epoch-wrap"),
                f("3kabc"),
                5u64.to_le_bytes().to_vec(),
                f("did:plc:bob"),
                f("did:plc:alice"),
                f("ecdh"),
            ])
        );

        assert_eq!(
            epoch_wrap_info_v5(&EpochWrapCtxV5 {
                bundle_rkey: "3kabc",
                epoch_number: 5,
                key_id: "bob-laptop-key",
                created_by: "did:plc:alice",
            }),
            cat(&[
                f("wisy|v5|epoch-wrap"),
                f("3kabc"),
                5u64.to_le_bytes().to_vec(),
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
                    Kind::Enum(allowed) => Seg::Token(allowed[0]),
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
        // ⓘ The registry is meant to be what a fifth binding is written from, so a row with no purpose,
        // an unnamed input, or an enum with no published tokens is a row that does not do its job.
        for spec in LABELS {
            assert!(!spec.name.is_empty());
            assert!(!spec.head.is_empty());
            assert!(!spec.purpose.is_empty(), "{} has no purpose", spec.name);
            assert!(spec.introduced_in >= 1, "{} has no version", spec.name);
            for input in spec.inputs {
                assert!(!input.name.is_empty(), "{} has an unnamed input", spec.name);
                if let Kind::Enum(allowed) = input.kind {
                    assert!(
                        !allowed.is_empty(),
                        "{}: {} is an enum with no tokens",
                        spec.name,
                        input.name
                    );
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "takes 2 segments, given 1")]
    fn too_few_segments_is_a_fault_and_not_a_shorter_label() {
        // ⚠⚠ The failure that would otherwise be silent: the render is well-formed, and wrong.
        label("gate-wrap").render(&[Seg::Text("c")]);
    }

    #[test]
    #[should_panic(expected = "takes 1 segments, given 2")]
    fn too_many_segments_is_a_fault() {
        label("channel-tag").render(&[Seg::Text("c"), Seg::Text("e")]);
    }

    #[test]
    #[should_panic(expected = "epochNumber is U64")]
    fn a_segment_of_the_wrong_kind_is_a_fault() {
        label("epoch-wrap-v5").render(&[
            Seg::Text("3kabc"),
            Seg::Text("5"),
            Seg::Text("key"),
            Seg::Text("did:plc:alice"),
        ]);
    }

    #[test]
    #[should_panic(expected = "not a registered token")]
    fn an_unregistered_token_is_a_fault() {
        label("epoch-wrap-v3").render(&[
            Seg::Text("chan"),
            Seg::Text("ep"),
            Seg::Num(1),
            Seg::Text("did:plc:bob"),
            Seg::Text("did:plc:alice"),
            Seg::Token("quantum"),
        ]);
    }
}
