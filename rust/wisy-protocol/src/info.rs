//! Domain-separated HKDF `info` strings, and the registry that is the only place they exist.
//!
//! Every derived key in the protocol is bound to a distinct context string so that a key produced
//! for one purpose can never be replayed for another (a member wrap can't become a gate wrap, a
//! channel tag can't help derive a content key, and so on). These strings are **on the wire** — they
//! must be byte-for-byte identical on the producing and consuming side, and across web, mobile, and
//! CLI.
//!
//! ⚡⚡ **The registry is not a table beside the labels; it is where the labels are.** Manifest item 10
//! asks for *label · purpose · inputs · introduced-in, as a table a fifth binding could be written
//! from* — and a table written beside the functions is a second list of the same things, which is the
//! argument D42 makes against a separate policy record, one level down. So [`LABELS`] holds the
//! literal text and every accessor renders **from its entry**: a label cannot exist without a registry
//! row, because the row is the label.
//!
//! ⚡ **Two properties fall out of rendering in one place, and both were per-label prose before:**
//!
//! - **Arity.** `inputs` is checked against the segments actually passed, so the list stops being a
//!   comment. A label rendered with the wrong number of segments is refused rather than silently
//!   producing a different string on one of five implementations.
//! - **Separator-freedom.** The `|` between segments is what makes *n* inputs *n* inputs; one input
//!   containing it is one input impersonating two. That check used to live in exactly one label
//!   ([`epoch_key_commit_info`]) with a note on another saying why it did not need one. It is now a
//!   property of **every** parameterised label, checked once. ⓘ Numeric segments cannot carry a
//!   separator, so they are rendered without asking.
//!
//! ⚠ **Provisional brand token.** The literals below still begin with `shadowcaster` where they
//! shipped that way. Renaming that token to the `wisy` namespace is part of the protocol-5 break and
//! is made in **one move** with the KAT re-pin — never piecemaid, and never one label at a time.
//! ⓘ The registry is what makes that move a diff in one column instead of a search across six files.
//!
//! ⬜ **Not yet in the registry:** the signing-transcript domains in [`crate::wire`]. They are the same
//! class of thing — a constant string two implementations must agree on byte for byte — but they feed
//! a length-prefixed [`crate::wire::Writer`] rather than an HKDF, and moving them is a `wire.rs`
//! change rather than a rendering one. They join it with the KATs, in this phase.

use wisy_crypto::error::{CryptoError, Result};

/// One interpolated segment of a label.
///
/// ⓘ The distinction is not decoration: a [`Seg::Num`] cannot contain the separator, so a label built
/// only from numbers needs no check and no `Result`. The type is what decides that, rather than a
/// judgement made again at each call site.
#[derive(Clone, Copy, Debug)]
pub enum Seg<'a> {
    /// Free-form text — a DID, an rkey, a channel id, a Base64 hash.
    Text(&'a str),
    /// A number.
    Num(u64),
}

/// One row of the label registry: what the string is, what it is for, and what goes into it.
#[derive(Clone, Copy, Debug)]
pub struct Label {
    /// Stable name, for looking the row up and for naming its known-answer test.
    pub name: &'static str,
    /// The literal head — the whole label when `inputs` is empty, otherwise everything before the
    /// first interpolated segment.
    pub head: &'static str,
    /// One line on what the derived key is for.
    pub purpose: &'static str,
    /// The interpolated segments, in order and by name. Empty for a fixed label.
    pub inputs: &'static [&'static str],
    /// The protocol version this label was introduced in.
    pub introduced_in: u16,
}

impl Label {
    /// Render this label with `segs`.
    ///
    /// Errors if the segment count does not match [`Label::inputs`], or if a [`Seg::Text`] contains
    /// the `|` separator.
    pub fn render(&self, segs: &[Seg]) -> Result<Vec<u8>> {
        if segs.len() != self.inputs.len() {
            return Err(CryptoError::InvalidInput);
        }
        for seg in segs {
            if let Seg::Text(text) = seg {
                if text.contains('|') {
                    return Err(CryptoError::InvalidInput);
                }
            }
        }
        Ok(self.write(segs))
    }

    /// Render segments that cannot carry the separator — none at all, or numbers only.
    ///
    /// ⚠ Private on purpose. It is the same rendering with the check skipped **because the types make
    /// the check vacuous**, and exposing it would turn that into a decision a caller can get wrong.
    fn safe(&self, segs: &[Seg]) -> Vec<u8> {
        debug_assert_eq!(segs.len(), self.inputs.len(), "{}: wrong arity", self.name);
        debug_assert!(
            !segs.iter().any(|s| matches!(s, Seg::Text(_))),
            "{}: text segment rendered without a separator check",
            self.name
        );
        self.write(segs)
    }

    fn write(&self, segs: &[Seg]) -> Vec<u8> {
        let mut out = String::from(self.head);
        for seg in segs {
            out.push('|');
            match seg {
                Seg::Text(text) => out.push_str(text),
                Seg::Num(n) => out.push_str(&n.to_string()),
            }
        }
        out.into_bytes()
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
            "channelId",
            "epochId",
            "epochNumber",
            "memberDid",
            "createdBy",
            "suite",
        ],
        introduced_in: 3,
    },
    Label {
        name: "epoch-wrap-v4",
        head: "shadowcaster|v4|epoch-wrap",
        purpose: "epoch-key wrap addressed to a member identity, bound to the opaque bundle rkey",
        inputs: &[
            "bundleRkey",
            "epochNumber",
            "memberDid",
            "createdBy",
            "suite",
        ],
        introduced_in: 4,
    },
    Label {
        name: "epoch-wrap-v5",
        head: "wisy|v5|epoch-wrap",
        purpose: "epoch-key wrap addressed to a device key",
        inputs: &["bundleRkey", "epochNumber", "keyId", "createdBy"],
        introduced_in: 5,
    },
    Label {
        name: "epoch-key-commit",
        head: "wisy|v5|epoch-key-commit",
        purpose: "published commitment to an epoch root, bound to the place it belongs to",
        inputs: &[
            "channelId",
            "epochNumber",
            "previousBundleCid",
            "memberSetHash",
        ],
        introduced_in: 5,
    },
    Label {
        name: "gate-wrap",
        head: "shadowcaster|v3|gate-wrap",
        purpose: "epoch-key wrap addressed to a channel's join-policy gate",
        inputs: &["channelId", "epochId"],
        introduced_in: 3,
    },
    Label {
        name: "channel-tag",
        head: "shadowcaster|v1|channel-tag",
        purpose: "per-epoch opaque channel pseudonym, keyed on the epoch key (members only)",
        inputs: &["channelId"],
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
        inputs: &["counter"],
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
        inputs: &["counter"],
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
        inputs: &["channelId"],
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
        inputs: &["epochId", "senderDid", "deviceId"],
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
pub fn epoch_wrap_info_v3(ctx: &EpochWrapCtx) -> Result<Vec<u8>> {
    label("epoch-wrap-v3").render(&[
        Seg::Text(ctx.channel_id),
        Seg::Text(ctx.epoch_id),
        Seg::Num(ctx.epoch_number),
        Seg::Text(ctx.member_did),
        Seg::Text(ctx.created_by),
        Seg::Text(suite(ctx.hybrid)),
    ])
}

/// Member epoch-key wrap, v4 — binds the opaque bundle rkey instead of the plaintext channel/epoch.
pub fn epoch_wrap_info_v4(ctx: &EpochWrapCtxV4) -> Result<Vec<u8>> {
    label("epoch-wrap-v4").render(&[
        Seg::Text(ctx.bundle_rkey),
        Seg::Num(ctx.epoch_number),
        Seg::Text(ctx.member_did),
        Seg::Text(ctx.created_by),
        Seg::Text(suite(ctx.hybrid)),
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
pub fn epoch_wrap_info_v5(ctx: &EpochWrapCtxV5) -> Result<Vec<u8>> {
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
/// ⓘ **One thing is unproducible here that the registry cannot say for it: an empty predecessor
/// segment at a non-genesis height.** Genesis is a *stated* case, never a silent empty string — so
/// `None` is legal exactly at epoch 1, and `Some("")` is legal nowhere. ⓘ The separator rule that used
/// to be written out beside this one is now [`Label::render`]'s, for every label at once.
pub fn epoch_key_commit_info(ctx: &EpochKeyCommitCtx) -> Result<Vec<u8>> {
    let previous = match (ctx.previous_bundle_cid, ctx.epoch_number) {
        (None, 1) => "",
        (None, _) => return Err(CryptoError::InvalidInput),
        (Some(""), _) => return Err(CryptoError::InvalidInput),
        (Some(cid), _) => cid,
    };
    label("epoch-key-commit").render(&[
        Seg::Text(ctx.channel_id),
        Seg::Num(ctx.epoch_number),
        Seg::Text(previous),
        Seg::Text(ctx.member_set_hash),
    ])
}

/// Epoch-key wrap addressed to a channel's join-policy gate (question-gate pseudo-member).
pub fn gate_wrap_info(channel_id: &str, epoch_id: &str) -> Result<Vec<u8>> {
    label("gate-wrap").render(&[Seg::Text(channel_id), Seg::Text(epoch_id)])
}

/// Per-epoch opaque channel pseudonym ("channelTag").
pub fn channel_tag_info(channel_id: &str) -> Result<Vec<u8>> {
    label("channel-tag").render(&[Seg::Text(channel_id)])
}

/// Per-channel opaque reference ("channelRef").
pub fn channel_ref_info() -> Vec<u8> {
    label("channel-ref").safe(&[])
}

/// Opaque per-(channel, invitee) reference ("inviteeRef").
pub fn invitee_ref_info() -> Vec<u8> {
    label("invitee-ref").safe(&[])
}

/// Key that encrypts an invite/secret channel's display fields (channelId-derived).
pub fn channel_name_key_info() -> Vec<u8> {
    label("channel-name").safe(&[])
}

/// Identity-derived key that encrypts a member's own channel index (self-discovery).
pub fn self_index_key_info() -> Vec<u8> {
    label("self-index").safe(&[])
}

/// Epoch-key-derived subkey that encrypts the channel reference on a public epoch record.
pub fn epoch_ref_info() -> Vec<u8> {
    label("epoch-ref").safe(&[])
}

/// Independent ML-KEM seed derivation label — keyed on a dedicated root seed (the HNDL fix). Keeping
/// the `v2` marker distinguishes it from the retired scalar-keyed label so the two can never collide.
pub fn mlkem_independent_seed_info() -> Vec<u8> {
    label("mlkem-independent-seed").safe(&[])
}

/// Ed25519 signing-seed derivation label (separate signing keypair, never the ECDH key).
///
/// ⓘ The one label with no `|` in it at all — it predates the convention and the registry records
/// that rather than tidying it, because tidying a label is changing a key.
pub fn signing_seed_info() -> Vec<u8> {
    label("signing-seed").safe(&[])
}

/// ML-KEM seed for a **device** key, derived from that device's stored seed.
///
/// ⚠ Already `wisy|v5|`, unlike some labels above: device keys arrive with protocol 5, so there is no
/// v4 form of this derivation to stay byte-compatible with. The rest is renamed in one move with the
/// KAT re-pin (D39 item 10).
pub fn device_mlkem_seed_info() -> Vec<u8> {
    label("device-mlkem-seed").safe(&[])
}

/// P-256 scalar for a **device** key. The counter is in the label so that the retry a rejected draw
/// forces is deterministic, rather than a second, unrecorded source of randomness.
pub fn device_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    label("device-ecdh-scalar").safe(&[Seg::Num(counter as u64)])
}

/// ML-KEM seed for the **vault** key, derived from the DNA's `vaultSeed` (D34, D36).
pub fn vault_mlkem_seed_info() -> Vec<u8> {
    label("vault-mlkem-seed").safe(&[])
}

/// P-256 scalar for the **vault** key, with the same rejection counter a device key uses.
pub fn vault_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    label("vault-ecdh-scalar").safe(&[Seg::Num(counter as u64)])
}

/// The archive's **pointer** sub-key, derived from the `vaultSeed`.
///
/// ⚡⚡ Separated from the vault key pair on purpose: naming an archive entry and opening one are two
/// capabilities, and HKDF already tells them apart. A working device holds this and the two public
/// halves, which is enough to write and to find an entry and not enough to read one — whereas
/// deriving a record key straight from the `vaultSeed` would put the seed itself into ordinary
/// operation, which is the one thing [`crate::archive`] exists to avoid.
pub fn archive_ref_key_info() -> Vec<u8> {
    label("archive-ref-key").safe(&[])
}

/// One channel's opaque archive reference — the rkey prefix that makes deletion a prefix listing.
pub fn archive_ref_info(channel_id: &str) -> Result<Vec<u8>> {
    label("archive-ref").render(&[Seg::Text(channel_id)])
}

/// The wrap that seals one archived epoch to the vault key.
///
/// ⚡ No context segments, and that is not an omission. The sealed payload **names the epoch it is**
/// and the entry's identity signature covers the whole of it, so there is nothing left for a context
/// binding to disambiguate — see [`crate::archive::archive_epoch`]. What the label still does is what
/// every label does: keep a wrap addressed to a device from ever being opened as an archive entry.
pub fn archive_wrap_info() -> Vec<u8> {
    label("archive-wrap").safe(&[])
}

/// `chainKey[0]` label for one `(epoch, sender, device)` message ratchet.
pub fn message_chain_info(epoch_id: &str, sender_did: &str, device_id: &str) -> Result<Vec<u8>> {
    label("msg-chain").render(&[
        Seg::Text(epoch_id),
        Seg::Text(sender_did),
        Seg::Text(device_id),
    ])
}

/// `chainKey[i]` -> the message key for that position.
pub fn message_key_info() -> Vec<u8> {
    label("msg-key").safe(&[])
}

/// `chainKey[i]` -> `chainKey[i+1]`.
pub fn message_next_info() -> Vec<u8> {
    label("msg-next").safe(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: Vec<u8>) -> String {
        String::from_utf8(v).unwrap()
    }

    fn r(v: Result<Vec<u8>>) -> String {
        s(v.unwrap())
    }

    #[test]
    fn wrap_v3_is_byte_exact() {
        let ctx = EpochWrapCtx {
            channel_id: "chan1",
            epoch_id: "ep1",
            epoch_number: 2,
            member_did: "did:plc:bob",
            created_by: "did:plc:alice",
            hybrid: true,
        };
        assert_eq!(
            r(epoch_wrap_info_v3(&ctx)),
            "shadowcaster|v3|epoch-wrap|chan1|ep1|2|did:plc:bob|did:plc:alice|hybrid"
        );
        let ecdh_ctx = EpochWrapCtx {
            hybrid: false,
            ..ctx
        };
        assert!(r(epoch_wrap_info_v3(&ecdh_ctx)).ends_with("|ecdh"));
    }

    #[test]
    fn wrap_v4_is_byte_exact() {
        let ctx = EpochWrapCtxV4 {
            bundle_rkey: "3kabc",
            epoch_number: 5,
            member_did: "did:plc:bob",
            created_by: "did:plc:alice",
            hybrid: false,
        };
        assert_eq!(
            r(epoch_wrap_info_v4(&ctx)),
            "shadowcaster|v4|epoch-wrap|3kabc|5|did:plc:bob|did:plc:alice|ecdh"
        );
    }

    #[test]
    fn fixed_labels_are_byte_exact() {
        assert_eq!(r(gate_wrap_info("c", "e")), "shadowcaster|v3|gate-wrap|c|e");
        assert_eq!(r(channel_tag_info("c")), "shadowcaster|v1|channel-tag|c");
        assert_eq!(s(channel_ref_info()), "shadowcaster|v1|channel-ref");
        assert_eq!(s(invitee_ref_info()), "shadowcaster|v1|invitee-ref");
        assert_eq!(s(channel_name_key_info()), "shadowcaster|v1|channel-name");
        assert_eq!(s(self_index_key_info()), "shadowcaster|v1|self-index");
        assert_eq!(s(epoch_ref_info()), "shadowcaster|v1|epoch-ref");
        assert_eq!(
            s(mlkem_independent_seed_info()),
            "shadowcaster|v2|mlkem768-independent-seed"
        );
        assert_eq!(s(signing_seed_info()), "shadowcaster-signing-seed-v1");
    }

    #[test]
    fn the_message_labels_are_byte_exact() {
        // ⚠ These three moved into the registry from `message.rs`, where they were literals beside the
        // code that used them. The strings are unchanged, and this is what says so.
        assert_eq!(
            r(message_chain_info("ep1", "did:plc:bob", "dev1")),
            "shadowcaster|v2|msgchain|ep1|did:plc:bob|dev1"
        );
        assert_eq!(s(message_key_info()), "shadowcaster|v2|msgkey");
        assert_eq!(s(message_next_info()), "shadowcaster|v2|msgnext");
    }

    #[test]
    fn the_vault_labels_are_byte_exact_and_distinct_from_the_device_ones() {
        // ⚡ The device key and the vault key are the same construction over different seeds; what makes
        // them different *keys* is these four strings, so a copy-paste between them is not a typo but a
        // key hierarchy collapsing.
        assert_eq!(s(vault_mlkem_seed_info()), "wisy|v5|vault-mlkem-seed");
        assert_eq!(s(vault_ecdh_scalar_info(0)), "wisy|v5|vault-ecdh-scalar|0");
        assert_eq!(s(archive_ref_key_info()), "wisy|v5|archive-ref-key");
        assert_eq!(r(archive_ref_info("chan")), "wisy|v5|archive-ref|chan");
        assert_eq!(s(archive_wrap_info()), "wisy|v5|archive-wrap");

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
    fn no_two_labels_share_a_head() {
        // ⚠⚠ The heads are the domain separation. Two purposes sharing one head is the exact thing
        // every label in this file exists to prevent, so it is checked rather than reviewed.
        for (i, a) in LABELS.iter().enumerate() {
            for b in &LABELS[i + 1..] {
                assert_ne!(a.head, b.head, "two purposes share a head: {}", a.head);
            }
        }
    }

    #[test]
    fn no_head_is_another_head_plus_a_segment() {
        // ⚡⚡ Distinct heads are not enough, and the dangerous shape is the specific one: a head that
        // reads as **another head followed by a segment**. `…|archive` and `…|archive|ref` are two rows,
        // but the first one's render of `"ref"` *is* the second one's head — one string, two purposes,
        // which is the single thing every label in this file exists to prevent.
        //
        // ⓘ Written first as *"a head may extend another only across the separator"*, which is this rule
        // upside down, and the test failed on the pair that proves it: `…|archive-ref` and
        // `…|archive-ref-key` share a prefix and can never collide, because a render of the first always
        // puts `|` where the second has `-`. **Extending across the separator is the collision; extending
        // any other way is just a longer name.**
        for a in LABELS {
            for b in LABELS {
                if a.name == b.name {
                    continue;
                }
                if let Some(rest) = b.head.strip_prefix(a.head) {
                    assert!(
                        !rest.starts_with('|'),
                        "{} is {} plus a segment",
                        b.name,
                        a.name
                    );
                }
            }
        }
    }

    #[test]
    fn a_separator_in_a_segment_is_refused_by_every_parameterised_label() {
        // ⚠ One input carrying the separator is one input impersonating two. This used to be checked
        // for `epoch-key-commit` alone, with a note on `archive-ref` explaining why it did not need
        // one; it is now a property of the rendering, so the test is over the registry.
        for spec in LABELS.iter().filter(|l| !l.inputs.is_empty()) {
            let good: Vec<Seg> = spec.inputs.iter().map(|_| Seg::Text("x")).collect();
            assert!(
                spec.render(&good).is_ok(),
                "{} rejects a clean render",
                spec.name
            );

            for i in 0..spec.inputs.len() {
                let mut bad = good.clone();
                bad[i] = Seg::Text("a|b");
                assert!(
                    spec.render(&bad).is_err(),
                    "{} accepted a separator in {}",
                    spec.name,
                    spec.inputs[i]
                );
            }
        }
    }

    #[test]
    fn the_wrong_number_of_segments_is_refused() {
        // ⓘ What makes `inputs` load-bearing rather than documentation. A label rendered with one
        // segment too few produces a shorter string that is still well-formed — and on one of five
        // implementations, that is a key nobody else derives.
        for spec in LABELS {
            let right: Vec<Seg> = spec.inputs.iter().map(|_| Seg::Text("x")).collect();
            assert!(spec.render(&right).is_ok(), "{}", spec.name);

            let mut too_many = right.clone();
            too_many.push(Seg::Text("x"));
            assert!(spec.render(&too_many).is_err(), "{}", spec.name);

            if !right.is_empty() {
                assert!(spec.render(&right[1..]).is_err(), "{}", spec.name);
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
                assert!(!input.is_empty(), "{} has an unnamed input", spec.name);
            }
        }
    }
}
