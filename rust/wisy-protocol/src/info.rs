//! Domain-separated HKDF `info` strings.
//!
//! Every derived key in the protocol is bound to a distinct context string so that a key produced
//! for one purpose can never be replayed for another (a member wrap can't become a gate wrap, a
//! channel tag can't help derive a content key, and so on). These strings are **on the wire** — they
//! must be byte-for-byte identical on the producing and consuming side, and across web, mobile, and
//! CLI. They are ported verbatim from the reference client (`WEB/src/engine/cryptoPrimitives.ts`).
//!
//! **Provisional brand token.** The literals below begin with `shadowcaster` to match the current
//! reference client exactly. Renaming that token to the `wisy` namespace is a deliberate protocol
//! break to be made together with the protocol-v4 KAT vectors and the namespace decision — do not
//! change it piecemeal, and re-pin the KATs when it changes. See
//! `Plans/opensource-split-and-rust-engine.md`.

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
    format!(
        "shadowcaster|v3|epoch-wrap|{}|{}|{}|{}|{}|{}",
        ctx.channel_id,
        ctx.epoch_id,
        ctx.epoch_number,
        ctx.member_did,
        ctx.created_by,
        suite(ctx.hybrid),
    )
    .into_bytes()
}

/// Member epoch-key wrap, v4 — binds the opaque bundle rkey instead of the plaintext channel/epoch.
pub fn epoch_wrap_info_v4(ctx: &EpochWrapCtxV4) -> Vec<u8> {
    format!(
        "shadowcaster|v4|epoch-wrap|{}|{}|{}|{}|{}",
        ctx.bundle_rkey,
        ctx.epoch_number,
        ctx.member_did,
        ctx.created_by,
        suite(ctx.hybrid),
    )
    .into_bytes()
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
    format!(
        "wisy|v5|epoch-wrap|{}|{}|{}|{}",
        ctx.bundle_rkey, ctx.epoch_number, ctx.key_id, ctx.created_by,
    )
    .into_bytes()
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
/// **Two things are unproducible rather than merely wrong**, because a label is where a bad segment
/// would be written and so a label is where it has to be refused:
///
/// - **An empty predecessor segment at a non-genesis height.** Genesis is a *stated* case, never a
///   silent empty string — so `None` is legal exactly at epoch 1, and `Some("")` is legal nowhere.
/// - **A `|` inside any interpolated segment.** The separator is what makes four inputs four inputs;
///   one of them containing the separator is one input impersonating two. ⓘ No CID, DID, rkey or
///   Base64 hash can contain a pipe, which is exactly why an assumption that quiet is worth turning
///   into a refusal.
pub fn epoch_key_commit_info(ctx: &EpochKeyCommitCtx) -> wisy_crypto::error::Result<Vec<u8>> {
    let previous = match (ctx.previous_bundle_cid, ctx.epoch_number) {
        (None, 1) => "",
        (None, _) => return Err(wisy_crypto::error::CryptoError::InvalidInput),
        (Some(""), _) => return Err(wisy_crypto::error::CryptoError::InvalidInput),
        (Some(cid), _) => cid,
    };
    for segment in [ctx.channel_id, previous, ctx.member_set_hash] {
        if segment.contains('|') {
            return Err(wisy_crypto::error::CryptoError::InvalidInput);
        }
    }
    Ok(format!(
        "wisy|v5|epoch-key-commit|{}|{}|{}|{}",
        ctx.channel_id, ctx.epoch_number, previous, ctx.member_set_hash,
    )
    .into_bytes())
}

/// Epoch-key wrap addressed to a channel's join-policy gate (question-gate pseudo-member).
pub fn gate_wrap_info(channel_id: &str, epoch_id: &str) -> Vec<u8> {
    format!("shadowcaster|v3|gate-wrap|{channel_id}|{epoch_id}").into_bytes()
}

/// Per-epoch opaque channel pseudonym ("channelTag").
pub fn channel_tag_info(channel_id: &str) -> Vec<u8> {
    format!("shadowcaster|v1|channel-tag|{channel_id}").into_bytes()
}

/// Per-channel opaque reference ("channelRef").
pub fn channel_ref_info() -> Vec<u8> {
    b"shadowcaster|v1|channel-ref".to_vec()
}

/// Opaque per-(channel, invitee) reference ("inviteeRef").
pub fn invitee_ref_info() -> Vec<u8> {
    b"shadowcaster|v1|invitee-ref".to_vec()
}

/// Key that encrypts an invite/secret channel's display fields (channelId-derived).
pub fn channel_name_key_info() -> Vec<u8> {
    b"shadowcaster|v1|channel-name".to_vec()
}

/// Identity-derived key that encrypts a member's own channel index (self-discovery).
pub fn self_index_key_info() -> Vec<u8> {
    b"shadowcaster|v1|self-index".to_vec()
}

/// Epoch-key-derived subkey that encrypts the channel reference on a public epoch record.
pub fn epoch_ref_info() -> Vec<u8> {
    b"shadowcaster|v1|epoch-ref".to_vec()
}

/// Independent ML-KEM seed derivation label — keyed on a dedicated root seed (the HNDL fix). Keeping
/// the `v2` marker distinguishes it from the retired scalar-keyed label so the two can never collide.
pub fn mlkem_independent_seed_info() -> Vec<u8> {
    b"shadowcaster|v2|mlkem768-independent-seed".to_vec()
}

/// Ed25519 signing-seed derivation label (separate signing keypair, never the ECDH key).
pub fn signing_seed_info() -> Vec<u8> {
    b"shadowcaster-signing-seed-v1".to_vec()
}

/// ML-KEM seed for a **device** key, derived from that device's stored seed.
///
/// ⚠ Already `wisy|v5|`, unlike the labels above: device keys arrive with protocol 5, so there is no
/// v4 form of this derivation to stay byte-compatible with. The rest of the file is renamed in one
/// move with the KAT re-pin (D39 item 10).
pub fn device_mlkem_seed_info() -> Vec<u8> {
    b"wisy|v5|device-mlkem-seed".to_vec()
}

/// P-256 scalar for a **device** key. The counter is in the label so that the retry a rejected draw
/// forces is deterministic, rather than a second, unrecorded source of randomness.
pub fn device_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    format!("wisy|v5|device-ecdh-scalar|{counter}").into_bytes()
}

/// ML-KEM seed for the **vault** key, derived from the DNA's `vaultSeed` (D34, D36).
pub fn vault_mlkem_seed_info() -> Vec<u8> {
    b"wisy|v5|vault-mlkem-seed".to_vec()
}

/// P-256 scalar for the **vault** key, with the same rejection counter a device key uses.
pub fn vault_ecdh_scalar_info(counter: u32) -> Vec<u8> {
    format!("wisy|v5|vault-ecdh-scalar|{counter}").into_bytes()
}

/// The archive's **pointer** sub-key, derived from the `vaultSeed`.
///
/// ⚡⚡ Separated from the vault key pair on purpose: naming an archive entry and opening one are two
/// capabilities, and HKDF already tells them apart. A working device holds this and the two public
/// halves, which is enough to write and to find an entry and not enough to read one — whereas
/// deriving a record key straight from the `vaultSeed` would put the seed itself into ordinary
/// operation, which is the one thing [`crate::archive`] exists to avoid.
pub fn archive_ref_key_info() -> Vec<u8> {
    b"wisy|v5|archive-ref-key".to_vec()
}

/// One channel's opaque archive reference — the rkey prefix that makes deletion a prefix listing.
///
/// ⓘ The channel id is the **last** segment, so this label is injective in it and needs no pipe check:
/// there is nothing after it for an injected separator to be confused with. ⚠ That is a property of
/// this label's shape, not of channel ids, and it is the sentence phase 5's registry owes per label.
pub fn archive_ref_info(channel_id: &str) -> Vec<u8> {
    format!("wisy|v5|archive-ref|{channel_id}").into_bytes()
}

/// The wrap that seals one archived epoch to the vault key.
///
/// ⚡ No context segments, and that is not an omission. The sealed payload **names the epoch it is**
/// and the entry's identity signature covers the whole of it, so there is nothing left for a context
/// binding to disambiguate — see [`crate::archive::archive_epoch`]. What the label still does is what
/// every label does: keep a wrap addressed to a device from ever being opened as an archive entry.
pub fn archive_wrap_info() -> Vec<u8> {
    b"wisy|v5|archive-wrap".to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: Vec<u8>) -> String {
        String::from_utf8(v).unwrap()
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
            s(epoch_wrap_info_v3(&ctx)),
            "shadowcaster|v3|epoch-wrap|chan1|ep1|2|did:plc:bob|did:plc:alice|hybrid"
        );
        let ecdh_ctx = EpochWrapCtx {
            hybrid: false,
            ..ctx
        };
        assert!(s(epoch_wrap_info_v3(&ecdh_ctx)).ends_with("|ecdh"));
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
            s(epoch_wrap_info_v4(&ctx)),
            "shadowcaster|v4|epoch-wrap|3kabc|5|did:plc:bob|did:plc:alice|ecdh"
        );
    }

    #[test]
    fn fixed_labels_are_byte_exact() {
        assert_eq!(s(gate_wrap_info("c", "e")), "shadowcaster|v3|gate-wrap|c|e");
        assert_eq!(s(channel_tag_info("c")), "shadowcaster|v1|channel-tag|c");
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
    fn the_vault_labels_are_byte_exact_and_distinct_from_the_device_ones() {
        // ⚡ The device key and the vault key are the same construction over different seeds; what makes
        // them different *keys* is these four strings, so a copy-paste between them is not a typo but a
        // key hierarchy collapsing. Phase 5's registry turns this into a KAT per label.
        assert_eq!(s(vault_mlkem_seed_info()), "wisy|v5|vault-mlkem-seed");
        assert_eq!(s(vault_ecdh_scalar_info(0)), "wisy|v5|vault-ecdh-scalar|0");
        assert_eq!(s(archive_ref_key_info()), "wisy|v5|archive-ref-key");
        assert_eq!(s(archive_ref_info("chan")), "wisy|v5|archive-ref|chan");
        assert_eq!(s(archive_wrap_info()), "wisy|v5|archive-wrap");

        assert_ne!(vault_mlkem_seed_info(), device_mlkem_seed_info());
        assert_ne!(vault_ecdh_scalar_info(0), device_ecdh_scalar_info(0));
    }
}
