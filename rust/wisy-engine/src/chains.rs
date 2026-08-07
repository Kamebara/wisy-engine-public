//! The message chains one accepted branch carries: the send counter the engine owns, and the receive
//! chain it bounds.
//!
//! ⚡⚡ **Sending and receiving are the same sentence on two sides of a socket, and only one of them was
//! ever safe.** Sending is bounded because the engine owns the number. Receiving is not, because `pos`
//! arrives from the wire and *the sender chooses it* — and a value the caller may choose is a value an
//! attacker may choose.
//!
//! Both chains are hung off the epoch root exactly as [`wisy_protocol::message`] describes; what lives
//! here is the state that stops each of them being re-derived from position 0 on every call, and the
//! three rules that make the receive side cost a bounded amount of work.
//!
//! ⚠⚠ **Rule 0 is what makes the per-chain budget a total one.** A chain exists only for a sender the
//! branch's own signed member set names, on a key id that member's cited identity record lists as live.
//! Without it the map is keyed on two strings off the wire, and an attacker allocates a fresh chain per
//! invented key id — the per-chain cap becomes the multiplier of the attack rather than its bound.
//! ⇒ with it, the number of chains per branch is the sum over the signed member set of its live key
//! ids, every term of which is a signed, accepted, channel-controlled quantity. **An eviction policy is
//! only ever necessary when allocation is unbounded**, so there is nothing here to evict, and therefore
//! no eviction an attacker could steer.
//!
//! ⚠⚠ **What rule 0 does not bound is the *sum*, and that is what [`MAX_RECV_CHAINS`] and
//! [`MAX_RETAINED_KEYS`] are for.** A signed member set bounds the chains of **one branch**; branches
//! multiply them, and `MAX_FORWARD_GAP` bounds **one chain** where the memory is the total. ⇒ two
//! totals, both **refusals of a new allocation** and never evictions ([[D62.2]]). ⓘ Refusing here is
//! sound in a way refusing *evidence* would not be: it says *this device cannot open this message now*,
//! a local availability outcome, where a bound on evidence would decide which fork exists.
//!
//! ⚠⚠ **And the same mistake sits one level higher again: a per-channel ceiling is a per-channel
//! multiplier.** Channels are not a bounded quantity — anybody can found one, name this device a
//! member and be walked — so `MAX_RECV_CHAINS` alone says *2048 chains each*, times however many
//! channels somebody cares to make. ⇒ every check here takes the totals held by the **rest of the
//! device** ([`Totals`]) and answers against [`MAX_RECV_CHAINS_TOTAL`] / [`MAX_RETAINED_KEYS_TOTAL`]
//! as well as against its own. ⓘ Which is why the totals are a parameter and not a field: what one
//! channel's chains cost is this type's business, and what the device is holding is the engine's.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wisy_crypto::aead::KEY_LEN;
use wisy_protocol::message::{
    advance_chain_key, derive_chain_root, message_key_from_chain, MAX_FORWARD_GAP,
};
use zeroize::Zeroizing;

use crate::error::{EngineError, Result};

/// A 32-byte chain or message key as it is carried and sealed.
type Key = Zeroizing<[u8; KEY_LEN]>;

/// How many receive chains one channel will hold before refusing to open another.
///
/// ⓘ Sized against rule 0's own arithmetic rather than picked: a chain is a `(branch, sender, keyId)`
/// the branch's signed member set names, so `2048` is a channel of hundreds of members with several
/// live device keys each, arguing across several branches at once. ⚠ It is **not a member limit** —
/// it refuses an allocation on **this device**, and the same channel read on another device with more
/// memory is the same channel.
pub(crate) const MAX_RECV_CHAINS: usize = 2048;

/// How many retained message keys one channel will hold, across every chain, before refusing.
///
/// ⓘ `MAX_FORWARD_GAP` bounds one chain; this bounds their sum, which is the quantity that actually
/// occupies memory. 32 bytes each ⇒ ≈ 2 MiB at the ceiling.
pub(crate) const MAX_RETAINED_KEYS: usize = 65536;

/// How many receive chains **this device** will hold across every channel it has accepted.
///
/// ⚠⚠ **Not a multiple of the per-channel figure, and deliberately less than a generous one.** The
/// per-channel ceiling bounds a quantity somebody outside can multiply, because founding channels is
/// free; this is the number that actually corresponds to memory on the machine. ⓘ Both are checked,
/// and neither replaces the other: one channel may not take the whole device, and every channel
/// together may not exceed it.
pub(crate) const MAX_RECV_CHAINS_TOTAL: usize = 16384;

/// How many retained message keys this device will hold across every channel. ⓘ 32 bytes each ⇒ ≈ 8
/// MiB at the ceiling, which is the figure a host is actually agreeing to.
pub(crate) const MAX_RETAINED_KEYS_TOTAL: usize = 262144;

/// What the **rest of this device** is already holding, as one channel's chains are asked to grow.
///
/// ⚡ A parameter rather than a field, because it is not this type's fact: [`Chains`] is one channel's
/// state and the totals are the engine's. Handed in at the moment of the question, it also cannot go
/// stale — there is no second copy of the number to drift from the first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    /// Receive chains held by every **other** channel.
    pub(crate) chains: usize,
    /// Retained message keys held by every **other** channel.
    pub(crate) retained: usize,
}

/// One sender-device chain in one direction.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Chain {
    /// The lowest position never derived.
    next: u64,
    /// The chain key at `next`.
    #[serde(with = "key_b64")]
    key: Key,
    /// Message keys for positions below `next` whose message never arrived.
    ///
    /// ⚠ A retained key is forward secrecy traded on purpose: it is held until the message arrives or
    /// until the epoch that fathered it ends, and it is bounded twice — by [`MAX_FORWARD_GAP`] and by
    /// the epoch, since every chain dies with its root.
    #[serde(with = "skipped_b64")]
    skipped: BTreeMap<u64, Key>,
}

impl Chain {
    fn rooted(root: &[u8], branch_id: &str, sender_did: &str, key_id: &str) -> Self {
        Self {
            next: 0,
            key: derive_chain_root(root, branch_id, sender_did, key_id),
            skipped: BTreeMap::new(),
        }
    }
}

/// Every chain of one channel, both directions, keyed by the branch they belong to.
///
/// ⚠⚠ **The branch is a branch id and never the epoch id.** An `epochId` is a string its minter
/// chooses freely, so two rivals at one height can share it; a branch id is a hash of the whole signed
/// record, which nobody but that record's minter has any say in — and it is what the message key and
/// the AAD are derived over (D57).
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "ChainsWire", into = "ChainsWire")]
pub(crate) struct Chains {
    /// This device's own outgoing chains, by `(branchId, keyId)`.
    send: BTreeMap<(String, String), Chain>,
    /// Incoming chains, by `(branchId, senderDid, keyId)`.
    recv: BTreeMap<(String, String, String), Chain>,
    /// How many HKDF invocations the chains here have cost, ever.
    ///
    /// ⓘ Instrumentation, and it earns its place: *a hostile position costs one comparison* is a claim
    /// about work done, and a test that measured it by a clock would be asserting the speed of the
    /// machine it happened to run on.
    derivations: u64,
}

/// One receive position derived and not yet consumed: the key to try, and what keeping it would cost.
///
/// ⚡⚡ **The whole point is that this value can be dropped.** Receive state is the record of what a
/// channel has already heard, and a message is not something heard until it authenticates — so the
/// engine derives against a copy, asks AES-GCM, and only then writes. An `Opening` that is never
/// [`Chains::keep`]t leaves no trace at all.
#[must_use = "an opening that is not kept has changed nothing, which is only correct if the message failed to authenticate"]
pub(crate) struct Opening {
    slot: (String, String, String),
    key: Key,
    plan: Plan,
}

impl Opening {
    /// The message key to try this ciphertext under.
    pub(crate) fn key(&self) -> &Key {
        &self.key
    }
}

/// What committing an [`Opening`] would do to its chain.
enum Plan {
    /// The key was a retained hole: keeping it removes that hole.
    TakeSkipped(u64),
    /// The chain moves forward over `holes` and lands at `next` with `chain_key`.
    Advance {
        holes: Vec<(u64, Key)>,
        chain_key: Key,
        next: u64,
    },
}

/// [`Chains`] as it is written into a checkpoint.
///
/// ⚠⚠ **A list of named fields rather than a map, because the map's key is a tuple and a tuple has no
/// canonical string form.** Rendering `(branchId, senderDid, keyId)` as one key means choosing a
/// separator, and a separator inside a value is the ambiguity [`wisy_protocol::framing`] removed from
/// the whole protocol once already. ⇒ nothing here is joined.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChainsWire {
    send: Vec<SendEntry>,
    recv: Vec<RecvEntry>,
    derivations: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendEntry {
    branch_id: String,
    key_id: String,
    chain: Chain,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecvEntry {
    branch_id: String,
    sender_did: String,
    key_id: String,
    chain: Chain,
}

impl From<Chains> for ChainsWire {
    fn from(c: Chains) -> Self {
        Self {
            send: c
                .send
                .into_iter()
                .map(|((branch_id, key_id), chain)| SendEntry {
                    branch_id,
                    key_id,
                    chain,
                })
                .collect(),
            recv: c
                .recv
                .into_iter()
                .map(|((branch_id, sender_did, key_id), chain)| RecvEntry {
                    branch_id,
                    sender_did,
                    key_id,
                    chain,
                })
                .collect(),
            derivations: c.derivations,
        }
    }
}

impl From<ChainsWire> for Chains {
    fn from(w: ChainsWire) -> Self {
        Self {
            send: w
                .send
                .into_iter()
                .map(|e| ((e.branch_id, e.key_id), e.chain))
                .collect(),
            recv: w
                .recv
                .into_iter()
                .map(|e| ((e.branch_id, e.sender_did, e.key_id), e.chain))
                .collect(),
            derivations: w.derivations,
        }
    }
}

impl Chains {
    /// The next position this device may send at on a branch, and its key — the counter is the
    /// engine's, monotone, and never reset.
    ///
    /// ⚡ **The third number this engine has taken away from its caller**, after the chain position and
    /// the identity-sequence ratchet, and for the reason all three share. A caller-owned counter that
    /// restarts produces two different messages at one coordinate under one key: the nonce is fresh per
    /// call so AES-GCM permits it, but a coordinate stops identifying a message — dedup, ordering and
    /// the AAD's own splice protection all rest on that — and a counter that can go backwards spends
    /// one key's birthday margin twice as fast.
    pub(crate) fn send_at(
        &mut self,
        root: &[u8],
        branch_id: &str,
        sender_did: &str,
        key_id: &str,
    ) -> Result<(u64, Key)> {
        let chain = self
            .send
            .entry((branch_id.to_string(), key_id.to_string()))
            .or_insert_with(|| Chain::rooted(root, branch_id, sender_did, key_id));
        let pos = chain.next;
        if pos > wisy_protocol::message::MAX_CHAIN_POSITION {
            return Err(EngineError::Invalid(
                "this chain has reached the end of an epoch's life and needs a new epoch",
            ));
        }
        let key = message_key_from_chain(&chain.key);
        chain.key = advance_chain_key(&chain.key);
        chain.next = pos + 1;
        self.derivations += 2;
        Ok((pos, key))
    }

    /// The message key for one incoming position — **derived, and not yet consumed.**
    ///
    /// The three rules, and the middle one is the whole answer:
    ///
    /// 1. `pos < next` ⇒ the key comes out of `skipped`, and is removed from it on [`Chains::keep`].
    ///    Absent ⇒ refused as *already consumed* — the same refusal for a replay and for a hole that
    ///    was never held, on purpose, because the engine must not tell a sender which of the two it
    ///    just did.
    /// 2. ⚡⚡ `pos − next > MAX_FORWARD_GAP` ⇒ **refused before a single derivation runs.** A hostile
    ///    position costs one comparison, and the cost stops depending on how large the number is. ⓘ
    ///    This is exactly what stored state alone could not do: a bound has to be checked *before* the
    ///    work, not amortised after it.
    /// 3. otherwise the chain would advance, retaining the stepped-over keys — and what that costs is
    ///    computed here and **written nowhere** until the message it is for has been authenticated.
    ///
    /// ⚠⚠ **Deriving a key is not consuming a position, and this used to be one step.** The chain was
    /// advanced to produce the key and AES-GCM was asked afterwards whether the bytes were a message at
    /// all ⇒ anything that could put bytes on the wire could spend every position ahead of an honest
    /// sender, and the real message arrived at a position already consumed. It needs no key to do it:
    /// the coordinates are public, and rule 0 asks only that the sender *named* is a member.
    ///
    /// ⚠ **A refusal is not a queue.** Nothing refused is kept, so the engine's memory cannot be grown
    /// by sending it things it rejects; re-offering a message once the positions before it arrive is
    /// the caller's business.
    pub(crate) fn recv_prepare(
        &mut self,
        root: &[u8],
        branch_id: &str,
        sender_did: &str,
        key_id: &str,
        pos: u64,
        elsewhere: Totals,
    ) -> Result<Opening> {
        if pos > wisy_protocol::message::MAX_CHAIN_POSITION {
            return Err(EngineError::Invalid(
                "this position is past the end of an epoch's life",
            ));
        }
        let slot = (
            branch_id.to_string(),
            sender_did.to_string(),
            key_id.to_string(),
        );
        // ⚡ The gap is judged against a chain that may not exist yet, and a chain that does not exist
        // is at `next = 0` — so the first message a sender offers is bounded by the same comparison as
        // the millionth, and nothing is allocated for a position that is about to be refused.
        let next = self.recv.get(&slot).map(|c| c.next).unwrap_or(0);
        if pos >= next && pos - next > MAX_FORWARD_GAP {
            return Err(EngineError::Invalid(
                "this position is further ahead of the chain than a chain is allowed to jump",
            ));
        }
        // ⚡⚡ **The local budget, and it is a different kind of thing from the evidence budget.**
        // Refusing a chain says *this device cannot open this message now* — a local availability
        // outcome no other reader's answer depends on ([[D62.2]]) — where refusing evidence would
        // decide which fork exists. ⚠⚠ It **refuses a new allocation** and never evicts, because an
        // eviction is a choice about what to forget, and anything an attacker can steer into being a
        // choice is a choice they are making. ⓘ Rule 0 already makes the number derived rather than
        // arbitrary: a chain exists only for a member the branch's own signed set names.
        //
        // ⚠⚠ **Two ceilings and not one**, because founding a channel is free: the per-channel figure
        // alone is what *each* channel may take, and the number of channels is the attacker's. ⓘ
        // [`EngineError::ResourceLimit`] rather than `Invalid` — the message may be perfectly good,
        // and what ran out is here.
        if !self.recv.contains_key(&slot) {
            if self.recv.len() >= MAX_RECV_CHAINS {
                return Err(EngineError::ResourceLimit(
                    "this channel is holding as many receive chains as it will hold",
                ));
            }
            if self.recv.len().saturating_add(elsewhere.chains) >= MAX_RECV_CHAINS_TOTAL {
                return Err(EngineError::ResourceLimit(
                    "this device is holding as many receive chains as it will hold",
                ));
            }
        }
        let holes = pos.saturating_sub(next) as usize;
        let mine = self.skipped_keys();
        if mine.saturating_add(holes) > MAX_RETAINED_KEYS {
            return Err(EngineError::ResourceLimit(
                "this channel is holding as many retained message keys as it will hold",
            ));
        }
        if mine
            .saturating_add(elsewhere.retained)
            .saturating_add(holes)
            > MAX_RETAINED_KEYS_TOTAL
        {
            return Err(EngineError::ResourceLimit(
                "this device is holding as many retained message keys as it will hold",
            ));
        }
        if pos < next {
            let key = self.recv[&slot]
                .skipped
                .get(&pos)
                .cloned()
                .ok_or(EngineError::Invalid(
                    "this position has already been consumed",
                ))?;
            return Ok(Opening {
                slot,
                key,
                plan: Plan::TakeSkipped(pos),
            });
        }
        let mut chain_key = match self.recv.get(&slot) {
            Some(chain) => chain.key.clone(),
            None => Chain::rooted(root, branch_id, sender_did, key_id).key,
        };
        let mut holes = Vec::new();
        for hole in next..pos {
            holes.push((hole, message_key_from_chain(&chain_key)));
            chain_key = advance_chain_key(&chain_key);
            self.derivations += 2;
        }
        let key = message_key_from_chain(&chain_key);
        chain_key = advance_chain_key(&chain_key);
        self.derivations += 2;
        Ok(Opening {
            slot,
            key,
            plan: Plan::Advance {
                holes,
                chain_key,
                next: pos + 1,
            },
        })
    }

    /// Consume a prepared position, once the message it belongs to has authenticated.
    ///
    /// ⓘ The only writer of receive state, and it takes an [`Opening`] rather than coordinates —
    /// so a caller cannot commit a position it did not prepare, and cannot prepare one it never
    /// commits without the value going out of scope unused.
    pub(crate) fn keep(&mut self, opening: Opening) {
        let Opening { slot, plan, .. } = opening;
        match plan {
            Plan::TakeSkipped(pos) => {
                if let Some(chain) = self.recv.get_mut(&slot) {
                    chain.skipped.remove(&pos);
                }
            }
            Plan::Advance {
                holes,
                chain_key,
                next,
            } => match self.recv.get_mut(&slot) {
                Some(chain) => {
                    chain.skipped.extend(holes);
                    chain.key = chain_key;
                    chain.next = next;
                }
                None => {
                    self.recv.insert(
                        slot,
                        Chain {
                            next,
                            key: chain_key,
                            skipped: holes.into_iter().collect(),
                        },
                    );
                }
            },
        }
    }

    /// Drop every chain of one branch, in both directions, zeroizing what it held.
    ///
    /// ⚡⚡ **Erasing an epoch used to reach the root and stop there**, and the root is not the only
    /// secret it fathered: a chain key at position `n` opens every message from `n` onwards, and the
    /// skipped map is a pile of message keys held on purpose. ⇒ forgetting the root while leaving those
    /// behind is forgetting the lock and keeping the keys — and they were being sealed into every
    /// checkpoint written afterwards, so the erasure did not survive one restore.
    ///
    /// ⓘ Removal *is* the wipe: every key here is a `Zeroizing`, so dropping the entry zeroizes it.
    pub(crate) fn forget_branch(&mut self, branch_id: &str) {
        self.send.retain(|(branch, _), _| branch != branch_id);
        self.recv.retain(|(branch, _, _), _| branch != branch_id);
    }

    /// Drop every chain of every branch.
    pub(crate) fn forget_all(&mut self) {
        self.send.clear();
        self.recv.clear();
    }

    /// Every branch these chains still hold state for, in either direction.
    #[cfg(test)]
    pub(crate) fn branches(&self) -> std::collections::BTreeSet<&str> {
        self.send
            .keys()
            .map(|(branch, _)| branch.as_str())
            .chain(self.recv.keys().map(|(branch, _, _)| branch.as_str()))
            .collect()
    }

    /// How many receive chains are allocated. ⓘ *Nothing was allocated* is half of what a refusal has
    /// to prove, and a length is the only way to say it that a passing test cannot fake. ⓘ No longer
    /// test-only: it is one half of the device total [`Totals`] carries.
    pub(crate) fn recv_chains(&self) -> usize {
        self.recv.len()
    }

    /// How many retained message keys are held across every receive chain.
    ///
    /// ⓘ The second half of the memory an attacker can cause to be allocated: a chain is a fixed cost
    /// and a hole is 32 bytes on top of it, up to [`MAX_FORWARD_GAP`] of them per chain. ⓘ No longer
    /// test-only: it is what [`MAX_RETAINED_KEYS`] is compared against.
    pub(crate) fn skipped_keys(&self) -> usize {
        self.recv.values().map(|c| c.skipped.len()).sum()
    }

    /// How many HKDF invocations these chains have cost.
    #[cfg(test)]
    pub(crate) fn derivations(&self) -> u64 {
        self.derivations
    }

    /// That a set of chains arriving **whole** is inside the same ceilings one arriving a message at
    /// a time is held to.
    ///
    /// ⚡⚡ **A bound checked only on the path that grows by one is a bound with a second door.**
    /// [`Chains::recv_prepare`] refuses the 2049th chain, and a checkpoint installed them all at once
    /// without any count at all — so the ceiling was a property of *how* the state arrived rather
    /// than of the state. The seal means a stranger cannot write that checkpoint, which makes this
    /// defence in depth and not an attack surface; what it actually buys is that a build which
    /// **lowers** a limit cannot be walked back over it by its own older checkpoint.
    ///
    /// ⓘ Counted `>` rather than `>=`, unlike the allocation path: that one is asked *before* adding
    /// the chain it is about, and this one is asked about chains that already exist. The two agree at
    /// the ceiling, which is the only place agreeing matters.
    ///
    /// ⚠⚠ **Every sum here saturates, and that is the one arithmetic choice that matters in a release
    /// build.** The numbers on the allocation path are bounded before they are added; these are not —
    /// they come out of a durable blob, and a blob whose counts wrap past `usize::MAX` would produce a
    /// *small* sum and pass the very comparison it should have failed. Saturating fails closed: an
    /// impossible total is `usize::MAX`, which is over every ceiling. ⓘ `checked_add` would need a
    /// fourth answer for a case that has exactly one right one.
    /// Put `n` receive chains in without asking anything, the way a durable blob does.
    ///
    /// ⚡⚡ **Test-only, and it exists because the guard it tests cannot be reached through this
    /// build's own API.** [`Chains::recv_prepare`] refuses the 2049th chain, so no sequence of calls
    /// here produces state [`Chains::within_limits`] would refuse — and *unreachable today* is exactly
    /// the argument that leaves a call site untested until the day a limit is lowered and it is not
    /// unreachable any more. ⓘ What it simulates is a checkpoint written by a build whose ceiling was
    /// higher, which is the case the call site is there for.
    #[cfg(test)]
    pub(crate) fn force_recv_chains(&mut self, n: usize) {
        for i in self.recv.len()..n {
            self.recv.insert(
                (
                    "bafy-forced".into(),
                    format!("did:plc:forced{i}"),
                    "k".into(),
                ),
                Chain::rooted(&[0u8; 32], "bafy-forced", "did:plc:forced", "k"),
            );
        }
    }

    pub(crate) fn within_limits(&self, elsewhere: Totals) -> Result<()> {
        for (mine, total, per_channel, per_device, one, all) in [
            (
                self.recv_chains(),
                elsewhere.chains,
                MAX_RECV_CHAINS,
                MAX_RECV_CHAINS_TOTAL,
                "this channel is holding as many receive chains as it will hold",
                "this device is holding as many receive chains as it will hold",
            ),
            (
                self.skipped_keys(),
                elsewhere.retained,
                MAX_RETAINED_KEYS,
                MAX_RETAINED_KEYS_TOTAL,
                "this channel is holding as many retained message keys as it will hold",
                "this device is holding as many retained message keys as it will hold",
            ),
        ] {
            if mine > per_channel {
                return Err(EngineError::ResourceLimit(one));
            }
            if mine.saturating_add(total) > per_device {
                return Err(EngineError::ResourceLimit(all));
            }
        }
        Ok(())
    }
}

/// A `Zeroizing<[u8; 32]>` as base64, for the sealed checkpoint.
///
/// ⓘ **This discloses nothing the checkpoint did not already imply.** The bytes are sealed to the
/// identity, and the head bundle inside them carries the wrap this device opens the epoch root with —
/// so anybody who can read a chain key out of a checkpoint could have derived every chain key from the
/// root instead.
///
/// ⚠⚠ **Every intermediate here is wiped, and that is not decoration.** Base64 of a chain key is the
/// chain key; handed to the encoder as an ordinary `String`, one copy of every chain key in the
/// checkpoint was left in freed memory on each export, and one on each import — outside the sealed
/// buffer and outside anything the sealing rules cover.
mod key_b64 {
    use super::Key;
    use serde::{Deserialize, Deserializer, Serializer};
    use wisy_crypto::aead::KEY_LEN;
    use zeroize::Zeroizing;

    /// The base64 of a 32-byte key, padded: 44 bytes, and it is not a length that can vary.
    pub(super) const TEXT_LEN: usize = wisy_crypto::encoding::b64_len(KEY_LEN);

    pub fn serialize<S: Serializer>(key: &Key, s: S) -> Result<S::Ok, S::Error> {
        let mut text = Zeroizing::new([0u8; TEXT_LEN]);
        let encoded = wisy_crypto::encoding::b64_into(key.as_slice(), text.as_mut_slice())
            .map_err(serde::ser::Error::custom)?;
        s.serialize_str(encoded)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Key, D::Error> {
        decode(<&str>::deserialize(d)?)
    }

    /// One base64 chain key into a zeroizing array — the half both this module and
    /// [`super::skipped_b64`] need, written once.
    ///
    /// ⚡⚡ **`&str`, borrowed, and a fixed array out.** The text is a window into the checkpoint
    /// plaintext, which the caller already holds in a wiped buffer; taking a `String` here would
    /// copy every chain key onto the ordinary heap on the way in, and decoding through a `Vec`
    /// would do it a second time. Neither copy is reachable to wipe once `serde` has grown it.
    pub(super) fn decode<E: serde::de::Error>(text: &str) -> Result<Key, E> {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        let len = wisy_crypto::encoding::b64_decode_into(text, out.as_mut_slice())
            .map_err(|_| E::custom("chain key must be 32 bytes of standard base64"))?;
        if len != KEY_LEN {
            return Err(E::custom("chain key must be 32 bytes"));
        }
        Ok(out)
    }
}

/// The skipped-key map as `{position: base64}`, for the same reason as [`key_b64`].
///
/// ⚠ Written entry by entry rather than collected into a `BTreeMap<String, String>` first: that map
/// was a second copy of every retained message key, in plain heap strings, built on every export.
mod skipped_b64 {
    use super::{key_b64, Key};
    use serde::de::{MapAccess, Visitor};
    use serde::ser::SerializeMap;
    use serde::{Deserializer, Serializer};
    use std::collections::BTreeMap;
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(map: &BTreeMap<u64, Key>, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_map(Some(map.len()))?;
        let mut text = Zeroizing::new([0u8; super::key_b64::TEXT_LEN]);
        for (pos, key) in map {
            let encoded = wisy_crypto::encoding::b64_into(key.as_slice(), text.as_mut_slice())
                .map_err(serde::ser::Error::custom)?;
            out.serialize_entry(&pos.to_string(), encoded)?;
        }
        out.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<u64, Key>, D::Error> {
        d.deserialize_map(SkippedKeys)
    }

    struct SkippedKeys;

    impl<'de> Visitor<'de> for SkippedKeys {
        type Value = BTreeMap<u64, Key>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of chain positions to base64 message keys")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            // ⚠⚠ Borrowed on both halves: the value is a message key, and `next_value::<String>()`
            // is a copy of it on the ordinary heap that nothing can reach to wipe afterwards.
            while let Some(pos) = access.next_key::<&str>()? {
                let text = access.next_value::<&str>()?;
                let pos: u64 = pos.parse().map_err(serde::de::Error::custom)?;
                out.insert(pos, key_b64::decode(text)?);
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Open and consume position `pos` from one sender, as the engine would after AES-GCM agreed —
    /// on a device holding nothing else.
    fn take(chains: &mut Chains, sender: &str, pos: u64) -> Result<()> {
        beside(chains, sender, pos, Totals::default())
    }

    /// The same, on a device whose **other** channels are already holding `elsewhere`.
    fn beside(chains: &mut Chains, sender: &str, pos: u64, elsewhere: Totals) -> Result<()> {
        let opening =
            chains.recv_prepare(&[7u8; 32], "bafy-branch", sender, "key-1", pos, elsewhere)?;
        chains.keep(opening);
        Ok(())
    }

    #[test]
    fn a_channel_refuses_a_new_chain_rather_than_evicting_one_it_holds() {
        // ⚡⚡ **[[D62.2]]'s local half.** Refusing a chain says *this device cannot open this message
        // now* — availability, and nobody else's answer depends on it. An **eviction** would be a
        // choice about what to forget, and every such choice is one an attacker steers: the honest
        // chain is always the one that has been quiet longest.
        let mut chains = Chains::default();
        for i in 0..MAX_RECV_CHAINS {
            take(&mut chains, &format!("did:plc:sender{i}"), 0).expect("within the budget");
        }
        assert_eq!(chains.recv_chains(), MAX_RECV_CHAINS);

        assert_eq!(
            take(&mut chains, "did:plc:onemore", 0).unwrap_err(),
            EngineError::ResourceLimit(
                "this channel is holding as many receive chains as it will hold"
            )
        );
        // ⇒ And nothing was dropped to make room: the chain that was there before the refusal is
        // there after it, still at the position it had reached.
        assert_eq!(chains.recv_chains(), MAX_RECV_CHAINS);
        take(&mut chains, "did:plc:sender0", 1).expect("an established chain still advances");
    }

    #[test]
    fn the_retained_keys_of_every_chain_are_bounded_together_and_not_only_one_at_a_time() {
        // ⚠⚠ **`MAX_FORWARD_GAP` bounds one chain, and memory is the sum.** A thousand senders each
        // one gap short of the per-chain limit is a thousand times the memory the per-chain rule
        // thinks it is allowing, which is the same multiplier mistake in a different place.
        let mut chains = Chains::default();
        let mut sender = 0;
        while chains.skipped_keys() + MAX_FORWARD_GAP as usize <= MAX_RETAINED_KEYS {
            take(&mut chains, &format!("did:plc:s{sender}"), MAX_FORWARD_GAP)
                .expect("within the budget");
            sender += 1;
        }
        let held = chains.skipped_keys();
        assert!(held > MAX_RETAINED_KEYS - MAX_FORWARD_GAP as usize);

        assert_eq!(
            take(&mut chains, "did:plc:overflow", MAX_FORWARD_GAP).unwrap_err(),
            EngineError::ResourceLimit(
                "this channel is holding as many retained message keys as it will hold"
            )
        );
        // ⓘ Refused before the derivations, and nothing forgotten to pay for it.
        assert_eq!(chains.skipped_keys(), held);
        // ⇒ A message that retains nothing is still welcome: the budget bounds what is *kept*.
        take(&mut chains, "did:plc:s0", MAX_FORWARD_GAP + 1).expect("no new hole is retained");
    }

    #[test]
    fn a_channel_that_is_well_within_its_own_ceiling_still_answers_to_the_device() {
        // ⚠⚠ **The per-channel ceiling is a per-channel multiplier.** Founding a channel is free and
        // nothing bounds how many a device is walked into — so *2048 chains each* is 2048 times
        // however many channels an attacker cares to make. ⇒ this channel is holding one chain, well
        // inside its own allowance, and is refused because the **device** is full.
        let mut chains = Chains::default();
        take(&mut chains, "did:plc:first", 0).expect("the first is free");
        assert_eq!(chains.recv_chains(), 1);

        let full = Totals {
            chains: MAX_RECV_CHAINS_TOTAL - 1,
            retained: 0,
        };
        assert_eq!(
            beside(&mut chains, "did:plc:second", 0, full).unwrap_err(),
            EngineError::ResourceLimit(
                "this device is holding as many receive chains as it will hold"
            )
        );
        // ⇒ Nothing was evicted anywhere to pay for it, and the chain this channel had still runs.
        assert_eq!(chains.recv_chains(), 1);
        beside(&mut chains, "did:plc:first", 1, full).expect("an established chain still advances");

        // And the same for the memory the holes occupy, which is the quantity that is actually bytes.
        let crowded = Totals {
            chains: 0,
            retained: MAX_RETAINED_KEYS_TOTAL,
        };
        assert_eq!(
            beside(&mut chains, "did:plc:first", 8, crowded).unwrap_err(),
            EngineError::ResourceLimit(
                "this device is holding as many retained message keys as it will hold"
            )
        );
        assert_eq!(chains.skipped_keys(), 0);
    }

    #[test]
    fn a_refusal_is_not_a_verdict_on_the_message() {
        // ⚡ [[D62.2]] said the bound must never be mistaken for an answer, and on this side that is a
        // sentence about the **type**: `Invalid` means *what you handed in was wrong*, and a caller
        // acting on it discards the message. Here the message may be perfectly good.
        let mut chains = Chains::default();
        let full = Totals {
            chains: MAX_RECV_CHAINS_TOTAL,
            retained: 0,
        };
        let refused = beside(&mut chains, "did:plc:s", 0, full).unwrap_err();
        assert!(matches!(refused, EngineError::ResourceLimit(_)));
        assert!(!matches!(refused, EngineError::Invalid(_)));
        // ⇒ And it really was nothing but room: the same message on a quiet device opens.
        take(&mut chains, "did:plc:s", 0).expect("nothing was wrong with it");
    }

    #[test]
    fn a_set_of_chains_arriving_whole_is_held_to_the_same_ceilings() {
        // ⚠⚠ **The door a checkpoint used to come through.** Every count in this file was asked on
        // the path that grows by one, so state installed all at once was inside no ceiling at all.
        let mut chains = Chains::default();
        for i in 0..MAX_RECV_CHAINS {
            take(&mut chains, &format!("did:plc:sender{i}"), 0).expect("within the budget");
        }
        chains
            .within_limits(Totals::default())
            .expect("exactly at the ceiling is inside it");

        // The device's other channels are what turns a legal per-channel set into an illegal one.
        assert_eq!(
            chains
                .within_limits(Totals {
                    chains: MAX_RECV_CHAINS_TOTAL,
                    retained: 0,
                })
                .unwrap_err(),
            EngineError::ResourceLimit(
                "this device is holding as many receive chains as it will hold"
            )
        );
        // ⓘ Retained keys are the second half, and they are counted the same way: one hole on a
        // device already at the ceiling is one hole too many.
        let mut holed = Chains::default();
        take(&mut holed, "did:plc:s", 1).expect("one skipped position");
        assert_eq!(holed.skipped_keys(), 1);
        assert_eq!(
            holed
                .within_limits(Totals {
                    chains: 0,
                    retained: MAX_RETAINED_KEYS_TOTAL,
                })
                .unwrap_err(),
            EngineError::ResourceLimit(
                "this device is holding as many retained message keys as it will hold"
            )
        );
    }
}
