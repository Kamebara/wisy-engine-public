//! Giving one of this account's own devices the past it was not there for.
//!
//! ## ⚡⚡ Taking a device in does not hand it the history, and that is the design
//!
//! A device is addressed by epochs minted **after** it was published, and by no earlier one — which
//! is forward secrecy working exactly as it is supposed to, one level down from where it usually
//! bites. ⇒ a second browser opens the conversation from the day it arrived, and everything before
//! that is a separate, stated act rather than a silent consequence of enrolling.
//!
//! ⛔⛔ **Two authorities, and collapsing them was never on offer.** The History Vault recovers this
//! account's archive from the `vaultSeed` — a value no device is given and no ceremony moves. This
//! shares *epoch roots*, one branch at a time, from a device that already holds them. A client that
//! made one button do both would be a client where enrolling a phone opened the archive.
//!
//! ## ⚠⚠ A root still enters an engine by exactly one arithmetic
//!
//! [`Engine::open_epoch`] states the rule: a root arrives by being unwrapped for a device key against
//! the epoch's own **signed** commitment. This does not add a second route — it adds a second
//! *source* for the same envelope. The receiving engine unwraps the wrap with its own device key and
//! then checks the root against the commitment in the bundle **it has already accepted**, so a
//! sibling that shared the wrong bytes, or a host that substituted them, produces a root that fails
//! the same check every minter's wrap is held to.
//!
//! ⇒ what a hostile sharer can do is refuse to share, which is a *state* and not an error.
//!
//! ## ⚠⚠ The states belong to the client, and `partial` has to be one of them
//!
//! A transfer is per branch, so *some* is the ordinary middle: `share_history` skips what this
//! session does not hold and `take_history` skips what this one cannot open, and both answer with
//! what actually happened rather than failing whole. ⇒ a client compares what it asked for against
//! what came back and says *past epochs not shared* / *transfer pending* / *partial history* /
//! *history available*. One that knew only *shared* and *not shared* would round a half-finished
//! transfer to one of them, and both roundings are a lie.

use super::*;

use crate::types::{EngineHistoryOffer, EngineSharedEpoch};

impl Engine {
    /// Every branch of one channel whose root this session holds — the work list a transfer is chosen
    /// from.
    ///
    /// ⓘ Derived from the key store rather than from the chain: what can be shared is what is
    /// actually in hand, and a branch this device was never addressed by is not this device's to
    /// offer.
    pub fn shareable_history(&self, channel: &EngineChannelIdentity) -> Vec<EngineHistoryOffer> {
        self.readable_branch_routes(channel)
            .into_iter()
            .map(|route| EngineHistoryOffer {
                branch_id: route.branch_id,
                epoch_id: route.epoch_id,
                epoch_number: route.epoch_number,
            })
            .collect()
    }

    /// Wrap the roots of `branch_ids` to one device this account **currently publishes**.
    ///
    /// ⛔⛔ **The recipient is found in the account's own signed record, never taken as a key.** A
    /// caller that could pass public halves directly could pass anybody's, and this call would seal
    /// the channel's history to a stranger with the account's blessing. ⇒ what is accepted is a key
    /// id, resolved in `published`, refused unless the package is live at `now_ms`.
    ///
    /// ⚠ It shares **only what this session holds**. A branch whose root is not here is skipped rather
    /// than failing the call — a transfer is per branch by construction, and a caller comparing what
    /// it asked for against what came back is how `partial` gets reported honestly.
    ///
    /// ⓘ No identity seed, no identity scalar, no vault seed, no account key. One wrap per branch, to
    /// one device, of one root each.
    pub fn share_history(
        &self,
        channel: &EngineChannelIdentity,
        branch_ids: &[String],
        published: &EngineIdentityRecord,
        key_id: &str,
        now_ms: u64,
    ) -> Result<Vec<EngineSharedEpoch>> {
        verify_identity_record(published)?;
        if published.did != self.did {
            return Err(EngineError::Invalid(
                "history is shared with this account's own devices, and that record is another's",
            ));
        }
        let listed = published
            .device_keys
            .iter()
            .find(|d| d.key_id == key_id)
            .ok_or(EngineError::Invalid(
                "this account's identity record does not list that device key",
            ))?;
        let package = to_device_packages(std::slice::from_ref(listed))?
            .pop()
            .expect("one package in, one package out");
        if !package.is_live_at(now_ms) {
            return Err(EngineError::Invalid(
                "that device's key has been revoked or has expired, so nothing is shared with it",
            ));
        }

        let state = self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))?;
        let mut out = Vec::new();
        for branch_id in branch_ids {
            let Some(record) = state.branches.get(branch_id) else {
                continue;
            };
            let slot = EpochSlot::Published(branch_id.clone());
            let Some(held) = self.epoch_keys.get(&(channel.clone(), slot)) else {
                continue;
            };
            let wrapped = wrap_epoch_key_for_device(
                &held.root,
                &package.ecdh_public,
                &package.mlkem_public,
                &DeviceWrapContext {
                    epoch_key_commitment: &record.bundle.epoch_key_commitment,
                    epoch_id: &record.bundle.epoch_id,
                    key_id,
                    created_by: &record.bundle.created_by,
                },
            )?;
            out.push(EngineSharedEpoch {
                branch_id: branch_id.clone(),
                wrap: device_wrap(self.did.clone(), key_id.to_string(), wrapped),
            });
        }
        Ok(out)
    }

    /// Take up roots a sibling device shared, each against the record this engine has already
    /// accepted.
    ///
    /// ⚡⚡ **The bundle is this engine's own, and that is what makes a shared wrap safe to open.** The
    /// commitment a root is checked against comes out of a record this session verified and accepted;
    /// nothing about it is taken from the transfer. ⇒ a wrong root fails here exactly as a minter's
    /// wrong wrap fails, and the sharer gets no say in what this device ends up holding.
    ///
    /// ⚠ Answers with the branches whose roots came up. A wrap for a branch this engine has not
    /// accepted, or one it cannot open, is **skipped and absent from the answer** rather than taken as
    /// a failure of the whole transfer — the caller compares what it asked for with what came back and
    /// shows `partial`.
    ///
    /// ⓘ Additive, and idempotent by [`Engine::hold`]'s rule: a root already held under a slot is not
    /// replaced, and a *different* root under one slot is refused, so two devices sharing the same
    /// history twice is not an event.
    pub fn take_history(
        &mut self,
        channel: &EngineChannelIdentity,
        shared: &[EngineSharedEpoch],
    ) -> Result<Vec<String>> {
        let mut taken = Vec::new();
        for one in shared {
            // ⓘ Looked up first and cloned, because holding a root borrows the engine mutably and the
            // record it is checked against lives inside the same structure.
            let Some(bundle) = self
                .channels
                .get(channel)
                .and_then(|s| s.branches.get(&one.branch_id))
                .map(|record| record.bundle.clone())
            else {
                continue;
            };
            if self.holds_branch(channel, &one.branch_id) {
                taken.push(one.branch_id.clone());
                continue;
            }
            let Some(pair) = self.device_keys.get(&one.wrap.key_id) else {
                continue;
            };
            let wrapped = to_wrapped_epoch_key(one.wrap.clone())?;
            let Ok(root) = unwrap_epoch_key_for_device(
                pair,
                &wrapped,
                &DeviceWrapContext {
                    epoch_key_commitment: &bundle.epoch_key_commitment,
                    epoch_id: &bundle.epoch_id,
                    key_id: &one.wrap.key_id,
                    created_by: &bundle.created_by,
                },
            ) else {
                continue;
            };
            // ⛔⛔ The signed commitment, from the record this engine accepted. A sharer who wrapped
            // some other key produces bytes that open and a root that does not belong to this epoch,
            // and this is where that stops.
            if !commits_to(&channel.founded_by, &bundle, &root)? {
                return Err(EngineError::Invalid(
                    "a shared root does not commit to the epoch it was offered for",
                ));
            }
            self.hold(
                channel,
                &bundle.epoch_id.clone(),
                root,
                Some((&one.branch_id, &bundle)),
            )?;
            taken.push(one.branch_id.clone());
        }
        Ok(taken)
    }
}
