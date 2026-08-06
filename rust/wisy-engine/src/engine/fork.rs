//! Signing and reading the two statements that end an argument about a height: a **withdrawal** by a
//! minter who yields, and a **vote** by a member of the authorised set who carries one rival.
//!
//! ⚡⚡ **Both are signed by the identity key and neither is a message**, because what they settle is
//! *which chain this is* — a question every reader of the channel must answer the same way. A rule
//! carried inside an epoch would be a rule readable only by members holding that epoch's root, and a
//! reader deciding the shape of the chain from something it cannot open is exactly the dependency this
//! protocol has no room for.
//!
//! ⚠⚠ **Standing is checked here and the arithmetic is not.** This layer proves the signature, binds
//! it to the DID through the identity anchor, and refuses a statement about a slot this channel does
//! not have. What a set of such statements *comes to* is [`wisy_protocol::fork`]'s, and it is
//! deliberately somewhere else: the canonicalization must be a pure function of verified evidence, and
//! a verifier that also decided would be a function of what it happened to be told first.

use super::*;

use wisy_protocol::wire::{sign_fork_vote, sign_withdrawal, verify_fork_vote, ForkSlot};

impl Engine {
    /// Sign a withdrawal: disown whatever this identity minted at one slot, and yield to one record.
    ///
    /// ⚠⚠ **It disowns the *slot*, never a named record of this minter's.** A minter who published two
    /// rivals would otherwise withdraw one and keep the other, and the settlement rule would count
    /// them as finished — see [`wisy_protocol::fork::Withdrawal`]. ⓘ Which is also why `yields_to` is
    /// the only record named: the one being agreed with.
    ///
    /// ⚡ **Irrevocable, and there is no revocation call.** A rule that can be taken back is a rule a
    /// reader has to ask *when* about, and *when* is exactly what no reader agrees on.
    pub fn withdraw_at(
        &mut self,
        channel: &EngineChannelIdentity,
        yields_to: &str,
    ) -> Result<EngineForkStatement> {
        let (height, parent) = self.slot_at(channel, yields_to)?;
        let slot = ForkSlot {
            founded_by: &channel.founded_by,
            channel_id: &channel.channel_id,
            height,
            parent: parent.as_deref(),
        };
        let signature = sign_withdrawal(self.identity.signing(), &slot, yields_to).to_vec();
        let statement = EngineForkStatement {
            channel: channel.clone(),
            height,
            parent,
            target: yields_to.to_string(),
            by: self.did.clone(),
            signing_public_key: self.identity.signing_public().to_vec(),
            signature,
        };
        self.accept_withdrawal(&statement)?;
        Ok(statement)
    }

    /// Sign a vote carrying one rival at a contested height.
    ///
    /// ⓘ `k` of these move the **tip** and settle nothing: a quorum is a working majority's answer to
    /// *which one do we carry*, and a conflicting certificate returns the height to an argument rather
    /// than producing a second irreversible answer.
    pub fn vote_for(
        &mut self,
        channel: &EngineChannelIdentity,
        cid: &str,
    ) -> Result<EngineForkStatement> {
        let (height, parent) = self.slot_at(channel, cid)?;
        let slot = ForkSlot {
            founded_by: &channel.founded_by,
            channel_id: &channel.channel_id,
            height,
            parent: parent.as_deref(),
        };
        let signature = sign_fork_vote(self.identity.signing(), &slot, cid).to_vec();
        let statement = EngineForkStatement {
            channel: channel.clone(),
            height,
            parent,
            target: cid.to_string(),
            by: self.did.clone(),
            signing_public_key: self.identity.signing_public().to_vec(),
            signature,
        };
        self.accept_vote(&statement)?;
        Ok(statement)
    }

    /// Read somebody's withdrawal into this channel's evidence.
    ///
    /// ⚡⚡ **A withdrawal by a party who could not have minted here settles nothing and is not an
    /// error**, so it is *kept* rather than refused: the canonicalization filters by the parent's own
    /// `mayMint`, and a verifier that pre-filtered would be applying an authority rule in the one
    /// place it must not — before the arithmetic that is supposed to be a function of the whole set.
    pub fn accept_withdrawal(&mut self, statement: &EngineForkStatement) -> Result<()> {
        let w = Withdrawal {
            height: statement.height,
            parent: statement.parent.clone(),
            yields_to: statement.target.clone(),
            by: statement.by.clone(),
        };
        let bytes = wisy_protocol::wire::withdrawal_transcript(
            &ForkSlot {
                founded_by: &statement.channel.founded_by,
                channel_id: &statement.channel.channel_id,
                height: statement.height,
                parent: statement.parent.as_deref(),
            },
            &statement.target,
        );
        self.check_fork_signature(statement, &bytes)?;
        self.chain_mut(&statement.channel)?
            .branches
            .adopt_withdrawal(w)
    }

    /// Read somebody's vote into this channel's evidence.
    pub fn accept_vote(&mut self, statement: &EngineForkStatement) -> Result<()> {
        let v = Vote {
            height: statement.height,
            parent: statement.parent.clone(),
            cid: statement.target.clone(),
            by: statement.by.clone(),
        };
        let slot = ForkSlot {
            founded_by: &statement.channel.founded_by,
            channel_id: &statement.channel.channel_id,
            height: statement.height,
            parent: statement.parent.as_deref(),
        };
        let signing = to_array::<32>(
            &statement.signing_public_key,
            "fork statement signing public must be 32 bytes",
        )?;
        let signature = to_array::<64>(
            &statement.signature,
            "fork statement signature must be 64 bytes",
        )?;
        verify_fork_vote(&signing, &slot, &statement.target, &signature)
            .map_err(|_| EngineError::Crypto("this vote is not signed by the key it names"))?;
        self.bound_to_did(&statement.by, &signing)?;
        self.chain_mut(&statement.channel)?.branches.adopt_vote(v)
    }

    // --- internals ---------------------------------------------------------

    /// The slot one record sits in: its height, and the record it was built on.
    ///
    /// ⚠⚠ **Read off the record this engine accepted, never off the statement.** A caller stating the
    /// height and the parent of a slot could yield at a slot that does not exist, or — worse — at the
    /// *right* height on the *wrong* parent, which is a withdrawal that looks like it settles a
    /// contest and settles a different one.
    fn slot_at(&self, channel: &EngineChannelIdentity, cid: &str) -> Result<(u64, Option<String>)> {
        let branch = self
            .channels
            .get(channel)
            .and_then(|s| s.branches.get(cid))
            .ok_or(EngineError::Invalid(
                "this engine has not accepted the record this statement is about",
            ))?;
        Ok((
            branch.located.bundle.epoch_number,
            branch.located.bundle.previous_bundle_cid.clone(),
        ))
    }

    fn check_fork_signature(&self, statement: &EngineForkStatement, bytes: &[u8]) -> Result<()> {
        let signing = to_array::<32>(
            &statement.signing_public_key,
            "fork statement signing public must be 32 bytes",
        )?;
        let signature = to_array::<64>(
            &statement.signature,
            "fork statement signature must be 64 bytes",
        )?;
        verify(&signing, bytes, &signature)
            .map_err(|_| EngineError::Crypto("this statement is not signed by the key it names"))?;
        self.bound_to_did(&statement.by, &signing)
    }

    /// That the key which signed is the one this engine has established for that DID.
    ///
    /// ⚠⚠ **The join the transcript cannot make.** A signature proves somebody holding a key wrote the
    /// bytes; `by` is a name written *inside* those bytes. Without this, anybody with any key at all
    /// withdraws in a member's name — and a withdrawal is irreversible, so the damage is not a bad
    /// record but a height settled to a record its supposed yielder never agreed to.
    ///
    /// ⓘ Judged against the identity's **current** signing key, which is right here and not a Q21
    /// case: a fork statement is an act taken now, not a record being walked, so an identity that has
    /// been replaced does not get to make one.
    fn bound_to_did(&self, did: &str, signing: &[u8; 32]) -> Result<()> {
        // ⓘ This engine's own DID has no anchor and needs none: the key it would be compared against
        // is the one it just signed with.
        if did == self.did {
            return if self.identity.signing_public() == *signing {
                Ok(())
            } else {
                Err(EngineError::Invalid(
                    "this statement names this identity and is signed by another key",
                ))
            };
        }
        let anchor = self.identities.get(did).ok_or(EngineError::Invalid(
            "this engine has established no identity for the DID this statement is made in the name of",
        ))?;
        if anchor.signing_public() != signing.as_slice() {
            return Err(EngineError::Invalid(
                "this statement is signed by a key that is not the current one of the DID it names",
            ));
        }
        Ok(())
    }

    fn chain_mut(&mut self, channel: &EngineChannelIdentity) -> Result<&mut ChannelState> {
        self.channels.get_mut(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))
    }
}
