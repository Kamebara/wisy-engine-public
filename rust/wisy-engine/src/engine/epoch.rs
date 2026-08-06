//! The epoch lifecycle: provisioning one, accepting a record that carries one, opening the wrap
//! addressed to this device, and forgetting a root along with everything derived from it.
//!
//! ⚡⚡ **Accepting is the only way a root is held**, which is what makes acceptance a trust boundary
//! rather than a stateless check — see [`Engine::accept_epoch`] and [`Engine::enrich`].

use super::*;

impl Engine {
    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: generate a root, wrap it for every live device key of every member,
    /// state what was read about each of them, sign the bundle, and HOLD the root for message
    /// encryption.
    ///
    /// ⚠⚠ **Liveness is judged at the epoch's own signed `createdAt`, not at the caller's now.** A
    /// minter who could pick the instant could make a recipient `pending` or `expired` and leave them
    /// out while looking honest; a reader who judged at *its* now would answer differently on every
    /// re-read of the same chain. ⇒ the engine selects from each member's packages here, and the
    /// caller's only say is the timestamp it signs.
    ///
    /// ⓘ A member with no live key is not an error: they go into `notWrapped`, which is a signed
    /// statement that this epoch could address nobody of theirs. What *is* an error is an epoch with no
    /// members at all, and one whose minter is not among them — a minter who cannot open the epoch it
    /// just made has produced something nobody can continue.
    pub fn provision_epoch(&mut self, params: EngineProvisionParams) -> Result<EngineBundle> {
        if params.members.is_empty() {
            return Err(EngineError::Invalid("epoch must have at least one member"));
        }
        if !params.members.iter().any(|m| m.did == self.did) {
            return Err(EngineError::Invalid(
                "an epoch's minter must be one of its members",
            ));
        }
        // ⚡ The one thing a minter can be wrong about here. At height 1 the founder *is* whoever mints,
        // and `verify_epoch_genesis` will say so on the reading side — refusing it at the source turns a
        // chain nobody can accept into a call that fails immediately.
        if params.epoch_number == 1 && params.channel.founded_by != self.did {
            return Err(EngineError::Invalid(
                "a genesis epoch is founded by whoever mints it",
            ));
        }
        names_its_predecessor(
            params.epoch_number,
            params.previous_member_set_hash.as_deref(),
            params.previous_bundle_cid.as_deref(),
        )?;
        let policy = to_policy(&params.policy)?;
        let epoch_key = generate_epoch_key()?;
        let created_by = self.did.clone();

        let descriptors: Vec<MemberSetEntry> = params
            .members
            .iter()
            .map(|m| MemberSetEntry {
                did: m.did.clone(),
                role: role_of(m.is_operator),
            })
            .collect();
        let (member_set, member_set_hash) = compute_member_set(&descriptors);

        let commitment = b64(&epoch_key_commitment(
            &epoch_key,
            &EpochKeyCommitCtx {
                channel: channel_of(&params.channel),
                epoch_number: params.epoch_number,
                previous_bundle_cid: params.previous_bundle_cid.as_deref(),
                member_set_hash: &member_set_hash,
            },
        )?);

        let mut wraps: Vec<EngineWrappedKey> = Vec::new();
        let mut snapshot: Vec<EngineDeviceSnapshot> = Vec::new();
        let mut not_wrapped: Vec<EngineNotWrapped> = Vec::new();

        for m in &params.members {
            let packages = to_device_packages(&m.device_keys)?;
            let live: Vec<&DeviceKeyPackage> = packages
                .iter()
                .filter(|p| p.is_live_at(params.created_at))
                .collect();
            if live.is_empty() {
                not_wrapped.push(EngineNotWrapped {
                    did: m.did.clone(),
                    identity_cid: m.identity_cid.clone(),
                    identity_seq: m.identity_seq,
                });
                continue;
            }
            for p in &live {
                let w = wrap_epoch_key_for_device(
                    &epoch_key,
                    &p.ecdh_public,
                    &p.mlkem_public,
                    &DeviceWrapContext {
                        bundle_rkey: &params.bundle_rkey,
                        epoch_number: params.epoch_number,
                        key_id: &p.key_id,
                        created_by: &created_by,
                    },
                )?;
                wraps.push(device_wrap(m.did.clone(), p.key_id.clone(), w));
            }
            snapshot.push(EngineDeviceSnapshot {
                did: m.did.clone(),
                identity_cid: m.identity_cid.clone(),
                identity_seq: m.identity_seq,
                key_ids: live.iter().map(|p| p.key_id.clone()).collect(),
            });
        }

        let (device_wraps_digest, device_claims_digest) = digests(&wraps, &snapshot, &not_wrapped)?;

        let header = DeviceBundleHeader {
            protocol_version: PROTOCOL_VERSION,
            channel_id: &params.channel.channel_id,
            epoch_id: &params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id.as_deref(),
            created_by: &created_by,
            created_at: params.created_at,
            member_set_hash: &member_set_hash,
            previous_member_set_hash: params.previous_member_set_hash.as_deref(),
            previous_bundle_cid: params.previous_bundle_cid.as_deref(),
            epoch_key_commitment: &commitment,
            policy: &policy,
            device_wraps_digest: &device_wraps_digest,
            device_claims_digest: &device_claims_digest,
        };
        let signature = wire::sign_device_bundle(self.identity.signing(), &header).to_vec();

        // ⓘ Held without a branch: the record does not exist yet, so it has no address, and an address
        // this engine invented for it would be the one input D57 refuses. The minter can send once
        // they have accepted their own published record — see [`HeldEpoch::branch`].
        self.hold(&params.channel, &params.epoch_id, epoch_key, None)?;

        Ok(EngineBundle {
            channel_id: params.channel.channel_id,
            epoch_id: params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id,
            created_by,
            created_at: params.created_at,
            member_set: member_set.into_iter().map(member_set_entry).collect(),
            member_set_hash,
            previous_member_set_hash: params.previous_member_set_hash,
            previous_bundle_cid: params.previous_bundle_cid,
            epoch_key_commitment: commitment,
            policy: params.policy,
            device_wraps: wraps,
            device_wraps_digest,
            device_snapshot: snapshot,
            not_wrapped,
            device_claims_digest,
            signature,
            signing_public_key: self.identity.signing_public().to_vec(),
            protocol_version: PROTOCOL_VERSION,
        })
    }

    /// Accept one epoch of a channel's chain: check everything about it, hold its root if it
    /// addresses this device, and advance the channel's state to it.
    ///
    /// ⚡⚡ **One entry point, because the alternative is an ordering every client has to remember.** An
    /// engine that exposes *open this wrap* and *check this epoch* as two calls is an engine whose
    /// safety depends on four clients making the second call, in the right order, on every path — which
    /// is the divergence this crate exists to end. So opening is not public: a root enters the engine
    /// through this function, or through a gate redemption it has already vouched for
    /// ([`Engine::hold_redeemed`]), and never otherwise.
    ///
    /// What it establishes, in order:
    ///
    /// 1. **Where this epoch stands is the engine's own state, never the caller's account of it.** A
    ///    genesis is accepted only where no chain exists yet, anchored to `creator_did`; every later
    ///    epoch must be built on the head this engine last accepted — the height after it, naming the
    ///    CID *it* was read at. ⓘ Re-presenting the accepted head answers with what acceptance
    ///    answered (an at-least-once delivery is not a fault); a rival at or below the head is refused.
    /// 2. The bundle is intact and self-consistent, and the chain rule accepts it: the right height, a
    ///    minter the previous signed set names, roles nobody restated
    ///    ([`verify_epoch_transition`] / [`verify_epoch_genesis`]).
    /// 3. **Every resolved identity record is verified here, and every fact is derived from what
    ///    survived.** The signing key, the sequence, and which device keys were live at the epoch's
    ///    signed instant are read off the verified record, never off an argument — and one DID
    ///    answered for by two records is refused before either is believed.
    /// 4. **The signing key is `createdBy`'s own**, from the minter's verified record. ⚠⚠ Without it
    ///    the chain proves the minter was *a member* and the signature proves *somebody* made the
    ///    bytes, and nothing joins the two: an ex-member with any valid signing key mints epochs in a
    ///    stranger's name and every other check here passes.
    /// 5. Device coverage against what the reader resolved, and the sequence ratchet (D43) — against
    ///    the floor this engine's own acceptances raised, which no argument can lower.
    /// 6. The wrap addressed to a device key this engine holds, if there is one, opened and checked
    ///    against the epoch's commitment.
    ///
    /// ⓘ A member the reader could not resolve is simply absent from `resolved` — except the minter,
    /// whose record is not optional. An epoch nobody can attribute is one this function refuses rather
    /// than accepts-and-notes, because *who signed it* is the question every later rule is measured
    /// against.
    ///
    /// On `Err` the channel's state is unchanged — except that a gate candidate proven wrong by this
    /// epoch's commitment has been discarded, which is exactly what lets the same call succeed when
    /// retried.
    pub fn accept_epoch(&mut self, params: EngineAcceptParams) -> Result<EngineAcceptedEpoch> {
        let EngineAcceptParams {
            next,
            founded_by,
            resolved,
        } = params;
        let bundle = &next.bundle;
        // ⚡⚡ Which channel this is, and it is not the rkey. The same rkey in another repository is
        // another channel (D10) — before this pair was the key, an honest second channel that happened
        // to reuse an id was refused as *the creator is not the one this chain was anchored to*, and
        // whichever of the two arrived first owned the slot for ever.
        let channel = EngineChannelIdentity {
            founded_by: founded_by.clone(),
            channel_id: bundle.channel_id.clone(),
        };

        // 1 · Where this epoch stands, judged against the engine's own state.
        let delta = match self.channels.get(&channel) {
            None => {
                if bundle.epoch_number != 1 {
                    return Err(EngineError::Invalid(
                        "an epoch after the first cannot be accepted before the chain that leads to it",
                    ));
                }
                verify_epoch_genesis(bundle, &founded_by)?;
                EngineTransitionDelta::default()
            }
            Some(state) => {
                let head = &state.head;
                if bundle.epoch_number == head.bundle.epoch_number && next.cid == head.cid {
                    // ⚡ Re-presenting the head re-derives access rather than replaying it: a fresh
                    // session that loaded a checkpoint has the acceptance and none of the keys, and
                    // `held` is a fact about this key store at this moment. ⓘ A fault taking the root
                    // up is refused here exactly as it would be on a first acceptance — the record
                    // being one this engine has seen before does not make its wrap any less broken.
                    self.take_up(&channel)?;
                    // ⚡⚡ **And the evidence beside it is read, which it used to not be.** Returning
                    // here on the strength of *I have seen this record* threw away every identity
                    // record the caller had just fetched — so a member unresolvable at acceptance
                    // stayed unattributable for the life of the epoch, and the only ways out were a
                    // new epoch or a fresh engine re-walking the chain. See [`Engine::enrich`].
                    return self.enrich(&channel, &resolved);
                }
                if bundle.epoch_number <= head.bundle.epoch_number {
                    // ⚡⚡ A rival. At a contested height every field the two records can state about
                    // themselves agrees; what settles it is that this engine already accepted one of
                    // them, and a decision taken is not retaken because somebody re-asks.
                    return Err(EngineError::Invalid(
                        "this height is already accepted, and this is not the record it was accepted at",
                    ));
                }
                if bundle.epoch_number > head.bundle.epoch_number + 1 {
                    return Err(EngineError::Invalid(
                        "it is built above the accepted head, and the chain between them is missing",
                    ));
                }
                // ⚡⚡ The predecessor is the head this engine accepted, named by the address *it* was
                // read at — never by a claim the new epoch makes about its own parentage. Two rivals
                // at height `N` can agree on every stated field; only this says which one the chain
                // continued from.
                if bundle.previous_bundle_cid.as_deref() != Some(head.cid.as_str()) {
                    return Err(EngineError::Invalid(
                        "it does not name the record its predecessor was read at",
                    ));
                }
                // ⓘ The founder is the policy authority `mayMint: creator` reads. They are the same DID
                // until D6's transfer separates governing a channel from having founded it; the chain
                // rule will read the founder either way, which is why the state keys on it.
                verify_epoch_transition(&head.bundle, bundle, &founded_by)?
            }
        };

        // 3 · Evidence: every record verified, continued from the identity this engine has already
        // established for that member, and every fact derived from what survived.
        let Evidence {
            readings,
            established,
        } = verify_readings(&resolved, bundle.created_at, &self.identities)?;

        // 4 · ⚡⚡ The join the chain rule cannot make. `createdBy` is a name the bundle writes about
        // itself; the identity record binds that name to a signing key inside one signature.
        let minter = readings
            .get(bundle.created_by.as_str())
            .ok_or(EngineError::Invalid(
                "the minter's identity record was not resolved, so who signed this epoch is unestablished",
            ))?;
        coverage::verify_minter_key(
            &bundle.created_by,
            &to_array::<32>(
                &bundle.signing_public_key,
                "bundle signing public must be 32 bytes",
            )?,
            &minter.did,
            &minter.signing,
        )
        .map_err(coverage_refused)?;

        // 5 · Coverage, against the reader's findings and the engine's own floor.
        let live: Vec<Vec<&str>> = readings
            .values()
            .map(|r| r.live.iter().map(String::as_str).collect())
            .collect();
        let resolved_view: BTreeMap<&str, ResolvedIdentity> = readings
            .values()
            .zip(&live)
            .map(|(r, keys)| {
                (
                    r.did.as_str(),
                    ResolvedIdentity::Seen {
                        identity_cid: &r.cid,
                        identity_seq: r.seq,
                        live_key_ids: keys,
                        signing_public: &r.signing,
                    },
                )
            })
            .collect();
        let mut floor = self
            .channels
            .get(&channel)
            .map(|s| s.floor.clone())
            .unwrap_or_default();
        let entries = entries_of(bundle);
        let verified = check_coverage(bundle, &entries, &resolved_view, &floor)?;

        // 6 · ⚠⚠ **And the join above was only worth the record it was made against.** The minter's
        // key was joined to whatever the reader resolved for that DID; the rule that has just run says
        // whether that was the record this epoch *cites*. Resolving something else answers a different
        // question — coverage says so by returning the member as `unverified` — so accepting on it
        // would credit an exhibit the same acceptance had already declined to credit, which is exactly
        // what a server able to serve one record in place of another needs.
        if !verified
            .confirmed()
            .contains_key(bundle.created_by.as_str())
        {
            return Err(EngineError::Invalid(
                "the record resolved for the minter is not the one this epoch cites, so who signed it is unestablished",
            ));
        }

        // 7 · Last of the checks, because nothing above it depends on this engine being a member at
        // all: a reader walking a chain for a channel it is not in accepts every epoch and holds none.
        // ⓘ [`Engine::open_epoch`] reads; it installs nothing.
        let root = self.open_epoch(&founded_by, bundle, &next.rkey)?;

        coverage::raise_seq_floor(&mut floor, &verified);
        // ⚡⚡ **Only what coverage confirmed is established.** A record resolved at some other address
        // than the one this epoch cites, and a record about somebody this epoch never names, are both
        // exhibits for a question nobody asked — and adopting either would let a server that cannot
        // beat the anchor simply write it, once, from a record no rule ever looked at. ⓘ The map is
        // DID-keyed, so `firstContact` comes out sorted without being sorted.
        let mut first_contact = Vec::new();
        let mut anchors = Vec::new();
        let mut rows = Vec::new();
        for (did, e) in established {
            if !verified.confirmed().contains_key(&did) {
                continue;
            }
            if e.first_contact {
                first_contact.push(did.clone());
            }
            rows.extend(e.devices);
            // ⚡ Only the members this epoch confirmed move; a member it said nothing about keeps the
            // identity this engine last established for them. An acceptance is not an occasion to
            // forget.
            anchors.push((did, e.anchor));
        }
        // ⚠⚠ **The line between deciding and committing, and everything fallible is above it.** The
        // catalog's verdict is asked for here rather than taken row by row while the anchors go in —
        // because a refusal raised halfway had already held the root, established the members sorted
        // before the offending one, and written their device keys, for a chain it then declined to
        // advance. A caller cannot undo any of that, and the retry meets the wreckage of the attempt.
        let fresh = self.stage_devices(rows)?;
        if let Some(key) = root {
            self.hold(&channel, &bundle.epoch_id, key, Some(&next))?;
        }
        self.install_devices(fresh);
        self.identities.extend(anchors);
        let last = AcceptedRecord {
            epoch_id: bundle.epoch_id.clone(),
            delta,
            confirmed: seq_floor(verified.confirmed()),
            unverified: verified.unverified().to_vec(),
            seq_floor: seq_floor(&floor),
            first_contact,
        };
        // ⓘ Answered from the key store like every other acceptance, rather than from what this call
        // happened to do: a joiner who redeemed a gate holds the root without any wrap addressing them,
        // and *did this bundle carry a wrap for me* is not the question the caller asked.
        let accepted = self.answer(&channel, &last);
        // ⓘ The chains carry across the height, because they are per **branch** and not per head: a
        // message of epoch `N` can still arrive after `N+1` is accepted, and its chain is the one that
        // knows which of its positions have already been spent.
        let chains = self
            .channels
            .remove(&channel)
            .map(|s| s.chains)
            .unwrap_or_default();
        self.channels.insert(
            channel,
            ChannelState {
                head: next,
                floor,
                last,
                chains,
            },
        );
        Ok(accepted)
    }

    /// Open the wraps this device is addressed by, if this epoch addressed any.
    ///
    /// ⚡ The whole wrap context comes out of the bundle and the rkey it was read at, so there is no
    /// second copy of it for a caller to get wrong. The device keys are chosen the same way: the engine
    /// works through the wraps addressed to key ids it holds, rather than being told which of its own to
    /// try.
    ///
    /// ⚠⚠ **Every one of them, and not the first that opens.** A device rotating its key holds two at
    /// once and is addressed twice, which is the entire point of the overlap — so a stop-at-the-first
    /// read makes the incoming key's wrap unobservable for precisely as long as the outgoing key is
    /// alive to hide it. ⓘ The failure is then permanent and silent: the old key is destroyed on
    /// schedule, the root goes with it, and what is left is a signed epoch that passes coverage.
    ///
    /// ⚡⚡ **And the root is checked against the epoch's published commitment before it is returned.** A
    /// key that decrypts and then does not commit is a key for a different epoch — the ordinary unwrap
    /// is self-checking at the cost of one HKDF, which is what manifest item 11 bought beyond D44.
    /// ⓘ That is also what makes *an epoch has one root* checkable here rather than assumed: a value
    /// that reproduces the commitment **is** the root, so a second wrap is compared against the first
    /// and only the first is committed against. Two roots that both committed would be a KDF collision,
    /// and the comparison names the fault that can actually happen.
    ///
    /// ⓘ `None` — no wrap for this device — is not an error, and a wrap that *is* here and does not
    /// open is: the first is what a non-member sees, and the second is somebody's fault.
    pub(super) fn open_epoch(
        &self,
        founded_by: &str,
        bundle: &EngineBundle,
        bundle_rkey: &str,
    ) -> Result<Option<Zeroizing<[u8; EPOCH_KEY_LEN]>>> {
        let mut root: Option<Zeroizing<[u8; EPOCH_KEY_LEN]>> = None;
        for mine in bundle
            .device_wraps
            .iter()
            .filter(|w| self.device_keys.contains_key(&w.key_id))
        {
            let pair = &self.device_keys[&mine.key_id];
            let wrapped = to_wrapped_epoch_key(mine.clone())?;
            let key = unwrap_epoch_key_for_device(
                pair,
                &wrapped,
                &DeviceWrapContext {
                    bundle_rkey,
                    epoch_number: bundle.epoch_number,
                    key_id: &mine.key_id,
                    created_by: &bundle.created_by,
                },
            )?;

            match &root {
                None => {
                    if !commits_to(founded_by, bundle, &key)? {
                        return Err(EngineError::Invalid(
                            "the unwrapped root does not commit to this epoch",
                        ));
                    }
                    root = Some(key);
                }
                Some(first) => {
                    if !bool::from(first.as_slice().ct_eq(key.as_slice())) {
                        return Err(EngineError::Invalid(
                            "two wraps addressed to this device open to different roots",
                        ));
                    }
                }
            }
        }
        Ok(root)
    }

    /// Hold a root a gate redemption produced, against the epoch's own signed commitment.
    ///
    /// ⚡⚡ **A gate proves the code, and says nothing about which epoch the key inside belongs to.**
    /// The envelope names an `epochId` nobody signed, so holding what it hands over on its own say-so
    /// let a forgery take the slot: an epoch has one key, so a wrong key arriving first would refuse
    /// the right one for ever, for the price of one record. The epoch's `epochKeyCommitment` is a KDF
    /// over the real root and that epoch's own coordinates ⇒ a key that reproduces it **is** the root.
    ///
    /// ⚡ **So the epoch has to be accepted first, and that ordering removes the problem rather than
    /// reporting it.** An earlier draft parked an unvouched key until an acceptance could judge it —
    /// and a parked forgery then made an *honest* epoch's acceptance fail, which is the wrong party
    /// punished and a refusal a stranger can steer. ⓘ Nothing is lost: the gate envelope comes off a
    /// channel record the joiner has already read, and accepting that channel's epoch needs no key at
    /// all — a non-member accepts every epoch and holds none.
    pub(super) fn hold_redeemed(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key: Zeroizing<[u8; EPOCH_KEY_LEN]>,
    ) -> Result<()> {
        let head = self
            .channels
            .get(channel)
            .map(|s| s.head.clone())
            .filter(|h| h.bundle.epoch_id == epoch_id)
            .ok_or(EngineError::Invalid(
                "this epoch is not the accepted head of that channel, so nothing can vouch for the key",
            ))?;
        if !commits_to(&channel.founded_by, &head.bundle, &key)? {
            return Err(EngineError::Invalid(
                "a redeemed gate key does not commit to this epoch",
            ));
        }
        self.hold(channel, epoch_id, key, Some(&head))
    }

    /// Take up the root of a channel's accepted head, if this session can now open it and does not
    /// already hold it. Answers whether it is held afterwards.
    ///
    /// ⚡⚡ **Because `held` is a fact about a key store and acceptance is a fact about a chain, and a
    /// checkpoint carries only the second.** A restored session has the whole accepted head — the
    /// bundle, its rkey, its wraps — and no keys at all; the wrap addressed to this device is sitting
    /// inside the state it just loaded. So there is nothing for a caller to supply and no new operation
    /// to call: the two events that can change the answer are *a device key arrived*
    /// ([`Engine::load_device_key`]) and *acceptance state arrived*
    /// ([`Engine::import_channel_checkpoint`]), and both run this. ⇒ neither order of the two leaves a
    /// session that accepted an epoch unable to read it.
    ///
    /// ⚠⚠ **`Ok(false)` is *not addressed*, and a fault is an `Err`.** The two are one answer only if a
    /// bad wrap is as ordinary as no wrap, and it is the opposite: *no wrap for this device* is what
    /// every non-member sees, while *a wrap for this device that will not open* is somebody's fault and
    /// the only place it can ever be noticed. Collapsed into `false`, a minter who addressed a member
    /// with a ciphertext that decrypts to nothing looks exactly like a minter who left them out —
    /// deliberately, and undetectably, for as long as nobody re-walks the chain.
    ///
    /// ⚠⚠ **And already holding the root is not a reason to skip the wraps.** *The root is up* and *every
    /// wrap written to me opens* are two different facts, and this is the sweep that establishes the
    /// second: a key arriving to a channel whose root another key already opened is exactly the rotation
    /// case, and answering `true` off the key store would retire the check at the moment it is owed.
    /// ⓘ The answer is still read off the store afterwards, so a root taken up by a redeemed gate — with
    /// no wrap addressing this device at all — is reported held rather than absent.
    pub(super) fn take_up(&mut self, channel: &EngineChannelIdentity) -> Result<bool> {
        let Some(state) = self.channels.get(channel) else {
            return Ok(false);
        };
        let epoch_id = state.head.bundle.epoch_id.clone();
        let head = state.head.clone();
        match self.open_epoch(&channel.founded_by, &head.bundle, &head.rkey)? {
            Some(key) => {
                self.hold(channel, &epoch_id, key, Some(&head))?;
                Ok(true)
            }
            None => Ok(self.holds_epoch(channel, &epoch_id)),
        }
    }

    /// Add verified device verify keys to the catalog, refusing a second and different key under a
    /// name already taken.
    ///
    /// ⚡ **Nothing here ever overwrites**, and the refusal is an alarm rather than a gate: a key id is
    /// the hash of the package's own signed transcript, and the verify key is inside that transcript,
    /// so two different keys under one `(did, keyId)` means either a verifier stopped checking that a
    /// key id is its package's hash, or SHA-256 collided. Both are worth a name.
    ///
    /// ⚠⚠ **Two calls and not one, because adopting can fail and every path that adopts has already
    /// changed something by the time it does.** A verdict is asked for first
    /// ([`Engine::stage_devices`]) and the survivors are installed afterwards
    /// ([`Engine::install_devices`], which cannot fail) — so a refusal is a refusal rather than a
    /// half-written engine. ⓘ There is deliberately no wrapper that does both: the wrapper is what
    /// every caller reached for, and reaching for it is the mistake.
    ///
    /// Which of these rows the catalog does not already have — refusing the whole set if any of them
    /// contradicts a row already held, or contradicts another row in the same set.
    ///
    /// ⚠⚠ **The second case is not theoretical padding.** One acceptance carries the records of every
    /// member it confirmed, so two members' walks can name one `(did, keyId)` between them; checking
    /// each row only against the *stored* catalog would let the first of a contradicting pair through
    /// and answer the second by whichever it happened to reach first.
    pub(super) fn stage_devices(&self, entries: Vec<CatalogRow>) -> Result<Vec<CatalogRow>> {
        let mut fresh: BTreeMap<(String, String), [u8; SIGN_KEY_LEN]> = BTreeMap::new();
        for (name, key) in entries {
            let known = self.devices.get(&name).or_else(|| fresh.get(&name));
            match known {
                Some(known) if *known != key => {
                    return Err(EngineError::Invalid(
                        "two different device verify keys are claimed under one key id",
                    ))
                }
                Some(_) => {}
                None => {
                    fresh.insert(name, key);
                }
            }
        }
        Ok(fresh.into_iter().collect())
    }

    /// Install rows [`Engine::stage_devices`] has already vouched for. Infallible on purpose: it runs
    /// after the point of no return, where a `Result` would be a fault with nowhere to go.
    pub(super) fn install_devices(&mut self, entries: Vec<CatalogRow>) {
        self.devices.extend(entries);
    }

    /// Fold evidence that arrived **after** an epoch was accepted into what this engine knows, without
    /// touching the chain it accepted.
    ///
    /// ⚡⚡ **Re-presenting the head used to return before the evidence beside it was looked at, and
    /// that made an ordinary outage permanent.** A member the reader could not resolve at acceptance is
    /// recorded `unverified`, and since [[D60]] their messages cannot be attributed at all — so a
    /// channel accepted while one PDS was down stayed unreadable for that member until a *new* epoch
    /// was minted, or the whole chain was re-walked from genesis into a fresh engine. Neither is
    /// something a reader can cause, and both are absurd answers to *their server came back*.
    ///
    /// ⚠⚠ **What may move and what may not.** This adds confirmed identities, raises the sequence
    /// floor, and fills the device catalog — every one of them a fact the same records would have
    /// established at acceptance. It does **not** touch the head, the branch, the held roots or the
    /// message chains: evidence answers *who*, and *which record the chain continued from* was settled
    /// by the acceptance and is not re-opened by somebody producing a document afterwards.
    ///
    /// ⓘ The minter join is not re-run and does not need to be — it was established when this record
    /// became the head, and its answer is in [`ChannelState::last`]. What re-runs is coverage, which is
    /// what decides whether a record answers the question *this epoch* asked.
    fn enrich(
        &mut self,
        channel: &EngineChannelIdentity,
        resolved: &[EngineLocatedIdentity],
    ) -> Result<EngineAcceptedEpoch> {
        let state = self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))?;
        let bundle = state.head.bundle.clone();
        let mut floor = state.floor.clone();
        let mut last = state.last.clone();

        let Evidence {
            readings,
            established,
        } = verify_readings(resolved, bundle.created_at, &self.identities)?;
        let live: Vec<Vec<&str>> = readings
            .values()
            .map(|r| r.live.iter().map(String::as_str).collect())
            .collect();
        let resolved_view: BTreeMap<&str, ResolvedIdentity> = readings
            .values()
            .zip(&live)
            .map(|(r, keys)| {
                (
                    r.did.as_str(),
                    ResolvedIdentity::Seen {
                        identity_cid: &r.cid,
                        identity_seq: r.seq,
                        live_key_ids: keys,
                        signing_public: &r.signing,
                    },
                )
            })
            .collect();
        let entries = entries_of(&bundle);
        let verified = check_coverage(&bundle, &entries, &resolved_view, &floor)?;
        coverage::raise_seq_floor(&mut floor, &verified);

        // ⚠ Staged before anything moves, for [`Engine::accept_epoch`]'s reason: late evidence that
        // turns out to contradict the catalog must leave the channel exactly as it found it.
        let mut anchors = Vec::new();
        let mut rows = Vec::new();
        for (did, e) in established {
            if !verified.confirmed().contains_key(&did) {
                continue;
            }
            rows.extend(e.devices);
            if e.first_contact && !last.first_contact.contains(&did) {
                last.first_contact.push(did.clone());
            }
            anchors.push((did, e.anchor));
        }
        let fresh = self.stage_devices(rows)?;
        self.install_devices(fresh);
        self.identities.extend(anchors);

        // ⓘ The answer is rebuilt from the union rather than replaced by this call's view: a caller
        // that resolves one straggler has said nothing about the members the acceptance already
        // confirmed, and an answer that forgot them would report a channel going backwards.
        let mut confirmed: BTreeMap<String, u64> = last
            .confirmed
            .iter()
            .map(|c| (c.did.clone(), c.seq))
            .collect();
        for (did, seq) in verified.confirmed() {
            let entry = confirmed.entry(did.clone()).or_insert(*seq);
            *entry = (*entry).max(*seq);
        }
        last.unverified.retain(|did| !confirmed.contains_key(did));
        last.confirmed = seq_floor(&confirmed);
        last.first_contact.sort();
        last.seq_floor = seq_floor(&floor);

        let accepted = self.answer(channel, &last);
        let state = self.channels.get_mut(channel).expect("looked up above");
        state.floor = floor;
        state.last = last;
        Ok(accepted)
    }

    /// One acceptance's result with `held` read off the key store rather than off what was recorded.
    pub(super) fn answer(
        &self,
        channel: &EngineChannelIdentity,
        last: &AcceptedRecord,
    ) -> EngineAcceptedEpoch {
        EngineAcceptedEpoch {
            epoch_id: last.epoch_id.clone(),
            delta: last.delta.clone(),
            confirmed: last.confirmed.clone(),
            unverified: last.unverified.clone(),
            seq_floor: last.seq_floor.clone(),
            first_contact: last.first_contact.clone(),
            held: self.holds_epoch(channel, &last.epoch_id),
        }
    }

    /// Hold a root under one channel's epoch, refusing a second and different answer.
    ///
    /// ⚡⚡ **An epoch has one key, so a second one is a fault and never an update.** Every path that
    /// installs a root comes through here — acceptance, a vouched gate redemption, minting — and the
    /// rule is the same for all of them: re-holding what is already held is a no-op, and holding
    /// something else under a name already taken is refused. ⚠ Without it, a root arriving by any
    /// route at all silently replaces one that arrived by a checked one.
    ///
    /// ⚠⚠ The name is **the channel and the epoch**, never the epoch alone — see [`Engine::epoch_keys`]
    /// for the denial that keying on a minter-chosen string invites.
    /// ⚡ `at` is the record this epoch was accepted at, when there is one. Re-holding what is already
    /// held is a no-op **except** for the branch: a root minted before its record was published gets
    /// the address the first time an acceptance supplies it, which is the whole of how a minter becomes
    /// able to send into their own epoch.
    pub(super) fn hold(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key: Zeroizing<[u8; EPOCH_KEY_LEN]>,
        at: Option<&EngineLocatedBundle>,
    ) -> Result<()> {
        let branch = at.map(|located| Branch {
            cid: located.cid.clone(),
            tag: branch_tag_of(key.as_slice(), channel, &located.cid),
            senders: admissible_senders(&located.bundle),
            protocol_version: located.bundle.protocol_version,
        });
        let slot = (channel.clone(), epoch_id.to_string());
        if let Some(existing) = self.epoch_keys.get_mut(&slot) {
            if !bool::from(existing.root.as_slice().ct_eq(key.as_slice())) {
                return Err(EngineError::Invalid(
                    "a different key is already held for this epoch",
                ));
            }
            if existing.branch.is_none() {
                existing.branch = branch;
            }
            return Ok(());
        }
        self.epoch_keys
            .insert(slot, HeldEpoch { root: key, branch });
        Ok(())
    }

    /// Whether this engine currently holds the key for one channel's epoch.
    pub fn holds_epoch(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> bool {
        self.epoch_keys
            .contains_key(&(channel.clone(), epoch_id.to_string()))
    }

    /// Drop a single held epoch key **and every secret derived from it** (all zeroized on drop).
    /// No-op if not held.
    ///
    /// ⚠⚠ **The root was never the only thing to erase.** Each branch of that epoch carries a send
    /// chain key and a receive chain key — each of which opens every position from where it stands
    /// onwards — plus the retained keys of positions that never arrived. Removing the root and leaving
    /// those is not an erasure, and the checkpoint written afterwards would have carried them all
    /// forward into the next session.
    ///
    /// ⓘ **What that costs, said plainly:** history this device already read stays read, and history it
    /// has not is only reachable by replaying the records in order under a root that has come back —
    /// from a re-walk or from the History Vault. ⚡ And a branch whose chains were dropped is one
    /// [`Engine::seal_message`] refuses to send on, because a chain that restarts at zero writes a
    /// second message at a coordinate this key has already used.
    pub fn forget_epoch(&mut self, channel: &EngineChannelIdentity, epoch_id: &str) {
        let branch = self
            .epoch_keys
            .remove(&(channel.clone(), epoch_id.to_string()))
            .and_then(|held| held.branch)
            .map(|b| b.cid);
        if let (Some(cid), Some(state)) = (branch, self.channels.get_mut(channel)) {
            state.chains.forget_branch(&cid);
        }
    }

    /// Drop every held epoch key and every message chain derived from any of them.
    pub fn forget_all_epochs(&mut self) {
        self.epoch_keys.clear();
        for state in self.channels.values_mut() {
            state.chains.forget_all();
        }
    }
}
