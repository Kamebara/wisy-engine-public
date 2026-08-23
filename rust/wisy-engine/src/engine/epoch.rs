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
        // ⚠⚠ **Before a root is drawn.** An epoch has exactly one, so answering a bad argument after
        // generating one would spend this height on a bundle nobody will ever see.
        writes_a_readable_instant(
            params.created_at,
            "an epoch is dated at an instant this protocol can carry",
        )?;
        names_its_predecessor(
            params.epoch_number,
            params.previous_member_set_hash.as_deref(),
            params.previous_branch_id.as_deref(),
        )?;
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
                previous_branch_id: params.previous_branch_id.as_deref(),
                member_set_hash: &member_set_hash,
            },
        )?);

        // ⚡⚡ **A code-gated channel draws a fresh door here, at every height, and the caller has no
        // say in it** (D32.1j). There is exactly one lawful shape for the successor gate,
        // `verify_epoch_transition` refuses anything else, and asking three bindings and every client
        // to arrive at it independently is precisely how *one code, one entry* was lost the first
        // time — settled and proved in July 2026, then carried forward by a client that never thought
        // about it.
        //
        // ⚠⚠ **After the commitment, and that ordering is forced.** The code is sealed under this
        // epoch's own root and bound to the commitment, so the policy cannot exist before the root
        // does: `root → commitment → code seal → policy → signed transcript → branchId`, one way.
        let params = EngineProvisionParams {
            policy: mint_rotating_gate(
                params.policy,
                epoch_key.as_slice(),
                &commitment,
                &created_by,
                params.created_at,
            )?,
            ..params
        };
        let policy = to_policy(&params.policy)?;

        // ⚡⚡ **The version is derived from the policy and never chosen** — the lowest one that can
        // carry these rules, floored at the predecessor's so a chain cannot walk back. ⇒ a channel
        // that never excludes anybody stays on protocol 5 and stays readable by every client already
        // shipped, and the height that first states a refusal is the height that crosses.
        let protocol_version = wisy_protocol::protocol_version_for(&policy)
            .max(params.previous_protocol_version.unwrap_or(0));

        // ⚡⚡ **The minter is held to the rule every reader will apply** (Q32/D3.1). A bundle whose own
        // signed rules refuse a member of its own signed set is one nobody accepts — so it is refused
        // *here*, before a root exists and before anything is published, rather than signed and left
        // for the channel to discover. ⓘ This is also what makes a kick one operation: the caller
        // writes the exclusion and drops the member in the same mint, or it does not mint.
        wisy_protocol::exclusion::policy_and_membership_agree(
            &policy,
            protocol_version,
            &member_set.iter().map(|m| m.did.clone()).collect::<Vec<_>>(),
        )
        .map_err(refused)?;

        let mut wraps: Vec<EngineWrappedKey> = Vec::new();
        let mut snapshot: Vec<EngineDeviceSnapshot> = Vec::new();
        let mut not_wrapped: Vec<EngineNotWrapped> = Vec::new();

        for m in &params.members {
            let mut packages = to_device_packages(&m.device_keys)?;
            // ⚡⚡ **The successions this member published, folded in at this epoch's own instant.** A
            // renewed key is one of theirs and is not in their record; a minter that could not see it
            // would report the member unaddressable while every reader can see a live key of
            // theirs — which is the exact shape coverage refuses, so the epoch would be signed and
            // then rejected by everybody.
            let theirs: Vec<EngineDeviceRenewal> = params
                .renewals
                .iter()
                .filter(|r| r.did == m.did)
                .cloned()
                .collect();
            packages.extend(renewed_keys(&packages, &theirs)?);
            let live: Vec<&DeviceKeyPackage> = packages
                .iter()
                .filter(|p| p.is_live_at(params.created_at))
                .collect();
            if live.is_empty() {
                not_wrapped.push(EngineNotWrapped {
                    did: m.did.clone(),
                    identity_record_id: m.identity_record_id.clone(),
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
                        epoch_key_commitment: &commitment,
                        epoch_id: &params.epoch_id,
                        key_id: &p.key_id,
                        created_by: &created_by,
                    },
                )?;
                wraps.push(device_wrap(m.did.clone(), p.key_id.clone(), w));
            }
            snapshot.push(EngineDeviceSnapshot {
                did: m.did.clone(),
                identity_record_id: m.identity_record_id.clone(),
                identity_seq: m.identity_seq,
                key_ids: live.iter().map(|p| p.key_id.clone()).collect(),
            });
        }

        let (device_wraps_digest, device_claims_digest) = digests(&wraps, &snapshot, &not_wrapped)?;
        // ⓘ Computed from the exhibits the caller carried, translated through the same reader every
        // verifier uses — so a proof this minter cannot parse is refused *here*, rather than signed
        // into a bundle nobody else will accept.
        let admissions_digest = wire::admissions_digest(&to_admissions(&params.admissions)?);

        let header = DeviceBundleHeader {
            protocol_version,
            channel_id: &params.channel.channel_id,
            epoch_id: &params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id.as_deref(),
            created_by: &created_by,
            created_at: params.created_at,
            member_set_hash: &member_set_hash,
            previous_member_set_hash: params.previous_member_set_hash.as_deref(),
            previous_branch_id: params.previous_branch_id.as_deref(),
            epoch_key_commitment: &commitment,
            policy: &policy,
            device_wraps_digest: &device_wraps_digest,
            device_claims_digest: &device_claims_digest,
            admissions_digest: &admissions_digest,
            authority_version: self.declared_authority(),
        };
        let signature = self
            .acting()
            .sign(&wire::device_bundle_signing_transcript(&header))
            .to_vec();

        // ⓘ Held without a branch: a branch id is a hash of a *signed* record, and the signature is
        // made on the line below — so at this instant the epoch genuinely has no name, and the only
        // one available would be the `epochId` its own minter chose, which is the input D57 refuses.
        // The minter can send once they have accepted their own published record — see
        // [`HeldEpoch::branch`].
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
            previous_branch_id: params.previous_branch_id,
            epoch_key_commitment: commitment,
            policy: params.policy,
            device_wraps: wraps,
            device_wraps_digest,
            device_snapshot: snapshot,
            not_wrapped,
            device_claims_digest,
            admissions: params.admissions,
            admissions_digest,
            signature,
            // ⚡ The acting key, which on a device is that device's own. Readers accept it because the
            // account signed the package naming it ([`wisy_protocol::delegation`]) — nothing is
            // borrowed and nothing is copied.
            signing_public_key: self.acting_public().to_vec(),
            protocol_version,
            authority_version: self.declared_authority(),
        })
    }

    /// Accept one epoch of a channel's chain: check everything about it, hold its root if it
    /// addresses this device, and advance the channel's state to it.
    ///
    /// ⚡⚡ **One entry point, because the alternative is an ordering every client has to remember.** An
    /// engine that exposes *open this wrap* and *check this epoch* as two calls is an engine whose
    /// safety depends on four clients making the second call, in the right order, on every path — which
    /// is the divergence this crate exists to end. So opening is not public: a root enters the engine
    /// through this function and by no other route at all. ⓘ There used to be a second — a gate
    /// redemption, vouched for after the fact — and deleting the v4 gate deleted it, because a gate
    /// hands over no key to hold.
    ///
    /// ⚡⚡ **And it is the only complete acceptance verdict this crate has.** Everything else exported
    /// answers a narrower question and now says so in its name: [`verify_epoch_bundle`] is a record
    /// against itself, [`inspect_epoch_transition`] is the chain rule and authenticates no admission
    /// exhibit. ⓘ A caller deciding whether to *trust* an epoch calls this one; the
    /// others are for inspecting a record it has not decided about.
    ///
    /// What it establishes, in order:
    ///
    /// 1. **Where this epoch stands is the engine's own state, never the caller's account of it.** A
    ///    genesis is accepted only where no chain exists yet, anchored to `creator_did`; every later
    ///    epoch must name a record this engine has already accepted as the one it was built on. ⓘ
    ///    Re-presenting an accepted record answers with what acceptance answered — an at-least-once
    ///    delivery is not a fault.
    /// 2. The bundle is intact and self-consistent, and the chain rule accepts it: the right height, a
    ///    minter the previous signed set names, roles nobody restated
    ///    ([`check_transition_rule`] / [`verify_epoch_genesis`]).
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
            next: bundle,
            founded_by,
            resolved,
        } = params;
        let bundle = &bundle;
        // ⚡⚡ Which channel this is, and it is not the rkey. The same rkey in another repository is
        // another channel (D10) — before this pair was the key, an honest second channel that happened
        // to reuse an id was refused as *the creator is not the one this chain was anchored to*, and
        // whichever of the two arrived first owned the slot for ever.
        let channel = EngineChannelIdentity {
            founded_by: founded_by.clone(),
            channel_id: bundle.channel_id.clone(),
        };

        // ⚡⚡ **The record's name, computed here and taken from no caller (D64).** Every lookup, every
        // slot, every tag and every row of evidence below keys on this — and it is a hash of the bytes
        // the minter signed, so the same signed record fetched from two places is one record, and two
        // different signed records can never share a name. ⓘ Not *nobody chooses it*: a minter chooses
        // what it signs. See [`branch_id_of`] for the property that actually holds.
        let branch_id = branch_id_of(bundle)?;

        // 1 · A record this engine has already accepted. ⚡ Re-presenting it re-derives access rather
        // than replaying it: a fresh session that loaded a checkpoint has the acceptance and none of
        // the keys, and `held` is a fact about this key store at this moment. ⓘ A fault taking the
        // root up is refused here exactly as on a first acceptance — a record being one this engine
        // has seen before does not make its wrap any less broken.
        if let Some(held) = self
            .channels
            .get(&channel)
            .and_then(|s| s.branches.get(&branch_id))
            .map(|b| b.bundle.clone())
        {
            // ⚠⚠ **A duplicate has to *be* a duplicate, and the branch id is not enough to say so.**
            // The name is a hash of the signed transcript, and a signature is not inside a transcript
            // over itself — nor are the member set and the wrap list, which it carries only digests
            // of. So every one of those could be replaced while the name stayed the accepted record's
            // own, and the early return would answer `Ok` for bytes nobody signed. Nothing downstream
            // read them — this path works entirely off the stored bundle — which is precisely the
            // shape [[D64.1]] named: a field nothing reads is one somebody eventually reports as
            // checked, and here the report was `this record is accepted`.
            //
            // ⓘ Equality rather than a second verification, because it is the stronger statement and
            // needs no argument about which proofs over one transcript count as the same proof: this
            // engine holds the record it accepted, so *the same record arriving again* is a question
            // it can settle against itself. ⚠ Deliberately stricter than
            // [`wisy_protocol::wire::branch_id`], where two signatures over one transcript are one
            // branch — true of a layer that never sees a signature, and not a licence for this one to
            // report a document proven on the strength of a different document's proof.
            if held != *bundle {
                return Err(EngineError::Invalid(
                    "a record already accepted under this branch id was re-presented with different bytes",
                ));
            }
            self.take_up_record(&channel, &branch_id)?;
            // ⚡⚡ **And the evidence beside it is read, which it used to not be.** Returning here on
            // the strength of *I have seen this record* threw away every identity record the caller
            // had just fetched — so a member unresolvable at acceptance stayed unattributable for the
            // life of the epoch. See [`Engine::enrich`].
            return self.enrich(&channel, &branch_id, &resolved);
        }

        // 2 · ⚡⚡ **Where this epoch stands is judged against the record it names, never against
        // *the* head.** A rival at a contested height agrees with its twin on every field either can
        // state; what tells them apart is which record each was built on — and a record is named by
        // the hash of what its own minter signed, which nobody serving or indexing the bytes can
        // relabel, and which no tie-break downstream rewards grinding. ⇒ a second
        // record at an accepted height is no longer refused as
        // *this height is already accepted* — it joins the set, and [`wisy_protocol::fork`] says what
        // the two come to. That refusal was `first-seen`, and it is what phase 5.1 exists to delete.
        //
        // ⚠⚠ **Only *which* record it stands on is settled here; whether it may stand there is settled
        // below the evidence.** The chain rule reads an admission proof, and an admission proof names
        // the signing key its issuer must still publish — a fact that exists only once every resolved
        // identity has been verified. Asking the chain rule first meant either taking that key from the
        // caller or not checking it, and the first is a host handing the engine its own authority.
        let parent = match bundle.previous_branch_id.as_deref() {
            None => {
                if bundle.epoch_number != 1 {
                    return Err(EngineError::Invalid(
                        "an epoch after the first cannot be accepted before the chain that leads to it",
                    ));
                }
                None
            }
            Some(parent_id) => Some(
                self.channels
                    .get(&channel)
                    .and_then(|s| s.branches.get(parent_id))
                    .map(|b| b.bundle.clone())
                    // ⚡⚡ **Retryable, and D64 is what changed it.** While a predecessor was named by
                    // its *storage address*, a name this reader had never seen might be a name that
                    // does not exist — so `Invalid` was the honest answer. A branch id is a claim
                    // about content: the record it names either has not arrived here yet or cannot
                    // be produced at all, and the caller's move in both cases is to go and fetch it.
                    .ok_or(EngineError::MissingDependency(
                        "it names a predecessor this engine has not accepted",
                    ))?,
            ),
        };
        // ⚡⚡ **What entitled the minter, which is [[D62.1]]'s whole input.** A DID the parent's own
        // signed member set names is minting on the parent's policy: a claim on *that slot*, which
        // dies with it. A DID it does not name got here through `selfAdmit` (D31) — an admission — and
        // an admission is a claim on **the channel**, so it is portable and rebases rather than
        // contesting a height somebody else has already settled.
        let authority = match &parent {
            Some(previous)
                if !previous
                    .member_set
                    .iter()
                    .any(|m| m.did == bundle.created_by) =>
            {
                MintAuthority::Admission
            }
            _ => MintAuthority::Policy,
        };
        let may_mint_next = may_mint_of(bundle, &founded_by)?;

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
            // ⛔⛔ **Narrowed by what this bundle declares about itself.** A bundle that declares no
            // rule is judged by the set every reader since the first release has used — one key —
            // so an old client and this one return the same verdict about the same bytes, which is
            // the property the number exists to buy.
            &minter.keys_under(bundle.authority_version)?,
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
                        identity_record_id: &r.record_id,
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

        // 7 · The chain rule, and the admission authority it reads is the engine's own finding —
        // [`confirmed_signing_keys`] says what that means and why it is derived rather than accepted.
        let signing_keys = confirmed_signing_keys(&readings, &verified);
        let fps = issuer_signing_fps(&signing_keys);
        let issuer_fps: BTreeMap<&str, Vec<String>> = fps
            .iter()
            .map(|(did, fp)| (did.as_str(), fp.clone()))
            .collect();

        let delta = match &parent {
            None => {
                verify_epoch_genesis(bundle, &founded_by)?;
                EngineTransitionDelta::default()
            }
            // ⓘ The founder is the policy authority `mayMint: creator` reads. They are the same DID
            // until D6's transfer separates governing a channel from having founded it; the chain rule
            // will read the founder either way, which is why the state keys on it.
            Some(previous) => check_transition_rule(previous, bundle, &founded_by, &issuer_fps)?,
        };

        // ⓘ **Durable denial is no longer a step here** (Q32/D3.1). It used to be: the caller handed in
        // the creator's exclusion list and a boundary saying which heights it governed, and that
        // boundary was a fact about *this reader's* refresh timing — two honest readers of the same
        // records ended on different heads. The list is a field of the signed policy now, so
        // `check_transition_rule` and `verify_epoch_genesis` above answer it from the record itself,
        // and there is nothing left for a caller to supply or to forget.

        // 7b · ⚡⚡ **And the bytes were made by the parties the rule just said they had to be.** The
        // chain rule establishes that a proof exists, says what it must say, names a key its issuer
        // still publishes and is spent on this transition — every one of which a forger can satisfy
        // with documents nobody signed. ⓘ It runs *after* that rule and not before: the keys it checks
        // against are the ones the rule established are the right ones to check against, and checking
        // a signature before knowing whose it should be is checking that a forger can sign.
        if let Some(previous) = &parent {
            let keys: BTreeMap<&str, &ConfirmedKeys> = signing_keys
                .iter()
                .map(|(did, k)| (did.as_str(), k))
                .collect();
            verify_admission_signatures(
                &to_admissions(&bundle.admissions)?,
                &to_policy(&previous.policy)?,
                &keys,
            )?;
        }

        // 7 · ⚡⚡ **[[Q21]], and the distinction that closes it is one only the branch model has.** A
        // retired signing key still satisfies every check in a channel whose D43 floor never reached
        // the rotation — and the reason it could not simply be refused was that an engine cannot tell
        // *walking history* from *being handed a new epoch*, because `createdAt` is self-asserted. It
        // can now: **a canonical advance is by construction not history being walked.** A record built
        // on the record this engine is currently working from is an advance; anything else is a branch
        // or a backfill, and those keep reading exactly as [[D56.2]] requires.
        //
        // ⓘ Judged against the anchor as it stood **before** this call, so an acceptance that carries
        // the rotation chain itself is not refused by the rotation it is delivering.
        let advances = self.channels.get(&channel).map_or(parent.is_none(), |s| {
            s.branches.canonical().tip.as_deref() == bundle.previous_branch_id.as_deref()
        });
        if advances
            && self
                .identities
                .get(&bundle.created_by)
                .is_some_and(|anchor| anchor.has_retired(&minter.identity_fp))
        {
            return Err(EngineError::Invalid(
                "this epoch is signed by an identity this engine has watched its owner replace, and it advances the chain",
            ));
        }

        // 8 · Last of the checks, because nothing above it depends on this engine being a member at
        // all: a reader walking a chain for a channel it is not in accepts every epoch and holds none.
        // ⓘ [`Engine::open_epoch`] reads; it installs nothing.
        let root = self.open_epoch(&founded_by, bundle)?;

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
        let branch = AcceptedBranch {
            branch_id: branch_id.clone(),
            bundle: bundle.clone(),
            last: AcceptedRecord {
                epoch_id: bundle.epoch_id.clone(),
                delta,
                confirmed: seq_floor(verified.confirmed()),
                unverified: verified.unverified().to_vec(),
                seq_floor: seq_floor(&floor),
                first_contact,
            },
            authority,
            may_mint_next,
        };
        // ⚠⚠ **The last two fallible answers are asked here, above the line, for that same reason.**
        // Taking up the root was a step *after* the branch had gone into the store, so an epoch whose
        // slot was already holding a different key left the channel advanced to a record this engine
        // could not open. ⇒ both come back as values, and everything below only applies them.
        //
        // ⚡⚡ **And there is no longer a third answer here.** A join that landed off the canonical
        // chain used to be neither accepted nor refused — returned as a rebase, with nothing held and
        // nothing stored. Protocol 5 v1 removed that, because advice has to be **revisable**: the tip
        // moves as evidence arrives, and an answer handed to a caller who then discarded the record
        // could never be taken back. ⇒ the record is accepted like any other, its root is held, its
        // messages stay readable, and where it would have to be minted again is recomputed from the
        // tip every time anybody asks.
        let reading = match self.channels.get(&channel) {
            Some(state) => state.branches.reading_with(&branch.shadow())?,
            None => Branches::new(&founded_by).reading_with(&branch.shadow())?,
        };
        let staged = self.stage_holds(
            &channel,
            root.map(|key| ((branch_id.clone(), bundle.clone()), key)),
        )?;

        // ⓘ The chains carry across the height, because they are per **branch** and not per head: a
        // message of epoch `N` can still arrive after `N+1` is accepted, and its chain is the one that
        // knows which of its positions have already been spent.
        let state = self
            .channels
            .entry(channel.clone())
            .or_insert_with(|| ChannelState {
                branches: Branches::new(&founded_by),
                floor: BTreeMap::new(),
                chains: Chains::default(),
            });
        state.floor = floor;
        state.branches.install(branch, reading);
        self.install_holds(&channel, staged);
        self.install_devices(fresh);
        self.identities.extend(anchors);
        self.answer(&channel, &branch_id)
    }

    /// Open the wraps this device is addressed by, if this epoch addressed any.
    ///
    /// ⚡ The whole wrap context comes out of the bundle's own signed fields, so there is no second copy
    /// of it for a caller to get wrong — and, since D64, nothing in it is a value a host chose: it was
    /// the storage rkey until the epoch's own commitment replaced it, which binds strictly more (the
    /// channel, the height, the predecessor branch and the member set are all inside it). The device
    /// keys are chosen the same way: the engine works through the wraps addressed to key ids it holds,
    /// rather than being told which of its own to try.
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
                    epoch_key_commitment: &bundle.epoch_key_commitment,
                    epoch_id: &bundle.epoch_id,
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

    // ⛔⛔ `hold_redeemed` stood here, and it went with the v4 gate that fed it. It held a root a gate
    // redemption produced, against the epoch's own signed commitment — careful machinery for a thing
    // that may no longer happen: under D32.1a a gate authorises entry and hands over no key, so no root
    // arrives from a secret somebody typed. ⚡ What survives is the one entry point: a root enters this
    // engine by being unwrapped for a device key, inside an acceptance, and by no other route at all.

    /// Take up the roots of **every** record this engine has accepted for one channel, if this
    /// session can now open them.
    ///
    /// ⚡⚡ **Every record, because a channel is a set of branches and not a head.** Sweeping only the
    /// head would leave a rival's root shut — and a losing branch's messages staying readable is the
    /// whole reason both rivals' wraps are taken up, since holding a key is not a decision. It would
    /// also leave every epoch below the head shut after a restart, which is what a cumulative key
    /// schedule exists to prevent.
    ///
    /// ⚡⚡ **Because `held` is a fact about a key store and acceptance is a fact about a chain, and a
    /// checkpoint carries only the second.** A restored session has the whole accepted head — the
    /// bundle, its name, its wraps — and no keys at all; the wrap addressed to this device is sitting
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
        let records: Vec<String> = state.branches.all().map(|b| b.branch_id.clone()).collect();
        let tip = state.branches.canonical().tip.clone();
        // ⚡ One record's fault does not stop the sweep, and it is still reported: the roots of the
        // other branches are owed to this call regardless of which one is broken.
        let mut fault = None;
        for branch_id in &records {
            if let Err(e) = self.take_up_record(channel, branch_id) {
                fault.get_or_insert(e);
            }
        }
        if let Some(e) = fault {
            return Err(e);
        }
        Ok(tip.is_some_and(|branch_id| self.holds_branch(channel, &branch_id)))
    }

    /// Take up the root of one accepted record.
    pub(super) fn take_up_record(
        &mut self,
        channel: &EngineChannelIdentity,
        branch_id: &str,
    ) -> Result<()> {
        let Some((branch_id, bundle)) = self
            .channels
            .get(channel)
            .and_then(|s| s.branches.get(branch_id))
            .map(|b| (b.branch_id.clone(), b.bundle.clone()))
        else {
            return Ok(());
        };
        if let Some(key) = self.open_epoch(&channel.founded_by, &bundle)? {
            self.hold(channel, &bundle.epoch_id, key, Some((&branch_id, &bundle)))?;
        }
        Ok(())
    }

    /// Whether the root of one accepted record is held.
    ///
    /// ⚡⚡ **The form with no ambiguity in it, and the reason it is public.** An `epochId` is a string
    /// its minter chooses, so two rivals can carry one — and every question asked by that name has to
    /// answer *which of two* before it can answer anything. This one is asked by branch id, so
    /// there is no such question: a record is held or it is not.
    pub fn holds_branch(&self, channel: &EngineChannelIdentity, branch_id: &str) -> bool {
        self.epoch_keys
            .contains_key(&(channel.clone(), EpochSlot::Published(branch_id.to_string())))
    }

    /// Read the code that opens one accepted record's gate — the invitation a member passes on.
    ///
    /// ⚡⚡ **Holding the root *is* the membership test, so there is no permission check here.** The
    /// code is sealed under the epoch's own key, which this engine holds only for epochs it was
    /// wrapped into; a non-member asking gets the same answer as a tampered envelope, which is
    /// nothing.
    ///
    /// ⚠⚠ **Asked by branch id, never by `epochId`.** Two rivals at one height carry two codes and
    /// only the canonical branch's opens the canonical door — a caller that named the height would be
    /// asking a question with two answers, and the wrong one is an invitation that quietly fails at
    /// the far end.
    ///
    /// ⓘ `None` for a record whose door is not a rotating code gate: a question gate keeps its answer
    /// with the person who chose it, and there is nothing here to read.
    pub fn read_gate_code(
        &self,
        channel: &EngineChannelIdentity,
        branch_id: &str,
    ) -> Result<Option<String>> {
        let held = self
            .epoch_keys
            .get(&(channel.clone(), EpochSlot::Published(branch_id.to_string())))
            .ok_or(EngineError::Invalid("no root is held for this branch"))?;
        let bundle = &self
            .channels
            .get(channel)
            .and_then(|s| s.branches.get(branch_id))
            .ok_or(EngineError::Invalid("no record is accepted at this branch"))?
            .bundle;
        let Some(secrets) = bundle.policy.gate.as_ref().and_then(|g| g.secrets.as_ref()) else {
            return Ok(None);
        };
        let code = gate::open_gate_code(
            held.root.as_slice(),
            &bundle.epoch_key_commitment,
            &bundle.created_by,
            &SealedCode {
                iv: secrets.code.iv.clone(),
                ciphertext: secrets.code.ciphertext.clone(),
            },
        )?;
        Ok(Some(code.to_string()))
    }

    /// Drop the root of **one accepted record** and every secret derived from it, leaving every other
    /// branch of the channel exactly as it was.
    ///
    /// ⚠⚠ **Two rivals are two keys, and forgetting one may not reach the other.** They can share an
    /// `epochId`, so [`Engine::forget_epoch`] cannot express *this one* at a contested height — it
    /// refuses rather than guessing. This is how a caller says it, and what it erases is exactly the
    /// same set: the root, the branch's send and receive chains, and every retained message key of
    /// theirs ([`Chains::forget_branch`]).
    ///
    /// ⓘ A no-op for a record this engine holds no root for, which is what every non-member sees.
    pub fn forget_branch(&mut self, channel: &EngineChannelIdentity, branch_id: &str) {
        self.epoch_keys
            .remove(&(channel.clone(), EpochSlot::Published(branch_id.to_string())));
        if let Some(state) = self.channels.get_mut(channel) {
            state.chains.forget_branch(branch_id);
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
        branch_id: &str,
        resolved: &[EngineResolvedIdentity],
    ) -> Result<EngineAcceptedEpoch> {
        let state = self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))?;
        let branch = state.branches.get(branch_id).ok_or(EngineError::Invalid(
            "this record is not one this engine has accepted for that channel",
        ))?;
        let bundle = branch.bundle.clone();
        let mut floor = state.floor.clone();
        let mut last = branch.last.clone();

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
                        identity_record_id: &r.record_id,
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

        let state = self.channels.get_mut(channel).expect("looked up above");
        state.floor = floor;
        if let Some(branch) = state.branches.get_mut(branch_id) {
            branch.last = last;
        }
        self.answer(channel, branch_id)
    }

    /// One acceptance's result with `held` read off the key store rather than off what was recorded.
    ///
    /// ⚡ Keyed on the record's own branch id rather than on its `epochId`: two rivals can share an
    /// `epochId`, so *is this one held* has to name the record and not the epoch's own account of
    /// itself (D57).
    ///
    /// ⚠⚠ **A record this engine cannot find is an invariant failure and never an empty answer.**
    /// Every caller here has just adopted or just looked up the record it names, so the absence
    /// cannot happen — and *cannot happen* is exactly the claim that was being backed by inventing an
    /// `AcceptedRecord` with an empty `epochId`, no delta and nobody confirmed. That value is
    /// indistinguishable from a real acceptance that established nothing, so the day the impossible
    /// happened a caller would have been told a well-formed lie instead of an error.
    pub(super) fn answer(
        &self,
        channel: &EngineChannelIdentity,
        branch_id: &str,
    ) -> Result<EngineAcceptedEpoch> {
        let last = self
            .channels
            .get(channel)
            .and_then(|s| s.branches.get(branch_id))
            .map(|b| b.last.clone())
            .ok_or(EngineError::Invalid(
                "this engine holds no accepted record under the branch id it was asked to answer for",
            ))?;
        Ok(EngineAcceptedEpoch {
            epoch_id: last.epoch_id,
            delta: last.delta,
            confirmed: last.confirmed,
            unverified: last.unverified,
            seq_floor: last.seq_floor,
            first_contact: last.first_contact,
            held: self.holds_branch(channel, branch_id),
            // ⚡ Read off the current canonicalization rather than recorded when the record arrived:
            // where a join would have to be minted again is a fact about where the chain is **now**,
            // and the chain moves.
            rebase_onto: self
                .channels
                .get(channel)
                .and_then(|s| s.branches.rebase_onto(branch_id)),
        })
    }

    /// Hold a root under one channel's epoch, refusing a second and different answer.
    ///
    /// ⚡⚡ **An epoch has one key, so a second one is a fault and never an update.** Every path that
    /// installs a root comes through here — acceptance, a vouched gate redemption, minting — and the
    /// rule is the same for all of them: re-holding what is already held is a no-op, and holding
    /// something else under a name already taken is refused. ⚠ Without it, a root arriving by any
    /// route at all silently replaces one that arrived by a checked one.
    ///
    /// ⚠⚠ The name is **the channel and the slot**, never the `epochId` alone — see
    /// [`Engine::epoch_keys`] for the denial that keying on a minter-chosen string invites, and
    /// [`EpochSlot`] for why the slot has two shapes.
    ///
    /// ⚡⚡ **`at` is where the promotion happens, and it is the knot phase 5.1 had to untie.** A
    /// minter holds a root *before* the record exists to be named, so it goes in under
    /// `Pending(epochId)`; the first acceptance of that record **moves** it to `Published(branchId)`,
    /// which is how a minter becomes able to send into its own epoch. ⇒ two rivals at one height land
    /// in two slots
    /// even where their minters chose the same `epochId`, and the rule *an epoch has one key* stops
    /// refusing the second of them — which is what it was doing before, having been shipped on purpose
    /// for a different reason.
    pub(super) fn hold(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key: Zeroizing<[u8; EPOCH_KEY_LEN]>,
        at: Option<(&str, &EngineBundle)>,
    ) -> Result<()> {
        let staged = self.stage_hold(channel, epoch_id, key, at, &mut BTreeMap::new())?;
        self.install_holds(channel, vec![staged]);
        Ok(())
    }

    /// Every root a whole set of accepted records would take up, decided against the store **and
    /// against each other** before any of them goes in.
    ///
    /// ⚡⚡ **A set arriving at once was a way round the one refusal that guards this map.** A
    /// checkpoint restores many roots; asked one at a time against the live store, each was checked
    /// against a store the previous ones had already changed — and a failure halfway left the earlier
    /// ones installed for a channel whose state was then never written. ⇒ the decision is taken over
    /// the whole set, on an overlay, and comes back as a list of steps that cannot fail.
    pub(super) fn stage_holds(
        &self,
        channel: &EngineChannelIdentity,
        roots: impl IntoIterator<Item = ((String, EngineBundle), Zeroizing<[u8; EPOCH_KEY_LEN]>)>,
    ) -> Result<Vec<HoldStep>> {
        let mut after: BTreeMap<EpochSlot, Option<Zeroizing<[u8; EPOCH_KEY_LEN]>>> =
            BTreeMap::new();
        roots
            .into_iter()
            .map(|((branch_id, bundle), key)| {
                let epoch_id = bundle.epoch_id.clone();
                self.stage_hold(
                    channel,
                    &epoch_id,
                    key,
                    Some((&branch_id, &bundle)),
                    &mut after,
                )
            })
            .collect()
    }

    /// One root's step, against the store as `after` says it will be by the time this one applies.
    ///
    /// ⚠⚠ **The destination is looked at before it is written to, and that ordering is the rule.** A
    /// promotion that inserted first was an unconditional overwrite of whatever the address already
    /// held — and the *"an epoch has one key"* check then compared the incoming root against the copy
    /// the promotion had just put there, so it agreed with itself and passed. The one refusal that
    /// guards this map was unreachable from the one path that moves an entry across it.
    fn stage_hold(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key: Zeroizing<[u8; EPOCH_KEY_LEN]>,
        at: Option<(&str, &EngineBundle)>,
        after: &mut BTreeMap<EpochSlot, Option<Zeroizing<[u8; EPOCH_KEY_LEN]>>>,
    ) -> Result<HoldStep> {
        let branch = at.map(|(branch_id, bundle)| Branch {
            branch_id: branch_id.to_string(),
            tag: branch_tag_of(key.as_slice(), channel, branch_id),
            senders: admissible_senders(bundle),
            protocol_version: bundle.protocol_version,
        });
        let pending = EpochSlot::Pending(epoch_id.to_string());
        let slot = match at {
            Some((branch_id, _)) => EpochSlot::Published(branch_id.to_string()),
            None => pending.clone(),
        };
        let root_at = |after: &BTreeMap<_, Option<Zeroizing<[u8; EPOCH_KEY_LEN]>>>,
                       s: &EpochSlot| {
            after.get(s).cloned().unwrap_or_else(|| {
                self.epoch_keys
                    .get(&(channel.clone(), s.clone()))
                    .map(|h| h.root.clone())
            })
        };

        // ⚡ The promotion: whatever this minter was holding under the name it chose is refiled under
        // the name its own signed bytes give, and the chosen name is gone. ⓘ Only for the record it
        // was minted as — a *different* record of the same `epochId` is a rival, and its root is its
        // own. ⇒ nothing is promoted into a taken slot unless the two roots already agree.
        let promotes = at.is_some()
            && root_at(after, &pending).is_some_and(|there| {
                bool::from(there.as_slice().ct_eq(key.as_slice()))
                    && root_at(after, &slot)
                        .is_none_or(|dest| bool::from(dest.as_slice().ct_eq(there.as_slice())))
            });
        if promotes {
            after.insert(pending.clone(), None);
        }
        if let Some(there) = root_at(after, &slot) {
            if !bool::from(there.as_slice().ct_eq(key.as_slice())) {
                return Err(EngineError::Invalid(
                    "a different key is already held for this epoch",
                ));
            }
        }
        after.insert(slot.clone(), Some(key.clone()));
        Ok(HoldStep {
            slot,
            promotes: promotes.then_some(pending),
            epoch: HeldEpoch { root: key, branch },
        })
    }

    /// Apply what [`Engine::stage_holds`] decided. ⓘ Infallible by construction: every question it
    /// could have answered *no* to was asked while nothing had moved.
    pub(super) fn install_holds(&mut self, channel: &EngineChannelIdentity, steps: Vec<HoldStep>) {
        for step in steps {
            let slot = (channel.clone(), step.slot);
            if let Some(pending) = step.promotes {
                if let Some(held) = self.epoch_keys.remove(&(channel.clone(), pending)) {
                    self.epoch_keys.entry(slot.clone()).or_insert(held);
                }
            }
            match self.epoch_keys.get_mut(&slot) {
                Some(existing) => {
                    if existing.branch.is_none() {
                        existing.branch = step.epoch.branch;
                    }
                }
                None => {
                    self.epoch_keys.insert(slot, step.epoch);
                }
            }
        }
    }

    /// Whether this engine currently holds the key for one channel's epoch.
    ///
    /// ⓘ Named by `epochId` because that is what a caller has — off a channel record, off a gate
    /// envelope. Two accepted records carrying one `epochId` make the question unanswerable rather
    /// than false; [`Engine::holds_branch`] is the form with no such ambiguity.
    ///
    /// ⚠⚠ **`Err` and not `false`, because the two are opposite answers.** `false` is *no key here*,
    /// which is what every non-member sees and what a caller is right to act on. An ambiguous
    /// `epochId` means the question named two records and this engine will not choose between them —
    /// collapsed into `false`, a caller is told it holds nothing about an epoch it may hold both
    /// halves of, and the one place that can ever notice says nothing.
    pub fn holds_epoch(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<bool> {
        let slot = self.slot_of(channel, epoch_id)?;
        Ok(self.epoch_keys.contains_key(&(channel.clone(), slot)))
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
    /// ⚠⚠ **An ambiguous `epochId` is refused and not silently skipped.** A caller asking to forget a
    /// secret and being answered *done* by a function that did nothing is the worst shape this API
    /// has: the person believes a key is gone. Two rivals sharing an id are named individually with
    /// [`Engine::forget_branch`], which is the call with no ambiguity to swallow.
    pub fn forget_epoch(&mut self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<()> {
        let slot = self.slot_of(channel, epoch_id)?;
        let branch = self
            .epoch_keys
            .remove(&(channel.clone(), slot))
            .and_then(|held| held.branch)
            .map(|b| b.branch_id);
        if let (Some(branch_id), Some(state)) = (branch, self.channels.get_mut(channel)) {
            state.chains.forget_branch(&branch_id);
        }
        Ok(())
    }

    /// Drop every held epoch key and every message chain derived from any of them.
    pub fn forget_all_epochs(&mut self) {
        self.epoch_keys.clear();
        for state in self.channels.values_mut() {
            state.chains.forget_all();
        }
    }
}

/// Draw the door this epoch publishes — *one code, one entry*, applied where a bundle is composed
/// rather than where one is judged (D32.1j).
///
/// ⚡⚡ **Every epoch of a code-gated channel, and not only the ones that admit somebody.** Single-use
/// cannot be a property the artefact carries: *was this code redeemed elsewhere* needs agreement about
/// the set of redemptions, which this protocol refuses to build. What it can be is a property of the
/// **chain** — the code that opened height N verifies against nothing at N+1, because N+1 publishes a
/// key drawn from fresh randomness. ⓘ Rotating only on admission would leave a code alive across every
/// ordinary rekey, which is a window nobody chose and nobody can see.
///
/// ⚠⚠ **The caller's `verifyKey` is overwritten and its `secrets` are ignored.** A gate a caller could
/// name is a gate a caller could choose, and choosing this one means owning the door: the whole reason
/// the newcomer may carry a policy change here is that there is exactly one lawful value and every
/// reader recomputes its **shape**. ⓘ Which is why the caller states the *kind* and nothing else.
///
/// ⛔ **A question gate is untouched at every version.** An answer is meant to persist and rotating it
/// at each height would mean re-telling everybody the question; its lifecycle is its owner's, and
/// `create_gate` still serves it.
fn mint_rotating_gate(
    policy: EnginePolicy,
    epoch_key: &[u8],
    commitment: &str,
    created_by: &str,
    created_at: u64,
) -> Result<EnginePolicy> {
    if !rotates_its_gate(&policy) {
        return Ok(policy);
    }
    let code = gate::draw_code()?;
    let mut seed = Zeroizing::new([0u8; wisy_crypto::sign::KEY_LEN]);
    wisy_crypto::random::fill(seed.as_mut())?;
    let verify_key = wisy_crypto::sign::Ed25519KeyPair::from_seed(&seed).public_bytes();
    let sealed_seed = passphrase::wrap_with_passphrase(seed.as_ref(), &code)?;
    let sealed_code = gate::seal_gate_code(epoch_key, commitment, created_by, &code)?;

    Ok(EnginePolicy {
        gate: Some(EngineGate {
            kind: GATE_CODE_KIND.to_string(),
            verify_key: b64(&verify_key),
            secrets: Some(EngineGateSecrets {
                sealed_seed: super::admission::from_envelope(sealed_seed),
                code: EngineSealedCode {
                    iv: sealed_code.iv,
                    ciphertext: sealed_code.ciphertext,
                },
                // ⚠ Derived from the epoch's own signed instant, never from a caller's now — a window
                // a redeemer could pick is the window `notAfter` already failed to be.
                not_after: created_at.saturating_add(GATE_WINDOW_MS),
            }),
        }),
        ..policy
    })
}

/// Whether this policy's door is the kind that is redrawn at every height.
fn rotates_its_gate(policy: &EnginePolicy) -> bool {
    policy.rules_version >= RULES_VERSION_ROTATING_GATE
        && policy.join == "gated"
        && policy
            .gate
            .as_ref()
            .is_some_and(|g| g.kind == GATE_CODE_KIND)
}

/// How a code gate spells its kind on the wire.
const GATE_CODE_KIND: &str = "epoch-code";
