'use strict';

// Smoke tests for the Node binding, run against the real loaded addon (built by `napi build`).
// They exercise the serde marshalling in both directions and the full crypto path through N-API.
const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  Engine,
  verifyIdentityRecord,
  verifyIdentitySuccessor,
  verifyEpochBundle,
  inspectEpochTransition,
  verifyEpochGenesis,
  deriveChannelRef,
  sealChannelField,
  openChannelField,
  defaultPolicy,
  createGate,
  issueGateCapability,
  capabilityRefusal,
  branchId,
  identityRecordId,
  createDna,
  encodeDna,
  decodeDna,
  conformanceCatalog,
  verifySpaceGenesis,
  verifySpaceProfile,
  verifySpacePolicy,
  spaceProfileCurrent,
  spacePolicyId,
  spaceProfileRef,
  spacePolicyHead,
  verifySpaceFounderTransition,
  verifySpaceFounderTransitionRecord,
  spaceFounderKey,
  spaceFounderChain,
} = require('../index.js');

// ⚡ The catalog crossing to JS unchanged. What this adds over the Rust test is exactly that — the
// bytes are the same core's, so what could differ is the marshalling, and a catalog that arrives
// reordered or with a truncated field would be a spec a JS caller cannot be held to.
test('the conformance catalog crosses to JS unchanged', () => {
  assert.deepEqual(conformanceCatalog(), require('../../../tests/kat/catalog.json'));
});

function identitySeed(seed) {
  return Buffer.from(Array.from({ length: 32 }, (_, i) => (i + seed) & 0xff));
}

// ⚡⚡ The Space property, through the binding: **the founder's copy and a participant's copy are the
// same bytes and derive the same id.** That is what a replica is, and it is why losing the founder's
// repository costs a Space nothing.
test('a Space is founded, replicated and spoken for through the binding', () => {
  const founder = Engine.fromIdentitySeed('did:plc:founder', identitySeed(1));
  const manager = Engine.fromIdentitySeed('did:plc:manager', identitySeed(2));

  const genesis = founder.foundSpace('2026-08-13T00:00:00.000Z');
  const spaceId = verifySpaceGenesis(genesis);
  assert.equal(spaceId.length, 52);

  // A participant writes the record it was handed into its own repository — which means a round trip
  // through a wire encoding. ⚡ The id has to survive that, or replication is a claim rather than a
  // property.
  const replica = {
    ...genesis,
    nonce: Buffer.from(Buffer.from(genesis.nonce).toString('base64'), 'base64'),
    founderSigningPublic: Buffer.from(
      Buffer.from(genesis.founderSigningPublic).toString('base64'), 'base64'),
    signature: Buffer.from(Buffer.from(genesis.signature).toString('base64'), 'base64'),
  };
  assert.equal(verifySpaceGenesis(replica), spaceId);

  // ⛔ One byte moved is refused, not renamed.
  const tampered = { ...genesis, createdAt: '2026-08-13T00:00:00.001Z' };
  assert.throws(() => verifySpaceGenesis(tampered), /not signed by its own key/);

  // ⓘ No founder transition has been signed for this Space, so every call below hands in an empty
  // succession — the ordinary case, which says *the genesis key still holds it*.
  const unmoved = [];
  const unread = [];

  const profile = founder.signSpaceProfile({
    spaceId, seq: 1, updatedAt: '2026-08-13T00:00:01.000Z',
    name: 'Kamebara', description: null, logo: null,
  });
  // ⛔⛔ The founder's identity line — one record here, because this account has never rotated. It is
  // what a read comes back `current` under.
  const founderLine = [
    founder.signIdentityRecord('2026-08-13T00:00:00.000Z', null, { identitySeq: 1, keys: [] }),
  ];
  assert.equal(verifySpaceProfile(profile, genesis, null, unmoved, founderLine, null), 'current');
  // ⛔⛔ **A Space outlives its founder, so a dark identity server must not take it off the screen.**
  // Not reading the line is not the same as being told no: the record still stands on its own
  // signature, and what is withheld is the word rather than the Space.
  assert.equal(verifySpaceProfile(profile, genesis, null, unmoved, unread, null), 'unknown');

  // A stranger's profile is refused until the founder's policy names their key.
  const outsider = manager.signSpaceProfile({
    spaceId, seq: 2, updatedAt: '2026-08-13T00:00:02.000Z',
    name: 'Taken', description: null, logo: null,
  });
  assert.throws(
    () => verifySpaceProfile(outsider, genesis, null, unmoved, founderLine, null),
    /does not authorise/);

  const policy = founder.signSpacePolicy({
    spaceId, prev: null, updatedAt: '2026-08-13T00:00:03.000Z',
    managers: [{ did: 'did:plc:manager', signingPublic: manager.signingPublic() }],
  });
  verifySpacePolicy(policy, genesis, [policy], unmoved, founderLine, null);
  verifySpaceProfile(outsider, genesis, policy, unmoved, founderLine, null);

  // ⚡⚡ **The fault this replaced.** Two managers both answering one parent is a fork, and both of
  // them were entitled to write it — so what must never decide is which copy a reader saw first.
  const parent = spacePolicyId(policy);  // a Crockford Base32 id, and the successor's rkey
  const child = (engine, at) => engine.signSpacePolicy({
    spaceId, prev: parent, updatedAt: at, managers: [],
  });
  const mine = child(founder, '2026-08-13T01:00:00.000Z');
  const theirs = child(manager, '2026-08-13T01:00:01.000Z');
  assert.deepEqual(
    spacePolicyHead(genesis, [policy, mine, theirs], unmoved, founderLine, null),
    spacePolicyHead(genesis, [theirs, mine, policy], unmoved, founderLine, null),
  );

  // ⚠ A policy whose parent is not held cannot be placed at all — which is unavailability, and has
  // to read as unavailability rather than as *this Space has no policy*.
  assert.throws(
    () => verifySpacePolicy(mine, genesis, [], unmoved, founderLine, null), /cannot be read/);

  // ⛔⛔ The founder moves the Space onto a successor key. The retired key is authority no longer:
  // a revision below the pin still stands, one at it needs the successor, and a manager cannot sign
  // a transition at all — which is the attack the founder's unconditional place exists to refuse.
  //
  // ⛔⛔ And the successor is the *same account* on a new key. There is no field to type a key into:
  // the draft carries the two identity records and the engine reads the key off the proved one.
  const successor = Engine.fromIdentitySeed('did:plc:founder', identitySeed(3));
  const rotatedAt = '2026-08-21T00:00:00.000Z';
  const previousIdentity = founder.signIdentityRecord(
    '2026-08-20T00:00:00.000Z', null, { identitySeq: 1, keys: [] });
  const nextIdentity = successor.signRotatedIdentityRecord(
    rotatedAt, null, rotatedAt,
    founder.attestSuccessor(successor.fingerprints().identity, rotatedAt),
    { identitySeq: 2, keys: [] });
  const proposed = founder.signSpaceFounderTransition({
    spaceId, prev: null, atPolicy: parent, atProfile: spaceProfileRef(outsider),
    fromProfileSeq: 3, rotatedAt,
    previous: previousIdentity, next: nextIdentity,
  });
  // ⛔⛔ Half a record until the key it hands authority to accepts this exact position. What the
  // retiring key signs is a *position* — which policy link and which revision it pins, and the seq
  // the old key may sign nothing past — and a retired key can sign a thousand of those and grind
  // their ids. One identity pair is not one intention.
  assert.throws(
    () => verifySpaceFounderTransitionRecord(proposed), /not accepted by the key/);
  assert.throws(
    () => manager.acceptSpaceFounderTransition(proposed), /not the one this handover hands/);
  const moved = successor.acceptSpaceFounderTransition(proposed);
  verifySpaceFounderTransitionRecord(moved);
  // ⛔⛔ The account's own identity line — the authority that settles this, and the only one that
  // can. Both rivals in a contest would be signed by the same key, and that key can grind ids until
  // any arithmetic rule goes its way. ⚠ Complete and genesis first, or it is no line at all.
  const line = [previousIdentity, nextIdentity];
  verifySpaceFounderTransition(moved, genesis, null, unmoved, line);
  assert.deepEqual(
    Buffer.from(spaceFounderKey(genesis, [moved], line, null)),
    Buffer.from(successor.signingPublic()),
  );
  // ⛔ With no line there is no answer — never a quiet fall back to the key being retired. ⓘ This is
  // the *write* half of the split: naming a key here is naming who may sign next, which is a claim
  // about the account. Reading the Space goes on working, and that is the whole point.
  assert.throws(
    () => spaceFounderKey(genesis, [moved], unread, null), /identity line cannot be read/);
  // ⚡ And the standing says whether the Space has caught up with the account, which the chain alone
  // cannot: an empty succession under a line that has moved is *behind*, not *held by its founder*.
  assert.equal(spaceFounderChain(genesis, [moved], line, null).standing, 'current');
  assert.equal(spaceFounderChain(genesis, [], line, null).standing, 'incomplete');
  verifySpaceProfile(profile, genesis, policy, [moved], line, null);

  const stale = founder.signSpaceProfile({
    spaceId, seq: 3, updatedAt: '2026-08-21T00:01:00.000Z',
    name: 'Still mine', description: null, logo: null,
  });
  assert.throws(
    () => verifySpaceProfile(stale, genesis, policy, [moved], line, null), /does not authorise/);
  const fresh = successor.signSpaceProfile({
    spaceId, seq: 3, updatedAt: '2026-08-21T00:02:00.000Z',
    name: 'Carried over', description: null, logo: null,
  });
  verifySpaceProfile(fresh, genesis, policy, [moved], line, null);

  // ⛔⛔ And where the lag is *known*, it is enforced: with the line but not the transition, a
  // revision nothing dates is refused rather than admitted under a key the account has retired…
  const seized = founder.signSpaceProfile({
    spaceId, seq: 9, updatedAt: '2026-08-21T00:04:00.000Z',
    name: 'Seized', description: null, logo: null,
  });
  assert.throws(
    () => verifySpaceProfile(seized, genesis, policy, unmoved, line, null),
    /nothing here dates this revision/);
  // …while the revision the succession dates to before its pin is readable all the same, under a
  // word that says which of the two answers it is.
  assert.equal(verifySpaceProfile(profile, genesis, policy, [moved], line, null), 'current');

  // ⛔⛔ A repository that stops serving a transition it once served has un-settled a succession, and
  // the reader drops back onto the key that transition retired — with every signature still
  // verifying, and no forgery anywhere. ⇒ what this reader proved is sealed to it and honoured
  // monotonically. It grants nothing; it refuses to go backwards.
  const floor = successor.openSpaceAuthority(
    successor.sealSpaceAuthority(genesis, [], [], [moved], line));
  assert.deepEqual(Buffer.from(floor.founderSigningPublic),
    Buffer.from(successor.signingPublic()));
  const staleLine = [previousIdentity];
  assert.equal(verifySpaceProfile(seized, genesis, policy, unmoved, staleLine, null), 'current');
  assert.throws(
    () => verifySpaceProfile(seized, genesis, policy, unmoved, staleLine, floor),
    /has not followed the account|nothing here dates/);
  // ⓘ …and it is a floor and not a verdict: serve the transition again and the Space is current.
  assert.equal(spaceFounderChain(genesis, [moved], line, floor).standing, 'current');
  // ⛔ A floor is only ever written from a reading that stands current.
  assert.throws(
    () => successor.sealSpaceAuthority(genesis, [], [], unmoved, line),
    /has not followed the account/);

  // ⛔ A manager cannot even sign one: the key this handover retires is not theirs.
  assert.throws(
    () => manager.signSpaceFounderTransition({
      spaceId, prev: null, atPolicy: parent, atProfile: spaceProfileRef(outsider),
      fromProfileSeq: 3, rotatedAt: '2026-08-21T00:03:00.000Z',
      previous: previousIdentity, next: nextIdentity,
    }),
    /not the one this handover retires/,
  );

  // The same rule for two rival display revisions: admissible both, current one, whatever the order.
  assert.deepEqual(
    spaceProfileCurrent([profile, outsider]),
    spaceProfileCurrent([outsider, profile]),
  );
});

const NOW = 1721800000000;

// The DNA code is the only form either seed is meant to exist in outside the engine, so the crossing
// is part of the claim: a code written here restores the same account, and an old one says so.
test('a DNA code crosses to JS and back, and a v1 code is refused by number', () => {
  const dna = createDna('did:plc:alice');
  assert.equal(dna.did, 'did:plc:alice');
  assert.equal(dna.identitySeed.length, 32);
  assert.equal(dna.vaultSeed.length, 32);
  assert.notDeepEqual(dna.identitySeed, dna.vaultSeed);

  const code = encodeDna(dna);
  assert.ok(code.startsWith('WISY-KEY-2.'));
  const restored = decodeDna(code);
  assert.deepEqual(restored, dna);

  // The account the seed rebuilds is the same one — which is the whole of what a backup promises.
  const original = Engine.fromIdentitySeed(dna.did, Buffer.from(dna.identitySeed));
  const elsewhere = Engine.fromIdentitySeed(restored.did, Buffer.from(restored.identitySeed));
  assert.deepEqual(original.fingerprints(), elsewhere.fingerprints());

  // ⚠⚠ A person shown "this code is damaged" for a valid older backup would go looking for a typo.
  assert.throws(() => decodeDna('WISY-KEY-1.eyJkaWQiOiJ4In0'), /unsupported protocol version: 1/);
  assert.throws(() => decodeDna('nonsense'), /not a Wisy key code/);
});

// The channel these tests are about: Alice's, at rkey `chan`. ⓘ A channel is `(foundedBy, channelId)`
// and crosses as an object — an rkey is unique in one repository, so it names a channel only with the
// repository it sits in (D10).
const CHAN = { foundedBy: 'did:plc:alice', channelId: 'chan' };

// A member with one freshly minted device key, built the way a JS caller would.
function member(e, isOperator) {
  const mint = e.mintDeviceKey("dev", BigInt(NOW));
  return cited(e, {
    did: e.did,
    isOperator,
    identityRecordId: "",
    identitySeq: 1,
    deviceKeys: [mint.key],
  });
}

// A member whose cited record id is the one derived from the record they would publish (D64). What a
// minter says it read about somebody is a name for what that person signed, never the address it was
// fetched at — an address is chosen by whoever serves the bytes.
function cited(e, m) {
  return { ...m, identityRecordId: identityRecordId(resolved(e, m).record) };
}

// This member's identity record as a reader would have fetched it. The record itself crosses the
// boundary — the engine verifies it and derives the signing key, sequence and live keys from what
// survived, so a caller can no longer just assert them.
function resolved(e, m) {
  return {
    record: e.signIdentityRecord('2026-07-25T00:00:00.000Z', null, {
      identitySeq: m.identitySeq,
      keys: m.deviceKeys,
    }),
  };
}

// `previous` is the predecessor BUNDLE, not a height: protocol 5 binds which of two rivals at that
// height an epoch was built on, so a helper that only knew the number could not express the case.
function at(minter, epochNumber, previous, members) {
  return minter.provisionEpoch({
    channel: CHAN,
    epochId: `chan_epoch_${epochNumber}`,
    epochNumber,
    previousEpochId: previous === null ? null : previous.epochId,
    previousMemberSetHash: previous === null ? null : previous.memberSetHash,
    previousBranchId: previous === null ? null : branchId(previous),
    createdAt: NOW,
    // `open`, because these tests are about the N-API path and not the door: the default is `invite`
    // now, and a newcomer under it owes an exhibit that has nothing to do with the marshalling.
    policy: { ...defaultPolicy(), join: 'open' },
    members,
  });
}

// Full marshalling path AND OS randomness (provision generates a fresh epoch key): provision an epoch
// for a single member, seal a message, round-trip the sealed object back through JS, and open it.
test('provision and message through the binding', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(1));

  const bundle = at(alice, 1, null, [member(alice, true)]);

  assert.equal(bundle.epochId, 'chan_epoch_1');
  assert.equal(bundle.createdBy, alice.did);
  assert.ok(Buffer.isBuffer(bundle.signature), 'signature crosses as a Buffer');
  assert.equal(bundle.deviceWraps.length, 1);
  assert.ok(alice.holdsEpoch(CHAN, 'chan_epoch_1'));

  // ⚡ A minted epoch is not yet a sendable one, and it crosses as a named refusal: a message is
  // sealed on the address of the record the epoch was accepted at, and that record does not exist
  // until it is published and read back (D57). The round trip is in the test below, where an engine
  // has accepted something.
  assert.throws(
    () => alice.sealMessage(CHAN, 'a-key-id', Buffer.from('through napi')),
    /no canonical record to send on/,
  );
});

// The device half of the lifecycle across N-API: the host stores one 32-byte seed, hands it back on a
// fresh engine, and accepting the epoch — the only route by which a root is ever held — opens it.
test('a device key loaded from its stored seed opens the wrap', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(11));
  const bob = Engine.fromIdentitySeed('did:plc:bob', identitySeed(12));
  const mint = bob.mintDeviceKey('phone', BigInt(NOW));

  const aliceMember = member(alice, true);
  const bobMember = cited(bob, {
    did: bob.did,
    isOperator: false,
    identityRecordId: "",
    identitySeq: 1,
    deviceKeys: [mint.key],
  });
  const readings = [resolved(alice, aliceMember), resolved(bob, bobMember)];
  const bundle = at(alice, 1, null, [aliceMember, bobMember]);
  verifyEpochBundle(bundle);

  const next = Engine.fromIdentitySeed('did:plc:bob', identitySeed(12));
  assert.equal(next.holdsDeviceKey(mint.key.keyId), false);
  // ⓘ The answer is the channels where this key was addressed and could not open — empty here, and a
  // host that drops it is a host where a minter's faulty wrap reads as an ordinary absence.
  assert.deepEqual(next.loadDeviceKey(mint.key.keyId, mint.seed), []);
  const accepted = next.acceptEpoch({
    next: bundle,
    foundedBy: 'did:plc:alice',
    resolved: readings,
  });
  assert.equal(accepted.held, true);
  assert.equal(accepted.epochId, 'chan_epoch_1');
  assert.deepEqual(accepted.unverified, []);
  assert.ok(next.holdsEpoch(CHAN, 'chan_epoch_1'));

  // ⚡ The message round trip, and it lives here because an engine can only send on a branch it
  // accepted: the full N-API marshalling path plus the ratchet.
  const msg = next.sealMessage(CHAN, mint.key.keyId,Buffer.from('through napi'));
  assert.ok(Buffer.isBuffer(msg.ciphertext));
  assert.equal(msg.pos, 0, 'the engine owns the counter, and starts it');
  assert.equal(msg.epochId, undefined, 'no epoch id on the wire');
  assert.equal(msg.senderKeyId, mint.key.keyId, 'the coordinate is the published key id');
  assert.equal(msg.signature.length, 64, 'the sending device signs every message it writes');
  assert.equal(Buffer.from(next.openMessage(CHAN, msg)).toString('utf8'), 'through napi');

  // ⚡ Authentication comes before anything is remembered: a tampered message is refused and the real
  // message at that position still opens afterwards. ⓘ Across the ABI, because a binding that copied
  // the message could otherwise hide state the engine kept.
  const forged = { ...msg, ciphertext: Buffer.from([...msg.ciphertext.subarray(0, msg.ciphertext.length - 1), msg.ciphertext[msg.ciphertext.length - 1] ^ 1]) };
  const again = next.sealMessage(CHAN, mint.key.keyId,Buffer.from('and again'));
  assert.throws(() => next.openMessage(CHAN, forged));
  assert.equal(Buffer.from(next.openMessage(CHAN, again)).toString('utf8'), 'and again');

  // ⛔ And who wrote it is checked, not inferred: every member holds the epoch root, so without the
  // device signature a member sealing at another member's coordinate is credited to them (Q24).
  const impostor = { ...msg, signature: Buffer.from([msg.signature[0] ^ 1, ...msg.signature.subarray(1)]) };
  assert.throws(() => next.openMessage(CHAN, impostor), /not signed by the device/);

  // The engine now holds the chain's head, and a sealed checkpoint carries it across a restart: the
  // fresh engine resumes at the head without re-walking, and only this identity's engine can.
  const head = next.channelHead(CHAN);
  assert.equal(head.epochNumber, 1);
  assert.equal(head.branchId, branchId(bundle));
  // ⓘ And the branch it is reading is routable: the two names a host files and finds messages under,
  // for a root the engine holds. The tag the message went out under is one of them, which is the
  // whole point — before this, a host could open a message it had no way to have asked for.
  const routes = next.readableBranchRoutes(CHAN);
  assert.equal(routes.length, 1);
  assert.equal(routes[0].branchId, branchId(bundle));
  assert.equal(routes[0].branchTag, msg.branchTag);
  assert.ok(routes[0].channelTag && routes[0].channelTag !== routes[0].branchTag);
  assert.deepEqual(next.readableBranchRoutes({ foundedBy: 'did:plc:mallory', channelId: 'hers' }), []);

  // ⓘ A quotation across the epoch boundary, through N-API. The interesting half — that a member who
  // joined later cannot open it — needs a third member and lives in the Rust suite; what crosses here
  // is that the shape survives JS and that a torn fragment is refused rather than opened.
  const quoted = next.sealQuote(CHAN, mint.key.keyId, msg, Buffer.from('the old line'));
  assert.equal(Buffer.from(next.openQuote(CHAN, quoted)).toString('utf8'), 'the old line');
  const tornQuote = { ...quoted, ciphertext: Buffer.from([...quoted.ciphertext.subarray(0, quoted.ciphertext.length - 1), quoted.ciphertext[quoted.ciphertext.length - 1] ^ 1]) };
  assert.throws(() => next.openQuote(CHAN, tornQuote));

  const sealed = next.exportChannelCheckpoint(CHAN);
  const restarted = Engine.fromIdentitySeed('did:plc:bob', identitySeed(12));
  assert.deepEqual(restarted.importChannelCheckpoint(sealed), head);
  const mallory = Engine.fromIdentitySeed('did:plc:mallory', identitySeed(14));
  assert.throws(() => mallory.importChannelCheckpoint(sealed), /decryption failed/);

  // ⛔ Attack test 7 across the bridge, and this assertion used to be a `throws`. The bundle's
  // storage rkey was an input to the wrap's key derivation, so *where a record is filed* decided
  // whether an epoch key opened — a repository that moved a record locked every member out of it.
  // The wrap is bound to the commitment to the root itself now, and no address takes part — which is
  // why this call carries none: the boundary no longer has a field to put one in.
  const other = Engine.fromIdentitySeed("did:plc:bob", identitySeed(12));
  other.loadDeviceKey(mint.key.keyId, mint.seed);
  const elsewhere = other.acceptEpoch({
    next: bundle,
    foundedBy: "did:plc:alice",
    resolved: readings,
  });
  assert.equal(elsewhere.held, true);
  // ⓘ And it is the same record either way: where it came from was never its name.
  assert.deepEqual(other.channelHead(CHAN).branches, [branchId(bundle)]);

  // ⚡⚡ And the epoch is refused outright when its signing key is not the one the minter's own record
  // publishes — the join nothing else in the bundle makes. Alice's reading is replaced with an
  // impostor's record: self-consistent, verifying, naming her DID — and publishing the wrong key,
  // which is what a reader fetching from the wrong repository would be holding.
  const stranger = Engine.fromIdentitySeed('did:plc:alice', identitySeed(13));
  const impostorReading = resolved(stranger, member(stranger, true));
  // ⓘ Asked of a reader that has met nobody, so what refuses is the **minter join** and not the
  // identity anchor. A reader that had already established Alice would turn this away one step
  // earlier, which is a different rule with its own tests.
  const cold = Engine.fromIdentitySeed('did:plc:carol', identitySeed(15));
  assert.throws(
    () =>
      cold.acceptEpoch({
        next: bundle,
        foundedBy: 'did:plc:alice',
        resolved: [impostorReading, readings[1]],
      }),
    /not the one its minter publishes/,
  );
});

// ⚡⚡ The identity a chain established, across N-API. A record proves things about its own author and
// nothing about who that author is, so a server that can write into Alice's repository publishes a
// whole new identity under her DID and mints in her name — and every one-record check passes. The
// engine refuses it because it remembers what it accepted, and the memory has to survive the
// marshalling: `firstContact` and the continuity chain are both new fields, and a field that does not
// cross turns this refusal back into an acceptance.
test('a second identity under a DID the chain already anchored is refused', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(21));
  const bob = Engine.fromIdentitySeed('did:plc:bob', identitySeed(22));
  const aliceMember = member(alice, true);
  const bobMember = member(bob, false);
  const readings = [resolved(alice, aliceMember), resolved(bob, bobMember)];
  const first = at(alice, 1, null, [aliceMember, bobMember]);

  const accepted = bob.acceptEpoch({
    next: first,
    foundedBy: 'did:plc:alice',
    resolved: readings,
  });
  // ⚠ First contact is anchored, not verified — and the caller is told, because this is the one
  // moment a Shadow Seal is worth asking for and the only moment a client can know to ask.
  assert.deepEqual(accepted.firstContact, ['did:plc:alice', 'did:plc:bob']);

  const forger = Engine.fromIdentitySeed('did:plc:alice', identitySeed(23));
  const forged = cited(forger, { ...member(forger, true), identitySeq: 2 });
  const forgedReading = resolved(forger, forged);
  // ⓘ Faultless on its own, which is the whole of the problem: the one-record verifier takes it.
  verifyIdentityRecord(forgedReading.record);
  const second = at(forger, 2, first, [forged, bobMember]);
  assert.throws(
    () =>
      bob.acceptEpoch({
        next: second,
        foundedBy: 'did:plc:alice',
        resolved: [forgedReading, readings[1]],
      }),
    /claims no handover from the one it continues/,
  );

  // ⚡⚡ And the same forgery in a channel the attacker founded, which is the way past an anchor kept
  // per channel. A host runs one engine and walks every channel through it, so *first contact* has to
  // mean the first time this engine met that DID anywhere — a person is not a person once per place.
  const mallory = Engine.fromIdentitySeed('did:plc:mallory', identitySeed(24));
  const mm = member(mallory, true);
  const hers = mallory.provisionEpoch({
    channel: { foundedBy: 'did:plc:mallory', channelId: 'hers' },
    epochId: 'hers_epoch_1',
    epochNumber: 1,
    previousEpochId: null,
    previousMemberSetHash: null,
    previousBranchId: null,
    createdAt: NOW,
    policy: defaultPolicy(),
    members: [mm, forged, bobMember],
  });
  assert.throws(
    () =>
      bob.acceptEpoch({
        next: hers,
        foundedBy: 'did:plc:mallory',
        resolved: [resolved(mallory, mm), forgedReading, readings[1]],
      }),
    /claims no handover from the one it continues/,
  );
});

// The identity record round-trips through JS and verifies; the returned fingerprints match the engine.
test('identity record signs and verifies through the binding', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(2));
  // A minted device key crosses into JS and comes back inside the record that lists it. The seed is
  // the one secret the engine hands out, and it is the host's job to store it.
  //
  // ⚡ Bytes rather than a Base64 string, and that is what makes the host's copy erasable: a string
  // is immutable, so every copy of it lives in the heap until a collector happens to run.
  const mint = alice.mintDeviceKey('phone', 1721800000000n);
  assert.ok(mint.seed instanceof Uint8Array && mint.seed.length === 32);
  const record = alice.signIdentityRecord('2026-07-25T00:00:00.000Z', 'alice', {
    identitySeq: 1,
    keys: [mint.key],
  });
  const fingerprints = verifyIdentityRecord(record);
  assert.deepEqual(fingerprints, alice.fingerprints());
});

// ⚠⚠ A succession is a claim about two records and no single record can settle it: anyone can sign a
// valid rotation proof with their own key and write somebody else's fingerprint beside it. A JS caller
// must reach for this rather than compare four fields itself.
test('a succession verifies across two records, and a forged predecessor does not', () => {
  const old = Engine.fromIdentitySeed('did:plc:alice', identitySeed(11));
  const next = Engine.fromIdentitySeed('did:plc:alice', identitySeed(12));
  const mallory = Engine.fromIdentitySeed('did:plc:alice', identitySeed(13));
  const rotatedAt = '2026-07-25T01:00:00.000Z';
  const devices = (n) => ({ identitySeq: n, keys: [] });

  const previous = old.signIdentityRecord('2026-07-25T00:00:00.000Z', null, devices(1));
  const successor = next.signRotatedIdentityRecord(
    '2026-07-25T01:00:00.000Z',
    null,
    rotatedAt,
    old.attestSuccessor(next.fingerprints().identity, rotatedAt),
    devices(2),
  );
  assert.deepEqual(verifyIdentitySuccessor(previous, successor), next.fingerprints());

  // Mallory's own key attests to the same successor. Her record verifies on its own — and is not
  // Alice's predecessor.
  const hers = mallory.signIdentityRecord('2026-07-25T00:00:00.000Z', null, devices(1));
  const forged = next.signRotatedIdentityRecord(
    '2026-07-25T01:00:00.000Z',
    null,
    rotatedAt,
    mallory.attestSuccessor(next.fingerprints().identity, rotatedAt),
    devices(2),
  );
  assert.ok(verifyIdentityRecord(hers));
  assert.throws(() => verifyIdentitySuccessor(previous, forged), /previous identity fingerprint/);
});

// A bundle survives the crossing into JS intact and verifies; a member set edited on the JS side does
// not. The edit is the one that matters — the member set decides who may mint the next epoch, and the
// signature covers only its hash.
test('an epoch bundle verifies, and a swapped member set does not', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(5));
  const bundle = at(alice, 1, null, [member(alice, true)]);

  verifyEpochBundle(bundle);

  bundle.memberSet[0].did = 'did:plc:mallory';
  assert.throws(() => verifyEpochBundle(bundle));
});

// The acceptance rule across N-API: a real chain is accepted and the delta names the newcomer, and a
// member who mints himself an operator badge is refused. The delta is what a caller acts on next, so
// it crossing back as camelCase JS with the right names is as much the test as the refusal is.
test('the transition rule crosses N-API and still refuses a self-promotion', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(6));
  const bob = Engine.fromIdentitySeed('did:plc:bob', identitySeed(7));

  const first = at(alice, 1, null, [member(alice, true)]);
  const second = at(alice, 2, first, [member(alice, true), member(bob, false)]);

  verifyEpochGenesis(first, 'did:plc:alice');
  const delta = inspectEpochTransition(first, second, 'did:plc:alice');
  assert.deepEqual(delta.added, ['did:plc:bob']);
  assert.deepEqual(delta.removed, []);

  // Bob may mint the next height — he is named. He signs it himself, so it verifies as a bundle.
  // What refuses it is that he is an operator at a height where nobody made him one.
  const bobs = at(bob, 2, first, [member(alice, true), member(bob, true)]);
  verifyEpochBundle(bobs);
  assert.throws(() => inspectEpochTransition(first, bobs, 'did:plc:alice'));
});

// The structural check reads its own inputs, so a caller that forgets to verify the previous epoch is
// not the thing standing between a forged member set and an accepted chain. Writing yourself into the
// PREVIOUS set is how a stranger becomes somebody it named.
test('the structural check does not take the previous epoch on trust', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(8));
  const mallory = Engine.fromIdentitySeed('did:plc:mallory', identitySeed(9));

  const first = at(alice, 1, null, [member(alice, true)]);
  const hers = at(mallory, 2, first, [member(alice, true), member(mallory, false)]);

  first.memberSet.push({ did: 'did:plc:mallory', isOperator: false });
  assert.throws(() => inspectEpochTransition(first, hers, 'did:plc:alice'));
});

// Wrong key fails closed: a second identity cannot open a message of Alice's channel, because no root
// it holds answers the tag the message was filed under.
test('a non-member cannot open a foreign epoch', () => {
  const sealed = {
    branchTag: 'a-tag-mallory-holds-no-root-for',
    senderDid: 'did:plc:alice',
    senderKeyId: 'a-key-id',
    pos: 0,
    iv: Buffer.alloc(12),
    ciphertext: Buffer.from([1, 2, 3]),
    signature: Buffer.alloc(64),
  };

  const mallory = Engine.fromIdentitySeed('did:plc:mallory', identitySeed(9));
  assert.throws(() => mallory.openMessage(CHAN, sealed));
});

// The key-free channel reference is deterministic and independent of any identity.
test('a beta collection path reaches the channel reference unchanged', () => {
  const { channelRef } = require('../../../tests/kat/protocol5.json');
  const row = channelRef.find(({ channelId }) => channelId === 'network.wisy.beta.wsync.channel/3labc');
  assert.ok(row, 'expected the beta channel path in the reference vectors');
  assert.equal(deriveChannelRef({ foundedBy: row.foundedBy, channelId: row.channelId }), row.ref);
});

test('deriveChannelRef is deterministic', () => {
  assert.equal(deriveChannelRef(CHAN), deriveChannelRef(CHAN));
  assert.notEqual(deriveChannelRef(CHAN), deriveChannelRef({ ...CHAN, channelId: 'other' }));
  // ⚡ And the same rkey founded by somebody else is a different channel (D10): this address files a
  // membership record and an epoch copy, so two channels sharing it is a data collision.
  assert.notEqual(deriveChannelRef(CHAN), deriveChannelRef({ ...CHAN, foundedBy: 'did:plc:mallory' }));
});

// A sealed display field survives the JS marshalling both ways, and a wrong channelId fails closed
// rather than returning something.
test('a channel field seals and opens through the binding', () => {
  const sealed = sealChannelField('chan', 'Ghost Market');
  assert.equal(typeof sealed.iv, 'string');
  assert.equal(typeof sealed.ciphertext, 'string');
  assert.equal(openChannelField('chan', sealed), 'Ghost Market');
  assert.throws(() => openChannelField('other', sealed));
});

// ⚠⚠ A ciphertext from the retired client stood here and protocol 5 ended it: the sealing is
// untouched, but the `channel-name` label moved from `shadowcaster|v1|` to `wisy|v5|`, so nothing that
// client wrote opens under this key. What it proved is pinned in `tests/kat/protocol5.json` now and
// reproduced by `tests/kat/reference.mts` — a second author rather than a frozen one.

// A value sealed to an identity comes back on a SECOND engine built from the same scalar — which is
// the claim the primitive exists for, since the scalar is what a DNA backup restores. And it does not
// come back for anybody else, which is the only thing keeping a membership graph private.
test('a self-index value seals to the identity and to nobody else', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(1));
  const restored = Engine.fromIdentitySeed('did:plc:alice', identitySeed(1));
  const bob = Engine.fromIdentitySeed('did:plc:bob', identitySeed(2));

  const uri = 'at://did:plc:alice/network.wisy.beta.wsync.channel/nyjbadqeeirow';
  const sealed = alice.sealSelfIndex(uri);
  assert.equal(typeof sealed.iv, 'string');
  assert.equal(typeof sealed.ciphertext, 'string');

  assert.equal(restored.openSelfIndex(sealed), uri);
  assert.throws(() => bob.openSelfIndex(sealed));

  // Fresh bytes over identical input — a caller must compare the field's presence, not its value.
  assert.notEqual(alice.sealSelfIndex(uri).ciphertext, sealed.ciphertext);
});

// ⚠⚠ A pinned self-index ciphertext from the retired client stood here, and protocol 5 ended it — not
// by changing the sealing, which is untouched, but by changing the key. The self-index key is derived
// from the identity's own ECDH scalar, and that scalar is no longer a stored value from the DNA: it is
// drawn from the `identitySeed`. ⇒ nothing the frozen client ever sealed opens under a protocol-5
// identity, and there is nothing to assert about bytes only a v1 account could produce.
//
// ⓘ This costs nothing that was not already decided. `WISY-KEY-1` codes are refused rather than
// migrated, so a v1 account does not become a v5 one — a self-index it wrote is not a record this
// engine will ever be handed.

// ⚡⚡ **Choosing between invitations, across N-API.** A joiner can be holding several and only some
// of them open the door; the rule that tells them apart is the channel's own signed policy, so it is
// asked of the engine rather than reimplemented in whichever client is holding the documents.
//
// ⛔⛔ It is **not** an acceptance verdict and its name says so: what comes back is a *refusal*, or
// null. The epoch minted on the survivor is judged in full by `acceptEpoch`, by every reader.
test('which capability is worth spending is the engine’s answer, through the binding', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(31));
  const bob = Engine.fromIdentitySeed('did:plc:bob', identitySeed(32));
  const aliceMember = member(alice, true);
  const policy = { ...defaultPolicy(), mayAdmit: 'creator' };
  const genesis = alice.provisionEpoch({
    channel: CHAN,
    epochId: 'chan_epoch_1',
    epochNumber: 1,
    previousEpochId: null,
    previousMemberSetHash: null,
    previousBranchId: null,
    createdAt: NOW,
    policy,
    members: [aliceMember],
    admissions: [],
  });
  const record = resolved(alice, aliceMember).record;
  const cap = alice.issueInviteCapability(
    CHAN,
    genesis,
    bob.did,
    BigInt(0),
    BigInt(Number.MAX_SAFE_INTEGER),
  );

  // ⓘ null, not false: nothing about this document stands in the way.
  assert.equal(capabilityRefusal(CHAN, genesis, cap, record, BigInt(NOW)), null);

  // ⛔ And every way it can be the wrong one to reach for comes back as a sentence.
  assert.match(
    capabilityRefusal(CHAN, genesis, cap, null, BigInt(NOW)),
    /no identity this reader could resolve/,
    'not knowing which key signed this is not the same as this being fine',
  );
  const moved = { ...cap, capability: { ...cap.capability, joinerDid: 'did:plc:mallory' } };
  assert.match(capabilityRefusal(CHAN, genesis, moved, record, BigInt(NOW)), /not signed by/);
  // ⓘ Its own capability with a window that ends, because the one above is good until the last
  // instant this protocol carries — there is no *after* it to ask about.
  const brief = alice.issueInviteCapability(CHAN, genesis, bob.did, BigInt(0), BigInt(NOW));
  assert.equal(capabilityRefusal(CHAN, genesis, brief, record, BigInt(NOW)), null);
  assert.match(
    capabilityRefusal(CHAN, genesis, brief, record, BigInt(NOW + 1)),
    /expired or is not yet valid/,
  );
});

// ⚡⚡ The whole admission lifecycle across N-API — and it is the half a client could not perform
// before: creating a gate, issuing under it, and spending it. ⛔ No epoch key appears in any of these
// calls, in either direction, which is what a gate delivering nothing means in practice.
test('a gate is created, issued under and spent through the binding', () => {
  const alice = Engine.fromIdentitySeed('did:plc:alice', identitySeed(21));
  const bob = Engine.fromIdentitySeed('did:plc:bob', identitySeed(22));

  // ⓘ A **question** gate, so the key this test names is the key the channel carries. Since D32.1j a
  // code gate's key is drawn by the engine at every height — what crosses the boundary here is the
  // gate's ABI, and a door whose key the caller states is what makes that assertable. The code
  // lifecycle itself is asserted in the Rust suite, against the gate the engine minted.
  const created = createGate('question', 'a generated code, not a chosen word');
  assert.equal(typeof created.gate.verifyKey, 'string');
  assert.equal(typeof created.sealedSeed.ciphertext, 'string');
  assert.equal(created.gate.kind, 'question');

  const policy = { ...defaultPolicy(), join: 'gated', gate: created.gate };
  const aliceMember = member(alice, true);
  const bobMember = member(bob, false);
  const genesis = alice.provisionEpoch({
    channel: CHAN,
    epochId: 'chan_epoch_1',
    epochNumber: 1,
    previousEpochId: null,
    previousMemberSetHash: null,
    previousBranchId: null,
    createdAt: NOW,
    policy,
    members: [aliceMember],
    admissions: [],
  });

  // ⓘ A free function, because a gate is a key and not a person: whoever holds the code issues, and
  // no `Engine` is involved at all.
  const cap = issueGateCapability(
    CHAN,
    genesis,
    created.sealedSeed,
    'a generated code, not a chosen word',
    bob.did,
    BigInt(0),
    BigInt(Number.MAX_SAFE_INTEGER),
  );
  assert.equal(cap.capability.mode, 'gate');
  assert.equal(cap.capability.issuer, created.gate.verifyKey);
  assert.equal(cap.capability.issuerSigningFp, '', 'a gate is a key, so there is no second key to name');
  assert.equal(cap.signature.length, 64);

  // The joiner spends it: every derived field is the engine's, and a capability naming somebody else
  // cannot be spent here at all.
  const members = [aliceMember, bobMember];
  const proof = bob.redeemCapability(cap, genesis, members);
  assert.equal(proof.redemption.epochNumber, 2);
  assert.equal(proof.redemption.previousBranchId, branchId(genesis));
  assert.throws(() => alice.redeemCapability(cap, genesis, members), /signed by the joiner/);

  // And Bob mints his own arrival with nobody else online, which a reader then accepts.
  const second = bob.provisionEpoch({
    channel: CHAN,
    epochId: 'chan_epoch_2',
    epochNumber: 2,
    previousEpochId: genesis.epochId,
    previousMemberSetHash: genesis.memberSetHash,
    previousBranchId: branchId(genesis),
    createdAt: NOW,
    policy,
    members,
    admissions: [proof],
  });
  const carol = Engine.fromIdentitySeed('did:plc:carol', identitySeed(23));
  const readings = [resolved(alice, aliceMember), resolved(bob, bobMember)];
  carol.acceptEpoch({ next: genesis, foundedBy: 'did:plc:alice', resolved: [resolved(alice, aliceMember)] });
  const accepted = carol.acceptEpoch({ next: second, foundedBy: 'did:plc:alice', resolved: readings });
  assert.deepEqual(accepted.delta.added, ['did:plc:bob']);

  // ⛔ The wrong secret opens nothing, and there is no partial answer to inspect.
  assert.throws(() =>
    issueGateCapability(CHAN, genesis, created.sealedSeed, 'wrong', bob.did, BigInt(0), BigInt(1)),
  );

  // ⛔⛔ **The window bound, in the runtime it exists for.** `notAfter: u64::MAX` is how *this never
  // expires* gets written, and it is a capability this runtime cannot hold: above 2^53 a JavaScript
  // number stops being exact, so the document would die while being read back rather than at a rule.
  // ⇒ the engine's bound **is** `Number.MAX_SAFE_INTEGER` — one number for what the protocol accepts
  // and what a browser can carry, instead of two that drift.
  const LAST = BigInt(Number.MAX_SAFE_INTEGER);
  const window = (notBefore, notAfter) =>
    issueGateCapability(
      CHAN,
      genesis,
      created.sealedSeed,
      'a generated code, not a chosen word',
      bob.did,
      notBefore,
      notAfter,
    );
  // ⓘ It comes back a `BigInt` here — N-API carries `u64` exactly, which is why *this* binding never
  // showed the fault. The one that did is wasm, where the same field crosses as a JavaScript number.
  // ⇒ the bound is the protocol's rather than one runtime's, and that is the whole reason it is one
  // number in one place instead of a note in whichever binding noticed.
  assert.equal(window(BigInt(0), LAST).capability.notAfter, LAST);
  for (const claimed of [LAST + BigInt(1), BigInt('18446744073709551615')]) {
    assert.throws(() => window(BigInt(0), claimed), /instants this protocol can carry/);
    // ⚠ Both ends: the objection is that an *instant* is unrepresentable, not that a window ends late.
    assert.throws(() => window(claimed, LAST), /instants this protocol can carry/);
    // ⓘ And through the invite form, which is the one a member reaching for "never" would use.
    assert.throws(
      () => alice.issueInviteCapability(CHAN, genesis, bob.did, BigInt(0), claimed),
      /instants this protocol can carry/,
    );
  }

  // ⛔⛔ **And the same bound on the two instants a *clock* writes, which is where it was missing.** A
  // window is a literal somebody chose; `createdAt` is whatever `Date.now()` returned, so it goes past
  // the bound by a wrong clock rather than by a hostile caller — and the record it lands on is signed.
  // ⓘ A second engine of Alice's, because the first has spent height 1 of this channel — an epoch has
  // exactly one root, and that rule is why a refusal here has to arrive before one is drawn.
  const alice2 = Engine.fromIdentitySeed('did:plc:alice', identitySeed(21));
  const dated = (createdAt) => () =>
    alice2.provisionEpoch({
      channel: CHAN,
      epochId: 'chan_epoch_dated',
      epochNumber: 1,
      previousEpochId: null,
      previousMemberSetHash: null,
      previousBranchId: null,
      createdAt,
      policy,
      members: [aliceMember],
      admissions: [],
    });
  for (const claimed of [LAST + BigInt(1), BigInt('18446744073709551615')]) {
    assert.throws(dated(claimed), /instant this protocol can carry/);
  }
  // ⓘ The positive control is the bound itself, so what is refused is being **past** it.
  assert.equal(dated(LAST)().createdAt, LAST);

  // ⚡ A device key names four instants and the caller chooses one — `notAfter` is derived from it. So
  // the last instant a device key can be minted at is the bound minus its own lifetime, and
  // `MAX_SAFE_INTEGER` is refused here even though it is perfectly representable.
  assert.throws(() => bob.mintDeviceKey('phone', LAST), /instant this protocol can carry/);
  assert.equal(bob.mintDeviceKey('phone', LAST - BigInt(30 * 24 * 60 * 60 * 1000)).seed.length, 32);
});
