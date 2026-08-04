'use strict';

// Smoke tests for the Node binding, run against the real loaded addon (built by `napi build`).
// They exercise the serde marshalling in both directions and the full crypto path through N-API.
const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  Engine,
  verifyIdentityRecord,
  verifyEpochBundle,
  verifyEpochTransition,
  verifyEpochGenesis,
  deriveChannelRef,
  sealChannelField,
  openChannelField,
} = require('../index.js');

function scalar(seed) {
  return Buffer.from(Array.from({ length: 32 }, (_, i) => (i + seed) & 0xff));
}

// The INDEPENDENT ML-KEM root seed carried alongside the scalar in the DNA backup.
function pqRoot(seed) {
  return Buffer.from(Array.from({ length: 16 }, () => seed & 0xff));
}

// Full marshalling path AND OS randomness (provision generates a fresh epoch key): provision an epoch
// for a single member, seal a message, round-trip the sealed object back through JS, and open it.
test('provision and message through the binding', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(1), pqRoot(1));

  const member = {
    did: alice.did,
    ecdhPublic: alice.ecdhPublic(),
    mlkemPublic: alice.mlkemPublic(),
    isOperator: true,
  };
  const bundle = alice.provisionEpoch({
    channelId: 'chan',
    epochId: 'ep1',
    epochNumber: 1,
    previousEpochId: null,
    createdAt: 1721800000000,
    members: [member],
  });

  assert.equal(bundle.epochId, 'ep1');
  assert.equal(bundle.createdBy, alice.did);
  assert.ok(Buffer.isBuffer(bundle.signature), 'signature crosses as a Buffer');
  assert.ok(alice.holdsEpoch('ep1'));

  const sealed = alice.sealMessage('ep1', 'devA', 0, Buffer.from('through napi'));
  assert.ok(Buffer.isBuffer(sealed.ciphertext));
  const opened = alice.openMessage(sealed);
  assert.equal(Buffer.from(opened).toString('utf8'), 'through napi');
});

// The identity record round-trips through JS and verifies; the returned fingerprints match the engine.
test('identity record signs and verifies through the binding', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(2), pqRoot(2));
  // A minted device key crosses into JS and comes back inside the record that lists it. The seed is
  // the one secret the engine hands out, and it is the host's job to store it.
  const mint = alice.mintDeviceKey('phone', 1721800000000n);
  assert.ok(typeof mint.seed === 'string' && mint.seed.length > 0);
  const record = alice.signIdentityRecord('2026-07-25T00:00:00.000Z', 'alice', {
    identitySeq: 1,
    keys: [mint.key],
  });
  const fingerprints = verifyIdentityRecord(record);
  assert.deepEqual(fingerprints, alice.fingerprints());
});

// A bundle survives the crossing into JS intact and verifies; a member set edited on the JS side does
// not. The edit is the one that matters — the member set decides who may mint the next epoch, and the
// signature covers only its hash.
test('an epoch bundle verifies, and a swapped member set does not', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(5), pqRoot(5));
  const bundle = alice.provisionEpoch({
    channelId: 'chan',
    epochId: 'ep1',
    epochNumber: 1,
    previousEpochId: null,
    createdAt: 1721800000000,
    members: [
      { did: alice.did, ecdhPublic: alice.ecdhPublic(), mlkemPublic: alice.mlkemPublic(), isOperator: true },
    ],
  });

  verifyEpochBundle(bundle);

  bundle.memberSet[0].did = 'did:plc:mallory';
  assert.throws(() => verifyEpochBundle(bundle));
});

// The acceptance rule across N-API: a real chain is accepted and the delta names the newcomer, and a
// member who mints himself an operator badge is refused. The delta is what a caller acts on next, so
// it crossing back as camelCase JS with the right names is as much the test as the refusal is.
test('the transition rule crosses N-API and still refuses a self-promotion', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(6), pqRoot(6));
  const bob = Engine.fromScalarWithPqRoot('did:plc:bob', scalar(7), pqRoot(7));

  const member = (e, isOperator) => ({
    did: e.did,
    ecdhPublic: e.ecdhPublic(),
    mlkemPublic: e.mlkemPublic(),
    isOperator,
  });
  const at = (minter, epochNumber, previous, members) =>
    minter.provisionEpoch({
      channelId: 'chan',
      epochId: `chan_epoch_${epochNumber}`,
      epochNumber,
      previousEpochId: previous === null ? null : `chan_epoch_${previous}`,
      createdAt: 1721800000000,
      members,
    });

  const first = at(alice, 1, null, [member(alice, true)]);
  const second = at(alice, 2, 1, [member(alice, true), member(bob, false)]);

  verifyEpochGenesis(first, 'did:plc:alice');
  const delta = verifyEpochTransition(first, second, 'did:plc:alice');
  assert.deepEqual(delta.added, ['did:plc:bob']);
  assert.deepEqual(delta.removed, []);

  // Bob may mint the next height — he is named. He signs it himself, so it verifies as a bundle.
  // What refuses it is that he is an operator at a height where nobody made him one.
  const bobs = at(bob, 2, 1, [member(alice, true), member(bob, true)]);
  verifyEpochBundle(bobs);
  assert.throws(() => verifyEpochTransition(first, bobs, 'did:plc:alice'));
});

// The transition verifier checks its own inputs, so a caller that forgets to verify the previous
// epoch is not the thing standing between a forged member set and an accepted chain. Writing yourself
// into the PREVIOUS set is how a stranger becomes somebody it named.
test('the transition verifier does not take the previous epoch on trust', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(8), pqRoot(8));
  const mallory = Engine.fromScalarWithPqRoot('did:plc:mallory', scalar(9), pqRoot(9));

  const member = (e, isOperator) => ({
    did: e.did,
    ecdhPublic: e.ecdhPublic(),
    mlkemPublic: e.mlkemPublic(),
    isOperator,
  });
  const at = (minter, epochNumber, previous, members) =>
    minter.provisionEpoch({
      channelId: 'chan',
      epochId: `chan_epoch_${epochNumber}`,
      epochNumber,
      previousEpochId: previous === null ? null : `chan_epoch_${previous}`,
      createdAt: 1721800000000,
      members,
    });

  const first = at(alice, 1, null, [member(alice, true)]);
  const hers = at(mallory, 2, 1, [member(alice, true), member(mallory, false)]);

  first.memberSet.push({ did: 'did:plc:mallory', ecdhFp: 'forged', mlkemFp: '', isOperator: false });
  assert.throws(() => verifyEpochTransition(first, hers, 'did:plc:alice'));
});

// Wrong key fails closed: a second identity cannot open Alice's epoch (it never held the key).
test('a non-member cannot open a foreign epoch', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(3), pqRoot(3));
  alice.provisionEpoch({
    channelId: 'chan',
    epochId: 'ep1',
    epochNumber: 1,
    previousEpochId: null,
    createdAt: 1721800000000,
    members: [
      { did: alice.did, ecdhPublic: alice.ecdhPublic(), mlkemPublic: alice.mlkemPublic(), isOperator: true },
    ],
  });
  const sealed = alice.sealMessage('ep1', 'devA', 0, Buffer.from('secret'));

  const mallory = Engine.fromScalarWithPqRoot('did:plc:mallory', scalar(9), pqRoot(9));
  assert.throws(() => mallory.openMessage(sealed));
});

// The key-free channel reference is deterministic and independent of any identity.
test('deriveChannelRef is deterministic', () => {
  assert.equal(deriveChannelRef('chan'), deriveChannelRef('chan'));
  assert.notEqual(deriveChannelRef('chan'), deriveChannelRef('other'));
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

// Byte parity with the deployed TypeScript client — the reason this primitive moved into the engine
// at all. These bytes came out of `WEB/src/engine/cryptoPrimitives.ts` (`encryptChannelName`).
test('opens a field sealed by the reference client', () => {
  assert.equal(
    openChannelField('nyjbadqeeirow', {
      iv: 'mLWL0zRlVILQIRKn',
      ciphertext: 'lSyTqQxoteBxXE6ZvyHF7sQcdug=',
    }),
    'nika',
  );
});

// A value sealed to an identity comes back on a SECOND engine built from the same scalar — which is
// the claim the primitive exists for, since the scalar is what a DNA backup restores. And it does not
// come back for anybody else, which is the only thing keeping a membership graph private.
test('a self-index value seals to the identity and to nobody else', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(1), pqRoot(1));
  const restored = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(1), pqRoot(1));
  const bob = Engine.fromScalarWithPqRoot('did:plc:bob', scalar(2), pqRoot(2));

  const uri = 'at://did:plc:alice/ge.shadowcaster.wsync.channel/nyjbadqeeirow';
  const sealed = alice.sealSelfIndex(uri);
  assert.equal(typeof sealed.iv, 'string');
  assert.equal(typeof sealed.ciphertext, 'string');

  assert.equal(restored.openSelfIndex(sealed), uri);
  assert.throws(() => bob.openSelfIndex(sealed));

  // Fresh bytes over identical input — a caller must compare the field's presence, not its value.
  assert.notEqual(alice.sealSelfIndex(uri).ciphertext, sealed.ciphertext);
});

// Byte parity again, for the field the retired client already wrote onto real membership records.
// These bytes came out of `deriveSelfIndexKey` + `encryptToSelfIndex` in the same file.
test('opens a self-index value sealed by the reference client', () => {
  const alice = Engine.fromScalarWithPqRoot('did:plc:alice', scalar(1), pqRoot(1));
  assert.equal(
    alice.openSelfIndex({
      iv: 'U46mZKshE0Je5kmP',
      ciphertext:
        'Ym4yE/JFIBL9zTVmAyxE7q2vD5XGwt9LRj/28cvbgS2eCPKj+tcwOXrMgvV3niUwpkb2aH7NZpGim7TSFhNWzESC5jX8ZkEWXGuyn9ObPqjq5m+w9isCT3Y66pKqOkG+SA==',
    }),
    'at://did:plc:z72i7hdynmk6r22z27h6tvur/ge.shadowcaster.wsync.channel/nyjbadqeeirow',
  );
});
