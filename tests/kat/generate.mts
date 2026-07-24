// Known-Answer Test vector generator — cross-client parity (protocol v4).
//
// Emits `vectors.json` by running the ACTUAL reference client crypto (the WEB engine modules under
// `WEB/src/engine/*`) on fixed inputs. Every engine binding must reproduce these outputs byte-for-byte,
// which is how web, mobile, CLI, and backend are proven to speak the same protocol. The pure-Rust
// primitives are already checked against public standard KATs (RFC 5869 HKDF, FIPS 203 ML-KEM,
// RFC 8032 Ed25519, NIST AES-GCM); these vectors pin the reference client's specific COMPOSITIONS and
// the two third-party keygens the Rust engine re-implements against different libraries.
//
// Two increments live here:
//   1. deterministic, keypair-free surface (no npm deps): Crockford base32, the three opaque
//      references (channel-tag / channel-ref / invitee-ref), and the v2 independent ML-KEM seed.
//   2. identity keygen + compositions: ML-KEM-768 (@noble) and Ed25519 (tweetnacl) public keys from a
//      seed, the identity fingerprints + Shadow Seal, the member set, AES-256-GCM, and the v2 message
//      ratchet. These drive the reference through the `@engine/*` alias so the outputs are the
//      reference's own — a divergence cannot hide in a re-implementation here.
//
// ECDH note: the reference never derives a P-256 point from a scalar (it keeps the WebCrypto-generated
// JWK), so there is no reference output for scalar->point. OpenSSL (Node's `crypto.createECDH`) is used
// as an INDEPENDENT standard oracle for that one operation — and its points seed the fingerprint /
// member-set tuples so every input point is a real, on-curve P-256 point.
//
// Reproduce (Node >= 22; needs WEB/node_modules for @noble/tweetnacl and the @engine alias hook):
//   node --experimental-strip-types \
//     --import file://<abs>/WEB/tests/engine-alias.register.mjs \
//     tests/kat/generate.mts
// The `@engine/*` specifiers resolve to WEB/src/engine/* via that hook (the same one the WEB
// conformance gate uses); after the repo split they point at the `wisy-web` reference module.

import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createECDH, webcrypto } from 'node:crypto';
import {
  base32Crockford,
  deriveChannelTag,
  deriveChannelRef,
  deriveInviteeRef,
  deriveMlkemSeedFromRoot,
  computeMemberSet,
} from '@engine/cryptoPrimitives';
import type { MemberDescriptor } from '@engine/cryptoPrimitives';
import { EngineCryptoCore } from '@engine/cryptoCore';
import { deriveChainRoot, advanceChainKey, messageKeyFromChain, ratchetAad } from '@engine/messageRatchet';

const subtle = webcrypto.subtle;

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h: string): Uint8Array =>
  new Uint8Array((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
const range = (n: number, f: (i: number) => number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => f(i));
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const b64ToBytes = (b64: string): Uint8Array => new Uint8Array(Buffer.from(b64, 'base64'));

// The suite tag baked into the identity fingerprint — must equal the Rust engine's CRYPTO_SUITE.
const SUITE = 'shadowcaster-hybrid-v1';

// ============================================================================
// Increment 1 — deterministic, keypair-free (matches the original vector set)
// ============================================================================

const base32Inputs: Uint8Array[] = [
  new Uint8Array([]),
  new Uint8Array([0x00]),
  new Uint8Array([0xff]),
  new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]),
  utf8('shadow'),
  range(32, (i) => i),
];

const channelIds = ['chan', 'space-1/room-2', '', 'ge.shadowcaster.wsync.channel/3labc', '🔒-secret'];

const inviteePairs: Array<[string, string]> = [
  ['chan', 'did:plc:alice'],
  ['space-1', 'did:plc:bob2345'],
  ['🔒-secret', 'did:web:example.com'],
];

const channelTagInputs: Array<[Uint8Array, string]> = [
  [range(32, (i) => i + 1), 'chan'],
  [range(32, () => 0xaa), 'space-1/room-2'],
  [fromHex('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'), 'ge.shadowcaster.wsync.channel/3labc'],
];

const rootSeeds: Uint8Array[] = [
  range(32, (i) => i),
  utf8('independent-root-seed'),
  range(64, (i) => (i * 7 + 3) & 0xff),
];

// ============================================================================
// Increment 2 — identity keygen + compositions
// ============================================================================

/** Reference identity keygen from a (mlkemSeed, signSeed) pair — the exact `installAuxSecrets` path
 *  (ml_kem768.keygen + nacl.sign.keyPair.fromSeed). Returns the published public keys, base64. */
async function referenceKeygen(mlkemSeed: Uint8Array, signSeed: Uint8Array) {
  const core = new EngineCryptoCore();
  // selfIndexKey is irrelevant to the public keys; installAuxSecrets stores it verbatim.
  await (core as unknown as {
    installAuxSecrets(a: { mlkemSeed: Uint8Array; signSeed: Uint8Array; selfIndexKey: unknown }): Promise<void>;
  }).installAuxSecrets({ mlkemSeed, signSeed, selfIndexKey: null });
  return {
    core,
    mlkemPublicB64: core.getMlkemPublicKeyBase64() as string,
    signingPublicB64: core.getSigningPublicKeyBase64() as string,
  };
}

/** Full v2 identity from a (scalar, pqRoot) pair — the FLIPPED default: the ECDH agreement key and the
 *  Ed25519 signing key come from the scalar (via the reference's own `deriveAuxSecrets`), while the
 *  ML-KEM key comes from the INDEPENDENT pqRoot (via `deriveMlkemSeedFromRoot`). This is exactly what
 *  the Rust `Identity::from_scalar_with_pq_root` produces, so it pins the sole engine constructor. */
async function referenceIdentityV2(scalar: Uint8Array, pqRoot: Uint8Array, did: string) {
  const { raw, jwk } = ecdhPoint(scalar);
  const privateJwk: JsonWebKey = { ...jwk, d: Buffer.from(scalar).toString('base64url'), ext: true };
  const privateKey = await subtle.importKey(
    'jwk', privateJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'],
  );
  const core = new EngineCryptoCore();
  // The reference derives the Ed25519 sign seed from the scalar here (HKDF over `d`); its v1 ML-KEM
  // seed is ignored — the live ML-KEM key comes from the independent pqRoot below.
  const aux = await (core as unknown as {
    deriveAuxSecrets(pk: CryptoKey): Promise<{ signSeed: Uint8Array; selfIndexKey: unknown } | null>;
  }).deriveAuxSecrets(privateKey);
  if (!aux) throw new Error('deriveAuxSecrets returned null');
  const mlkemSeedV2 = await deriveMlkemSeedFromRoot(pqRoot);
  await (core as unknown as {
    installAuxSecrets(a: { mlkemSeed: Uint8Array; signSeed: Uint8Array; selfIndexKey: unknown }): Promise<void>;
  }).installAuxSecrets({ mlkemSeed: mlkemSeedV2, signSeed: aux.signSeed, selfIndexKey: aux.selfIndexKey });
  const mlkemPublicB64 = core.getMlkemPublicKeyBase64() as string;
  const signingPublicB64 = core.getSigningPublicKeyBase64() as string;
  const fp = await (core as unknown as {
    computeIdentityFingerprints(
      did: string, ecdh: JsonWebKey, mlkem: string, signing: string, suite: string,
    ): Promise<{ ecdh: string; mlkem: string; signing: string; identity: string }>;
  }).computeIdentityFingerprints(did, jwk, mlkemPublicB64, signingPublicB64, SUITE);
  const seal = core.computeShadowSeal(fp.identity, did);
  return {
    did,
    ecdhScalarHex: hex(scalar),
    pqRootHex: hex(pqRoot),
    ecdhRawHex: hex(raw),
    mlkemPublicHex: hex(b64ToBytes(mlkemPublicB64)),
    signingPublicHex: hex(b64ToBytes(signingPublicB64)),
    ecdhFp: fp.ecdh,
    mlkemFp: fp.mlkem,
    signingFp: fp.signing,
    identityFp: fp.identity,
    sealCode: seal.code,
    sealQr: seal.qr,
  };
}

/** A valid P-256 point from a scalar, via OpenSSL (independent oracle). Returns raw 65 bytes + JWK. */
function ecdhPoint(scalar: Uint8Array): { raw: Uint8Array; jwk: JsonWebKey } {
  const ec = createECDH('prime256v1');
  ec.setPrivateKey(Buffer.from(scalar));
  const raw = new Uint8Array(ec.getPublicKey());
  const jwk: JsonWebKey = {
    kty: 'EC',
    crv: 'P-256',
    x: Buffer.from(raw.slice(1, 33)).toString('base64url'),
    y: Buffer.from(raw.slice(33, 65)).toString('base64url'),
  };
  return { raw, jwk };
}

// Fixed keygen seed pairs (64-byte ML-KEM seed, 32-byte Ed25519 seed).
const keygenSeeds: Array<{ mlkem: Uint8Array; sign: Uint8Array }> = [
  { mlkem: range(64, (i) => i), sign: range(32, (i) => (i * 3 + 1) & 0xff) },
  { mlkem: range(64, () => 0x5a), sign: range(32, () => 0x11) },
  { mlkem: range(64, (i) => (i * 7 + 3) & 0xff), sign: range(32, (i) => (255 - i) & 0xff) },
];

// Fixed P-256 scalars (small, valid — within [1, n-1]) for the ECDH oracle + identity/member points.
const ecdhScalars: Uint8Array[] = [
  range(32, (i) => (i + 1) & 0xff),
  range(32, () => 0x02),
  fromHex('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'),
];

// Full v2 identities: (ECDH scalar, INDEPENDENT ML-KEM root, DID). Pins the flipped default keygen.
const identityV2Cases: Array<{ scalar: Uint8Array; pqRoot: Uint8Array; did: string }> = [
  { scalar: ecdhScalars[0], pqRoot: rootSeeds[0], did: 'did:plc:alice' },
  { scalar: ecdhScalars[2], pqRoot: rootSeeds[1], did: 'did:web:example.com' },
];

// Fixed AES-256-GCM cases (key, nonce, aad, plaintext).
const gcmCases: Array<{ key: Uint8Array; nonce: Uint8Array; aad: Uint8Array; pt: Uint8Array }> = [
  { key: new Uint8Array(32), nonce: new Uint8Array(12), aad: new Uint8Array(0), pt: new Uint8Array(0) },
  { key: range(32, (i) => i + 1), nonce: range(12, (i) => i + 1), aad: new Uint8Array(0), pt: utf8('hello epoch') },
  { key: range(32, () => 0x7f), nonce: range(12, () => 0x03), aad: utf8('header|meta'), pt: utf8('the quick brown fox') },
];

// Fixed message-ratchet coordinates.
const ratchetCases: Array<{ root: Uint8Array; epochId: string; senderDid: string; deviceId: string; pos: number; pt: Uint8Array; nonce: Uint8Array }> = [
  { root: range(32, () => 0x08), epochId: 'ep-1', senderDid: 'did:plc:bob', deviceId: 'dev1', pos: 0, pt: utf8('first'), nonce: range(12, (i) => i) },
  { root: range(32, (i) => i + 1), epochId: 'ge.shadowcaster.epoch/abc', senderDid: 'did:plc:alice', deviceId: 'dev-2', pos: 5, pt: utf8('secret message'), nonce: range(12, () => 0xaa) },
];

async function aesGcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Promise<Uint8Array> {
  const k = await subtle.importKey('raw', key, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, k, pt);
  return new Uint8Array(ct);
}

// --- build the identity / member-set tuples from real keygen + real points -------------------------

const keygenResults = await Promise.all(keygenSeeds.map((s) => referenceKeygen(s.mlkem, s.sign)));
const points = ecdhScalars.map((s) => ecdhPoint(s));

// Identity fingerprint + Shadow Seal vectors: one per (point, keygen) tuple.
const identityDids = ['did:plc:alice', 'did:plc:bob2345', 'did:web:example.com'];
const identityFingerprints = await Promise.all(
  identityDids.map(async (did, i) => {
    const { core, mlkemPublicB64, signingPublicB64 } = keygenResults[i];
    const { raw, jwk } = points[i];
    const fp = await (core as unknown as {
      computeIdentityFingerprints(
        did: string, ecdh: JsonWebKey, mlkem: string, signing: string, suite: string,
      ): Promise<{ ecdh: string; mlkem: string; signing: string; identity: string }>;
    }).computeIdentityFingerprints(did, jwk, mlkemPublicB64, signingPublicB64, SUITE);
    const seal = core.computeShadowSeal(fp.identity, did);
    return {
      did,
      suite: SUITE,
      ecdhRawHex: hex(raw),
      mlkemPublicHex: hex(b64ToBytes(mlkemPublicB64)),
      signingPublicHex: hex(b64ToBytes(signingPublicB64)),
      ecdhFp: fp.ecdh,
      mlkemFp: fp.mlkem,
      signingFp: fp.signing,
      identityFp: fp.identity,
      sealCode: seal.code,
      sealQr: seal.qr,
    };
  }),
);

// Full v2 identities (the flipped default): ML-KEM from an independent root, ECDH + Ed25519 from the scalar.
const identityV2 = await Promise.all(
  identityV2Cases.map((c) => referenceIdentityV2(c.scalar, c.pqRoot, c.did)),
);

// Member set: mixed roles, one member without an ML-KEM key, unsorted input to exercise the DID sort.
const memberInputs: Array<{ did: string; pointIdx: number; mlkem: string | null; role: 'operator' | 'member' }> = [
  { did: 'did:plc:charlie', pointIdx: 2, mlkem: keygenResults[2].mlkemPublicB64, role: 'member' },
  { did: 'did:plc:alice', pointIdx: 0, mlkem: keygenResults[0].mlkemPublicB64, role: 'operator' },
  { did: 'did:plc:bob', pointIdx: 1, mlkem: null, role: 'member' },
];
const memberDescriptors: MemberDescriptor[] = memberInputs.map((m) => ({
  did: m.did,
  publicKey: points[m.pointIdx].jwk,
  mlkemPublicKey: m.mlkem ?? undefined,
  role: m.role,
}));
const { memberSet, memberSetHash } = await computeMemberSet(memberDescriptors);

// Ratchet chain keys (pos 0..2) + a full v2 seal per case.
const ratchetChain = await Promise.all(
  ratchetCases.map(async (c) => {
    let chain = await deriveChainRoot(c.root, c.epochId, c.senderDid, c.deviceId);
    const chainKeysHex: string[] = [hex(new Uint8Array(chain))];
    for (let i = 0; i < 2; i++) {
      chain = await advanceChainKey(chain);
      chainKeysHex.push(hex(new Uint8Array(chain)));
    }
    return { rawEpochKeyHex: hex(c.root), epochId: c.epochId, senderDid: c.senderDid, deviceId: c.deviceId, chainKeysHex };
  }),
);
const ratchetSeal = await Promise.all(
  ratchetCases.map(async (c) => {
    let chain = await deriveChainRoot(c.root, c.epochId, c.senderDid, c.deviceId);
    for (let i = 0; i < c.pos; i++) chain = await advanceChainKey(chain);
    const key = await messageKeyFromChain(chain);
    const aad = ratchetAad(c.epochId, c.senderDid, c.deviceId, c.pos);
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: c.nonce, additionalData: aad }, key, c.pt));
    return {
      rawEpochKeyHex: hex(c.root), epochId: c.epochId, senderDid: c.senderDid, deviceId: c.deviceId,
      pos: c.pos, nonceHex: hex(c.nonce), plaintextHex: hex(c.pt), ciphertextHex: hex(ct),
    };
  }),
);

// ============================================================================

const vectors = {
  note:
    'Cross-client KAT vectors (protocol v4). Generated from the WEB engine reference (WEB/src/engine/*) ' +
    'by tests/kat/generate.mts. Byte fields are lowercase hex. Every engine binding must reproduce these ' +
    'byte-for-byte. Do not hand-edit; regenerate with the command in generate.mts.',

  // increment 1
  base32Crockford: base32Inputs.map((bytes) => ({ bytesHex: hex(bytes), out: base32Crockford(bytes) })),
  channelRef: await Promise.all(
    channelIds.map(async (channelId) => ({ channelId, ref: await deriveChannelRef(channelId) })),
  ),
  inviteeRef: await Promise.all(
    inviteePairs.map(async ([channelId, inviteeDid]) => ({
      channelId, inviteeDid, ref: await deriveInviteeRef(channelId, inviteeDid),
    })),
  ),
  channelTag: await Promise.all(
    channelTagInputs.map(async ([epochKey, channelId]) => ({
      epochKeyHex: hex(epochKey), channelId, tag: await deriveChannelTag(epochKey, channelId),
    })),
  ),
  mlkemSeedFromRoot: await Promise.all(
    rootSeeds.map(async (rootSeed) => ({
      rootSeedHex: hex(rootSeed), seedHex: hex(await deriveMlkemSeedFromRoot(rootSeed)),
    })),
  ),

  // increment 2
  ecdhPointFromScalar: ecdhScalars.map((scalar) => ({
    scalarHex: hex(scalar), publicRawHex: hex(ecdhPoint(scalar).raw),
  })),
  mlkemKeygen: keygenSeeds.map((s, i) => ({
    seedHex: hex(s.mlkem), publicHex: hex(b64ToBytes(keygenResults[i].mlkemPublicB64)),
  })),
  ed25519Keygen: keygenSeeds.map((s, i) => ({
    seedHex: hex(s.sign), publicHex: hex(b64ToBytes(keygenResults[i].signingPublicB64)),
  })),
  identityFingerprints,
  identityV2,
  memberSet: {
    members: memberInputs.map((m) => ({
      did: m.did, ecdhRawHex: hex(points[m.pointIdx].raw),
      mlkemPublicHex: m.mlkem ? hex(b64ToBytes(m.mlkem)) : null, role: m.role,
    })),
    entries: memberSet.map((e) => ({ did: e.did, ecdhFp: e.ecdhFp, mlkemFp: e.mlkemFp, role: e.role })),
    hash: memberSetHash,
  },
  aeadGcm: await Promise.all(
    gcmCases.map(async (c) => ({
      keyHex: hex(c.key), nonceHex: hex(c.nonce), aadHex: hex(c.aad), plaintextHex: hex(c.pt),
      ciphertextHex: hex(await aesGcmSeal(c.key, c.nonce, c.aad, c.pt)),
    })),
  ),
  ratchetChain,
  ratchetSeal,
};

const outPath = join(dirname(fileURLToPath(import.meta.url)), 'vectors.json');
writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n');
console.log(`wrote ${outPath}`);
