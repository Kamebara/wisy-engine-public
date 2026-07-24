// Known-Answer Test vector generator — cross-client parity (protocol v4).
//
// Emits `vectors.json` by running the ACTUAL reference client crypto — WEB/src/engine/cryptoPrimitives.ts
// (@noble-free, WebCrypto only) — on fixed inputs. Every engine binding must reproduce these outputs
// byte-for-byte, which is how web, mobile, CLI, and backend are proven to speak the same protocol. The
// pure-Rust primitives are already checked against public standard KATs (RFC 5869 HKDF, FIPS ML-KEM,
// RFC 8032 Ed25519, …); these vectors pin the reference client's specific COMPOSITIONS (domain-bound
// HKDF info strings, base64url ref encoding, Crockford base32) so a subtle encoding/ordering divergence
// between the JS reference and the Rust engine is caught.
//
// This covers the deterministic, keypair-free surface: Crockford base32 (the Shadow-Seal encoding), the
// three opaque references (channel-tag / channel-ref / invitee-ref), and the v2 independent ML-KEM seed
// derivation. Identity keygen (ML-KEM/Ed25519 from a scalar), the member set, and the AEAD paths (which
// need real keypairs and captured IVs) are pinned in a later vector set.
//
// Reproduce (Node >= 22, no install — cryptoPrimitives.ts imports nothing but WebCrypto globals):
//   node --experimental-strip-types tests/kat/generate.mts
// The path to the reference (`../../../../WEB/src/engine/cryptoPrimitives.ts`) tracks the pre-split repo
// layout; after the split it points at the `wisy-web` reference module.

import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  base32Crockford,
  deriveChannelTag,
  deriveChannelRef,
  deriveInviteeRef,
  deriveMlkemSeedFromRoot,
} from '../../../../WEB/src/engine/cryptoPrimitives.ts';

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h: string): Uint8Array =>
  new Uint8Array((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
const range = (n: number, f: (i: number) => number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => f(i));
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

// --- fixed inputs -----------------------------------------------------------

const base32Inputs: Uint8Array[] = [
  new Uint8Array([]),
  new Uint8Array([0x00]),
  new Uint8Array([0xff]),
  new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]),
  utf8('shadow'),
  range(32, (i) => i), // a 256-bit fingerprint's worth of bytes (Shadow-Seal shape)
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

// --- generate ---------------------------------------------------------------

const vectors = {
  note:
    'Cross-client KAT vectors (protocol v4). Generated from WEB/src/engine/cryptoPrimitives.ts (the ' +
    'reference client) by tests/kat/generate.mts. Byte fields are lowercase hex. Every engine binding ' +
    'must reproduce these byte-for-byte. Do not hand-edit; regenerate with the command in generate.mts.',
  base32Crockford: base32Inputs.map((bytes) => ({ bytesHex: hex(bytes), out: base32Crockford(bytes) })),
  channelRef: await Promise.all(
    channelIds.map(async (channelId) => ({ channelId, ref: await deriveChannelRef(channelId) })),
  ),
  inviteeRef: await Promise.all(
    inviteePairs.map(async ([channelId, inviteeDid]) => ({
      channelId,
      inviteeDid,
      ref: await deriveInviteeRef(channelId, inviteeDid),
    })),
  ),
  channelTag: await Promise.all(
    channelTagInputs.map(async ([epochKey, channelId]) => ({
      epochKeyHex: hex(epochKey),
      channelId,
      tag: await deriveChannelTag(epochKey, channelId),
    })),
  ),
  mlkemSeedFromRoot: await Promise.all(
    rootSeeds.map(async (rootSeed) => ({
      rootSeedHex: hex(rootSeed),
      seedHex: hex(await deriveMlkemSeedFromRoot(rootSeed)),
    })),
  ),
};

const outPath = join(dirname(fileURLToPath(import.meta.url)), 'vectors.json');
writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n');
console.log(`wrote ${outPath}`);
