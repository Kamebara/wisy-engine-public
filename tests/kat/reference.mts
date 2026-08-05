// An INDEPENDENT reference implementation of the protocol-5 label framing, and the only thing in this
// repository that can prove the engine's bytes are reproducible.
//
// ⚠⚠ WHY THIS FILE EXISTS. `protocol5.json` pins derivations whose bytes moved when a label became a
// length-prefixed transcript. The frozen WEB client will never produce them, so those vectors were
// re-pinned from the engine — and a vector re-pinned from the thing it checks proves nothing on its
// own. The obvious answer, "wasm, node and uniffi all pass", is NOT one: all three call the same Rust
// core, so they test the binding layer and the ABI, never whether a second author reading the spec
// arrives at the same bytes.
//
// ⇒ THE RULES OF THIS FILE, and they are what make it evidence rather than decoration:
//   1. It imports NOTHING from the engine — no Rust, no WASM, no `@engine/*`. `node:crypto` only.
//   2. It writes its own framing, its own labels, and its own derivations, from the specification in
//      `wisy-protocol/src/{framing,info}.rs` — not from that code.
//   3. It compares against `protocol5.json` and exits non-zero on the first disagreement.
//
// ⓘ Deliberately dependency-free and un-abstracted: every helper is short enough to check by eye,
// because a reader auditing this file is auditing the claim.
//
// Run (Node >= 22, no npm install):
//   node --experimental-strip-types tests/kat/reference.mts

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { webcrypto } from 'node:crypto';

const subtle = webcrypto.subtle;

// --- byte helpers -------------------------------------------------------------------------------

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const fromHex = (h: string): Uint8Array =>
  new Uint8Array((h.match(/../g) ?? []).map((b) => parseInt(b, 16)));
const toHex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const b64url = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

// --- the framing, written from the spec ----------------------------------------------------------
//
//   a byte field  -> u32 little-endian length ‖ raw bytes
//   text          -> its UTF-8 bytes as a byte field
//   a u64         -> 8 bytes little-endian
//   an optional   -> one tag byte (0 = absent, 1 = present) then the value if present

function field(bytes: Uint8Array): Uint8Array {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, bytes.length, true);
  return concat(len, bytes);
}
const text = (s: string): Uint8Array => field(utf8(s));

function u64(n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), true);
  return out;
}

// --- the labels, written from the registry --------------------------------------------------------
//
// A label with no inputs is its head verbatim; a label with inputs is `text(head)` then one framed
// field per segment.

const fixed = (head: string): Uint8Array => utf8(head);
const parameterised = (head: string, ...segs: Uint8Array[]): Uint8Array => concat(text(head), ...segs);

// ⚡ A channel is TWO framed fields wherever a label names one (D10) — the founding DID then the rkey.
// Written out at each label rather than through a shared helper: a helper here would be one place for
// this file and the engine to be wrong together.
const channelTagInfo = (foundedBy: string, channelId: string) =>
  parameterised('shadowcaster|v1|channel-tag', text(foundedBy), text(channelId));
const channelRefInfo = (foundedBy: string, channelId: string) =>
  parameterised('shadowcaster|v1|channel-ref', text(foundedBy), text(channelId));
const inviteeRefInfo = (foundedBy: string, channelId: string) =>
  parameterised('shadowcaster|v1|invitee-ref', text(foundedBy), text(channelId));
const msgChainInfo = (epochId: string, senderDid: string, deviceId: string) =>
  parameterised('shadowcaster|v2|msgchain', text(epochId), text(senderDid), text(deviceId));
const msgKeyInfo = () => fixed('shadowcaster|v2|msgkey');
const msgNextInfo = () => fixed('shadowcaster|v2|msgnext');

// The v2 ratchet AAD is not a label: it is bound by AES-GCM, not read as fields by a KDF.
const ratchetAad = (epochId: string, senderDid: string, deviceId: string, pos: number) =>
  utf8(`sc|v2|${epochId}|${senderDid}|${deviceId}|${pos}`);

// The member-set snapshot is not a label either — it is a signing transcript, hashed rather than fed to
// a KDF — but it is built with the same encoder: the domain, the count, then a did and a role per entry.
const memberSetTranscript = (entries: { did: string; role: string }[]): Uint8Array =>
  concat(
    text('wisy|v5|member-set'),
    u64(entries.length),
    ...entries.flatMap((e) => [text(e.did), text(e.role)]),
  );

// --- the primitives -------------------------------------------------------------------------------

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, bytes: number) {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, bytes * 8);
  return new Uint8Array(bits);
}

async function aesGcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array) {
  const k = await subtle.importKey('raw', key, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, k, pt);
  return new Uint8Array(ct);
}

const EMPTY = new Uint8Array(0);

// --- the derivations under test --------------------------------------------------------------------

const deriveChannelTag = async (epochKey: Uint8Array, foundedBy: string, channelId: string) =>
  b64url(await hkdf(epochKey, EMPTY, channelTagInfo(foundedBy, channelId), 16));

// ⓘ ikm and salt are as they always were — the channel id and the invitee's DID. What D10 added is the
// pair in the info, which is why these two could leave the frozen client's file rather than stay pinned
// to bytes nothing can regenerate.
const deriveChannelRef = async (foundedBy: string, channelId: string) =>
  b64url(await hkdf(utf8(channelId), EMPTY, channelRefInfo(foundedBy, channelId), 16));

const deriveInviteeRef = async (foundedBy: string, channelId: string, inviteeDid: string) =>
  b64url(await hkdf(utf8(inviteeDid), utf8(channelId), inviteeRefInfo(foundedBy, channelId), 16));

const deriveChainRoot = (rawEpochKey: Uint8Array, epochId: string, senderDid: string, deviceId: string) =>
  hkdf(rawEpochKey, EMPTY, msgChainInfo(epochId, senderDid, deviceId), 32);

const advanceChainKey = (chainKey: Uint8Array) => hkdf(chainKey, EMPTY, msgNextInfo(), 32);
const messageKeyFromChain = (chainKey: Uint8Array) => hkdf(chainKey, EMPTY, msgKeyInfo(), 32);

// ⓘ Sorted here, because this is the minter's side. A verifier hashes what arrived, so an unsorted list
// is refused rather than repaired — a distinction this file can only honour by not hiding it in a helper.
async function memberSetHash(members: { did: string; role: string }[]) {
  const sorted = [...members].sort((a, b) => (a.did < b.did ? -1 : a.did > b.did ? 1 : 0));
  return b64(new Uint8Array(await subtle.digest('SHA-256', memberSetTranscript(sorted))));
}

// --- the comparison ---------------------------------------------------------------------------------

type Chan = { foundedBy: string; channelId: string };
type ChannelRefVec = Chan & { ref: string };
type InviteeRefVec = Chan & { inviteeDid: string; ref: string };
type ChannelTagVec = Chan & { epochKeyHex: string; tag: string };
type MemberEntryVec = { did: string; role: string };
type MemberSetVec = { members: MemberEntryVec[]; entries: MemberEntryVec[]; hash: string };
type RatchetChainVec = {
  rawEpochKeyHex: string; epochId: string; senderDid: string; deviceId: string; chainKeysHex: string[];
};
type RatchetSealVec = RatchetChainVec & {
  pos: number; nonceHex: string; plaintextHex: string; ciphertextHex: string;
};

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, 'protocol5.json'), 'utf8')) as {
  channelRef: ChannelRefVec[]; inviteeRef: InviteeRefVec[];
  channelTag: ChannelTagVec[]; memberSet: MemberSetVec;
  ratchetChain: RatchetChainVec[]; ratchetSeal: RatchetSealVec[];
};

let checked = 0;
const failures: string[] = [];

function expect(what: string, got: string, want: string) {
  checked++;
  if (got !== want) failures.push(`${what}\n    engine:    ${want}\n    reference: ${got}`);
}

for (const c of vectors.channelRef) {
  expect(`channelRef ${c.foundedBy}/${JSON.stringify(c.channelId)}`,
    await deriveChannelRef(c.foundedBy, c.channelId), c.ref);
}

for (const c of vectors.inviteeRef) {
  expect(`inviteeRef ${c.foundedBy}/${JSON.stringify(c.channelId)}/${c.inviteeDid}`,
    await deriveInviteeRef(c.foundedBy, c.channelId, c.inviteeDid), c.ref);
}

for (const c of vectors.channelTag) {
  expect(`channelTag ${c.foundedBy}/${JSON.stringify(c.channelId)}`,
    await deriveChannelTag(fromHex(c.epochKeyHex), c.foundedBy, c.channelId), c.tag);
}

expect('memberSet hash', await memberSetHash(vectors.memberSet.members), vectors.memberSet.hash);
expect('memberSet canonical order',
  [...vectors.memberSet.members].sort((a, b) => (a.did < b.did ? -1 : a.did > b.did ? 1 : 0))
    .map((e) => `${e.did}/${e.role}`).join(','),
  vectors.memberSet.entries.map((e) => `${e.did}/${e.role}`).join(','));

for (const c of vectors.ratchetChain) {
  let chain = await deriveChainRoot(fromHex(c.rawEpochKeyHex), c.epochId, c.senderDid, c.deviceId);
  for (let i = 0; i < c.chainKeysHex.length; i++) {
    expect(`chainKey[${i}] for ${c.epochId}`, toHex(chain), c.chainKeysHex[i]!);
    chain = await advanceChainKey(chain);
  }
}

for (const c of vectors.ratchetSeal) {
  let chain = await deriveChainRoot(fromHex(c.rawEpochKeyHex), c.epochId, c.senderDid, c.deviceId);
  for (let i = 0; i < c.pos; i++) chain = await advanceChainKey(chain);
  const key = await messageKeyFromChain(chain);
  const aad = ratchetAad(c.epochId, c.senderDid, c.deviceId, c.pos);
  const ct = await aesGcmSeal(key, fromHex(c.nonceHex), aad, fromHex(c.plaintextHex));
  expect(`seal ${c.epochId} pos ${c.pos}`, toHex(ct), c.ciphertextHex);
}

if (!checked) {
  console.error('reference oracle: nothing was checked — protocol5.json is empty or misnamed');
  process.exit(1);
}
if (failures.length) {
  console.error(`reference oracle: ${failures.length} of ${checked} disagree\n`);
  for (const f of failures) console.error(`  ${f}\n`);
  process.exit(1);
}
console.log(`reference oracle: ${checked} values reproduced independently`);
