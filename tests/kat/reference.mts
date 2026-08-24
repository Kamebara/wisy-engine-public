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
import { createECDH, createPrivateKey, createPublicKey, sign, webcrypto } from 'node:crypto';

const subtle = webcrypto.subtle;

// --- byte helpers -------------------------------------------------------------------------------

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const fromHex = (h: string): Uint8Array =>
  new Uint8Array((h.match(/../g) ?? []).map((b) => parseInt(b, 16)));
const toHex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const b64url = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const fromB64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64'));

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

// ⚠ Absent is a tag byte and never an empty field: an absent parent and a parent whose address is the
// empty string must not produce one transcript.
const optText = (s: string | null): Uint8Array =>
  s === null ? new Uint8Array([0]) : concat(new Uint8Array([1]), text(s));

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
  parameterised('wisy|v5|channel-tag', text(foundedBy), text(channelId));
const channelRefInfo = (foundedBy: string, channelId: string) =>
  parameterised('wisy|v5|channel-ref', text(foundedBy), text(channelId));
const inviteeRefInfo = (foundedBy: string, channelId: string) =>
  parameterised('wisy|v5|invitee-ref', text(foundedBy), text(channelId));
const msgChainInfo = (branchId: string, senderDid: string, keyId: string) =>
  parameterised('wisy|v5|msg-chain', text(branchId), text(senderDid), text(keyId));
const msgKeyInfo = () => fixed('wisy|v5|msg-key');
const msgNextInfo = () => fixed('wisy|v5|msg-next');
// ⚡⚡ The code that opens one epoch's door, keyed on that epoch's own root. Bound to the commitment
// and the minter, which is what makes a rival branch's code unreadable rather than merely unshown.
const gateCodeInfo = (epochKeyCommitment: string, createdBy: string) =>
  parameterised('wisy|v5|gate-code', text(epochKeyCommitment), text(createdBy));
const channelNameKeyInfo = () => fixed('wisy|v5|channel-name');
const selfIndexKeyInfo = () => fixed('wisy|v5|self-index');
const identitySigningSeedInfo = () => fixed('wisy|v5|identity-signing-seed');
const deviceSigningSeedInfo = () => fixed('wisy|v5|device-signing-seed');
const identityEcdhScalarInfo = (counter: number) =>
  parameterised('wisy|v5|identity-ecdh-scalar', u64(counter));

// The identity fingerprint source. Not a label — a transcript that is hashed — but the same encoder,
// and the value a Shadow Seal is compared on. ⚡ The public keys go in RAW, and the schema version is
// bound, so a later identity version reusing these keys cannot reproduce this fingerprint.
const identityFpTranscript = (did: string, ecdhPublic: Uint8Array, signingPublic: Uint8Array) =>
  concat(
    text('wisy|v5|identity-fingerprint'),
    text(did),
    text('wisy-identity-v2'),
    u64(2),
    field(ecdhPublic),
    field(signingPublic),
  );

// The ratchet AAD is not a label — it is bound by AES-GCM rather than read as fields by a KDF — but it
// is written with the same encoder, and since protocol 5 it is framed like everything else.
const ratchetAad = (branchId: string, senderDid: string, keyId: string, pos: number) =>
  concat(text('wisy|v5|msg-aad'), text(branchId), text(senderDid), text(keyId), u64(pos));

// A quoted fragment: its own key off the historical epoch root, and an AAD naming the parent it is
// quoted from. ⚡ The salt is what makes the key one-off — several people may quote one message, so a
// key that was a function of the coordinate alone would be one AES-GCM key under many nonces.
const quoteKeyInfo = (branchId: string, salt: string) =>
  parameterised('wisy|v5|quote-key', text(branchId), text(salt));
const quoteAad = (
  protocolVersion: number,
  parent: { branchTag: string; senderDid: string; senderKeyId: string; pos: number },
  authorDid: string,
  authorKeyId: string,
  salt: string,
) =>
  concat(
    text('wisy|v5|quote-aad'),
    u64(protocolVersion),
    text(parent.branchTag),
    text(parent.senderDid),
    text(parent.senderKeyId),
    u64(parent.pos),
    text(authorDid),
    text(authorKeyId),
    text(salt),
  );

// The bytes a sending device's Ed25519 key signs. ⚡ Not the AAD under another head: the AAD binds the
// branch the message KEY was derived from and this binds the branch the WIRE claims, so the two cover
// different values on purpose. Written out here field by field, because the field order is the only
// thing a second author can disagree about.
const messageSignatureTranscript = (
  protocolVersion: number,
  branchTag: string,
  senderDid: string,
  senderKeyId: string,
  pos: number,
  iv: Uint8Array,
  ciphertext: Uint8Array,
) =>
  concat(
    text('wisy|v5|msg-sig'),
    u64(protocolVersion),
    text(branchTag),
    text(senderDid),
    text(senderKeyId),
    u64(pos),
    field(iv),
    field(ciphertext),
  );

// The door's two documents, and the epoch's commitment to them.
//
// ⚡⚡ A capability says WHO MAY ENTER and a redemption says I AM ENTERING HERE, under two different
// heads — one head would let a document signed as permission be spent as an entry. Written out field by
// field, because the field order is the only thing a second author can disagree about.
type CapabilityFields = {
  v: number; foundedBy: string; channelId: string; joinerDid: string; mode: string;
  issuer: string; issuerSigningFp: string;
  rulesVersion: number; notBefore: number; notAfter: number;
};
type RedemptionFields = {
  v: number; foundedBy: string; channelId: string; joinerDid: string; capabilityId: string;
  previousBranchId: string; epochNumber: number; nextMemberSetHash: string;
};

const admitCapTranscript = (c: CapabilityFields): Uint8Array =>
  concat(
    text('wisy|v5|admit-cap'),
    u64(c.v), text(c.foundedBy), text(c.channelId), text(c.joinerDid),
    text(c.mode), text(c.issuer), text(c.issuerSigningFp),
    u64(c.rulesVersion), u64(c.notBefore), u64(c.notAfter),
  );

const admitRedeemTranscript = (r: RedemptionFields): Uint8Array =>
  concat(
    text('wisy|v5|admit-redeem'),
    u64(r.v), text(r.foundedBy), text(r.channelId), text(r.joinerDid),
    text(r.capabilityId), text(r.previousBranchId), u64(r.epochNumber), text(r.nextMemberSetHash),
  );

// ⚡⚡ EACH EXHIBIT AS THE EXACT BYTES ITS OWN SIGNATURE COVERS, and the signatures are inside the
// digest. Re-listing a capability's fields here would be a second place these two implementations can
// disagree about what the document IS — and the one place they must not, since then the digest and the
// signature would be talking about different records while both verifying.
//
// ⓘ Sorted by joiner DID, which is unique across a bundle by rule, so the order the exhibits ARRIVE in
// cannot change the answer. The vectors hand them over reversed for exactly that reason.
type Exhibit = { c: CapabilityFields; cSig: Uint8Array; r: RedemptionFields; rSig: Uint8Array };

async function admissionsDigest(exhibits: Exhibit[]): Promise<string> {
  const sorted = [...exhibits].sort((a, b) =>
    a.c.joinerDid < b.c.joinerDid ? -1 : a.c.joinerDid > b.c.joinerDid ? 1 : 0);
  return b64(await sha256(concat(
    text('wisy|v5|admissions'),
    u64(sorted.length),
    ...sorted.flatMap((e) => [
      field(admitCapTranscript(e.c)), field(e.cSig),
      field(admitRedeemTranscript(e.r)), field(e.rSig),
    ]),
  )));
}

// The epoch bundle's own signed header. ⓘ The policy goes in INLINE rather than as a digest: six small
// fixed fields, so a digest would be an indirection with nothing behind it. ⚠ The gate is written as two
// separate optionals, which is why a channel with no gate and a channel whose gate has an empty verify
// key are different bytes.
type PolicyFields = {
  rulesVersion: number; join: string;
  gate: { kind: string; verifyKey: string; secrets?: GateSecretFields | null } | null;
  mayMint: string; mayAdmit: string; mayChangePolicy: string;
  excluded?: string[];
};
type GateSecretFields = {
  sealedSeed: { salt: string; iv: string; ciphertext: string };
  code: { iv: string; ciphertext: string };
  notAfter: number;
};
type HeaderFields = {
  protocolVersion: number; channelId: string; epochId: string; epochNumber: number;
  previousEpochId: string | null; createdBy: string; createdAt: number;
  memberSetHash: string; previousMemberSetHash: string | null; previousBranchId: string | null;
  epochKeyCommitment: string; policy: PolicyFields;
  deviceWrapsDigest: string; deviceClaimsDigest: string; admissionsDigest: string;
};

const epochBundleTranscript = (h: HeaderFields): Uint8Array =>
  concat(
    text('wisy|v5|epoch-bundle'),
    u64(h.protocolVersion), text(h.channelId), text(h.epochId), u64(h.epochNumber),
    optText(h.previousEpochId), text(h.createdBy), u64(h.createdAt),
    text(h.memberSetHash), optText(h.previousMemberSetHash), optText(h.previousBranchId),
    text(h.epochKeyCommitment),
    u64(h.policy.rulesVersion), text(h.policy.join),
    optText(h.policy.gate ? h.policy.gate.kind : null),
    optText(h.policy.gate ? h.policy.gate.verifyKey : null),
    text(h.policy.mayMint), text(h.policy.mayAdmit), text(h.policy.mayChangePolicy),
    policyTail(h.policy, h.protocolVersion),
    text(h.deviceWrapsDigest), text(h.deviceClaimsDigest), text(h.admissionsDigest),
  );

// ⚡⚡ The two VERSION-GATED tails, and they are the whole compatibility story of this transcript.
// ⛔⛔ **They are gated by DIFFERENT versions, and that is the point rather than an inconsistency.**
//
//   rulesVersion    >= 2  the rotating gate's two envelopes and its derived window (D32.1j)
//   protocolVersion >= 6  the excluded set, written as a COUNT then its elements, so a list cannot
//                         be extended by whoever hosts the record (Q32/D3.1)
//
// The second was gated on `rulesVersion` 3 for exactly one commit, and it was wrong: a change to
// **which bytes a signature covers** has to be visible at the version an outside verifier reads
// *before* it tries to reproduce them. It was not, so the published 0.14.0-rc.6 read the outer
// version as one it supports and reported a valid record as `bad signature` — see
// `tests/cross-version`. ⇒ a transcript change is a protocol version, always.
function policyTail(p: PolicyFields, protocolVersion: number): Uint8Array {
  if (p.rulesVersion < 2) return new Uint8Array();
  const s = p.gate?.secrets ?? null;
  const gate = concat(
    optText(s ? s.sealedSeed.salt : null),
    optText(s ? s.sealedSeed.iv : null),
    optText(s ? s.sealedSeed.ciphertext : null),
    optText(s ? s.code.iv : null),
    optText(s ? s.code.ciphertext : null),
    u64(s ? s.notAfter : 0),
  );
  if (protocolVersion < 6) return gate;
  const excluded = p.excluded ?? [];
  return concat(gate, u64(excluded.length), ...excluded.map(text));
}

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

const sha256 = async (b: Uint8Array) => new Uint8Array(await subtle.digest('SHA-256', b));

// Crockford Base32, no padding: five-bit groups MSB first, final partial group zero-padded.
function base32Crockford(bytes: Uint8Array): string {
  const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  let out = '', bits = 0, value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 0x1f]; bits -= 5; }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 0x1f];
  return out;
}

// P-256 scalar -> uncompressed SEC1 point. `setPrivateKey` is also the range check: it throws on zero
// and on anything at or above the group order, which is exactly the rejection the sampler below needs.
function p256Point(scalar: Uint8Array): Uint8Array | null {
  try {
    const ec = createECDH('prime256v1');
    ec.setPrivateKey(Buffer.from(scalar));
    return new Uint8Array(ec.getPublicKey());
  } catch { return null; }
}

// Ed25519 seed -> public key, through a hand-built PKCS#8 wrapper. The 16-byte prefix is the fixed
// SEQUENCE/OID/OCTET-STRING header for an Ed25519 private key; the seed is the only variable part.
function ed25519Private(seed: Uint8Array) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed)]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

function ed25519Public(seed: Uint8Array): Uint8Array {
  const spki = createPublicKey(ed25519Private(seed)).export({ format: 'der', type: 'spki' });
  return new Uint8Array(spki.subarray(spki.length - 32));
}

// ⚡⚡ **A real signature, not another transcript.** Every vector before this one pinned *bytes to be
// signed* — which proves both implementations agree on what to hash and nothing at all about the
// signature scheme underneath it. This produces one with OpenSSL, through Node's own Ed25519, and the
// engine reproduces it with `ed25519-dalek`: two independent implementations of RFC 8032 over one
// message. ⓘ Deterministic by RFC 8032, which is why a signature can be a fixed vector at all.
const ed25519Sign = (seed: Uint8Array, message: Uint8Array): Uint8Array =>
  new Uint8Array(sign(null, Buffer.from(message), ed25519Private(seed)));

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

const deriveChainRoot = (rawEpochKey: Uint8Array, branchId: string, senderDid: string, keyId: string) =>
  hkdf(rawEpochKey, EMPTY, msgChainInfo(branchId, senderDid, keyId), 32);

const advanceChainKey = (chainKey: Uint8Array) => hkdf(chainKey, EMPTY, msgNextInfo(), 32);
const messageKeyFromChain = (chainKey: Uint8Array) => hkdf(chainKey, EMPTY, msgKeyInfo(), 32);

// The whole identity, from the DNA's identitySeed. ⚡ The rejection loop is written out rather than
// assumed away: a draw that is not a P-256 scalar is not repaired, it is re-derived under the next
// counter. Every vector here is answered at counter 0 — which is why the engine's own forced-rejection
// test, not this file, is what holds the loop up.
async function identityFromSeed(did: string, identitySeed: Uint8Array) {
  let ecdhPublic: Uint8Array | null = null;
  for (let counter = 0; counter < 64 && !ecdhPublic; counter++) {
    ecdhPublic = p256Point(await hkdf(identitySeed, EMPTY, identityEcdhScalarInfo(counter), 32));
  }
  if (!ecdhPublic) throw new Error('no valid P-256 scalar in 64 draws');
  const signingPublic = ed25519Public(await hkdf(identitySeed, EMPTY, identitySigningSeedInfo(), 32));
  const identityFp = b64(await sha256(identityFpTranscript(did, ecdhPublic, signingPublic)));
  return {
    ecdhPublic: toHex(ecdhPublic),
    signingPublic: toHex(signingPublic),
    ecdhFp: b64(await sha256(ecdhPublic)),
    signingFp: b64(await sha256(signingPublic)),
    identityFp,
    sealCode: (base32Crockford(fromB64(identityFp)).slice(0, 48).match(/.{1,4}/g) ?? []).join('-'),
    sealQr: `shadowseal:v2:${did}:${identityFp}`,
  };
}

// One channel display field, and one self-index value: the same composition — HKDF(ikm, no salt,
// fixed label) then AES-GCM with no AAD — under the two labels that name it. ⓘ These two replaced
// ciphertexts pinned from the frozen client, whose labels protocol 5 renamed.
async function sealedField(purpose: string, ikm: Uint8Array, nonce: Uint8Array, plaintext: string) {
  const info = purpose === 'channel-name' ? channelNameKeyInfo() : selfIndexKeyInfo();
  const key = await hkdf(ikm, EMPTY, info, 32);
  return toHex(await aesGcmSeal(key, nonce, EMPTY, utf8(plaintext)));
}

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
type SealedFieldVec = {
  purpose: string; ikmHex: string; nonceHex: string; plaintext: string; ciphertextHex: string;
};
type IdentityVec = {
  did: string; identitySeedHex: string;
  ecdhPublicHex: string; signingPublicHex: string;
  ecdhFp: string; signingFp: string; identityFp: string; sealCode: string; sealQr: string;
};
type MemberSetVec = { members: MemberEntryVec[]; entries: MemberEntryVec[]; hash: string };
type RatchetChainVec = {
  rawEpochKeyHex: string; branchId: string; senderDid: string; keyId: string; chainKeysHex: string[];
};
type RatchetSealVec = RatchetChainVec & {
  pos: number; nonceHex: string; plaintextHex: string; ciphertextHex: string;
};
type QuoteSealVec = {
  rawEpochKeyHex: string; branchId: string; salt: string; protocolVersion: number;
  parent: { branchTag: string; senderDid: string; senderKeyId: string; pos: number };
  authorDid: string; authorKeyId: string;
  nonceHex: string; plaintextHex: string; quoteKeyHex: string; ciphertextHex: string;
};
type MessageSignatureVec = {
  protocolVersion: number; branchTag: string; senderDid: string; senderKeyId: string;
  pos: number; ivHex: string; ciphertextHex: string; transcriptHex: string;
};
type DeviceSignatureVec = MessageSignatureVec & {
  deviceSeedHex: string; signingPublicHex: string; signatureHex: string;
};
type CapabilityVec = {
  note: string; issuerSeedHex: string; issuerPublicHex: string; capability: CapabilityFields;
  transcriptHex: string; capabilityId: string; signatureHex: string;
};
type RedemptionVec = {
  note: string; joinerSeedHex: string; joinerPublicHex: string; redemption: RedemptionFields;
  transcriptHex: string; signatureHex: string;
};
type AdmissionsDigestVec = { note: string; exhibits: number[]; digest: string };
type EpochBundleVec = {
  note: string; minterSeedHex: string; minterPublicHex: string; header: HeaderFields;
  transcriptHex: string; branchId: string; signatureHex: string;
};

const here = dirname(fileURLToPath(import.meta.url));
interface SpacePolicyVec {
  version: number; updatedAt: string; signerDid: string; signingSeedHex: string;
  managers: { did: string; signingSeedHex: string }[];
  transcriptHex: string; signatureHex: string; id: string;
}

const vectors = JSON.parse(readFileSync(join(here, 'protocol5.json'), 'utf8')) as {
  channelRef: ChannelRefVec[]; inviteeRef: InviteeRefVec[];
  channelTag: ChannelTagVec[]; memberSet: MemberSetVec;
  ratchetChain: RatchetChainVec[]; ratchetSeal: RatchetSealVec[];
  quoteSeal: QuoteSealVec[];
  identity: IdentityVec[];
  spaceGenesis: {
    version: number; founderDid: string; createdAt: string; nonceHex: string;
    signingSeedHex: string; transcriptHex: string; signatureHex: string; spaceId: string;
  }[];
  spaceChain: {
    spaceId: string;
    profile: {
      version: number; seq: number; updatedAt: string; name: string;
      description: string | null; logo: string | null; signerDid: string;
      signingSeedHex: string; transcriptHex: string; signatureHex: string; idHex: string;
    };
    policyRoot: SpacePolicyVec;
    policyChild: SpacePolicyVec & { prev: string };
  };
  messageSignature: MessageSignatureVec[];
  deviceSignature: DeviceSignatureVec[];
  admissionCapability: CapabilityVec[];
  admissionRedemption: RedemptionVec[];
  admissionsDigest: AdmissionsDigestVec[];
  epochBundle: EpochBundleVec[];
  sealedField: SealedFieldVec[];
  gateCode: {
    epochKeyHex: string; epochKeyCommitment: string; createdBy: string;
    nonceHex: string; code: string; ciphertextHex: string;
  }[];
  forkEvidence: {
    foundedBy: string; channelId: string; height: number; parent: string | null;
    target: string; authorityVersion?: number; withdrawalHex: string; voteHex: string;
  }[];
  derivedIds: {
    note: string; kind: 'branch' | 'identityRecord'; transcriptHex: string; id: string;
  }[];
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
  let chain = await deriveChainRoot(fromHex(c.rawEpochKeyHex), c.branchId, c.senderDid, c.keyId);
  for (let i = 0; i < c.chainKeysHex.length; i++) {
    expect(`chainKey[${i}] for ${c.branchId}`, toHex(chain), c.chainKeysHex[i]!);
    chain = await advanceChainKey(chain);
  }
}

for (const c of vectors.identity) {
  const id = await identityFromSeed(c.did, fromHex(c.identitySeedHex));
  expect(`identity ecdhPublic ${c.did}`, id.ecdhPublic, c.ecdhPublicHex);
  expect(`identity signingPublic ${c.did}`, id.signingPublic, c.signingPublicHex);
  expect(`identity ecdhFp ${c.did}`, id.ecdhFp, c.ecdhFp);
  expect(`identity signingFp ${c.did}`, id.signingFp, c.signingFp);
  expect(`identity identityFp ${c.did}`, id.identityFp, c.identityFp);
  expect(`shadow seal code ${c.did}`, id.sealCode, c.sealCode);
  expect(`shadow seal qr ${c.did}`, id.sealQr, c.sealQr);
}

for (const c of vectors.sealedField) {
  expect(`sealedField ${c.purpose}`,
    await sealedField(c.purpose, fromHex(c.ikmHex), fromHex(c.nonceHex), c.plaintext),
    c.ciphertextHex);
}

// ⚡ Sealed here and opened by the Rust suite: the two implementations meet in opposite directions
// over the same bytes, which is what a second author is for.
for (const c of vectors.gateCode) {
  const key = await hkdf(fromHex(c.epochKeyHex), EMPTY,
    gateCodeInfo(c.epochKeyCommitment, c.createdBy), 32);
  expect(`gateCode ${c.createdBy}`,
    toHex(await aesGcmSeal(key, fromHex(c.nonceHex), EMPTY, utf8(c.code))),
    c.ciphertextHex);
}

for (const c of vectors.messageSignature) {
  expect(`messageSignature ${c.branchTag} pos ${c.pos}`,
    toHex(messageSignatureTranscript(
      c.protocolVersion, c.branchTag, c.senderDid, c.senderKeyId, c.pos,
      fromHex(c.ivHex), fromHex(c.ciphertextHex))),
    c.transcriptHex);
}

// ⚡⚡ The whole chain in one vector: a stored device seed becomes a signing key, that key's public half
// is what a package publishes and a key id hashes, and the signature over the message transcript is
// produced here by OpenSSL and by `ed25519-dalek` in the engine. Every step before this pinned bytes to
// be signed; this is the first that pins a **signature**.
for (const c of vectors.deviceSignature) {
  const seed = await hkdf(fromHex(c.deviceSeedHex), EMPTY, deviceSigningSeedInfo(), 32);
  expect(`deviceSignature signingPublic ${c.senderKeyId}`,
    toHex(ed25519Public(seed)), c.signingPublicHex);
  const transcript = messageSignatureTranscript(
    c.protocolVersion, c.branchTag, c.senderDid, c.senderKeyId, c.pos,
    fromHex(c.ivHex), fromHex(c.ciphertextHex));
  expect(`deviceSignature transcript ${c.senderKeyId}`, toHex(transcript), c.transcriptHex);
  expect(`deviceSignature signature ${c.senderKeyId}`,
    toHex(ed25519Sign(seed, transcript)), c.signatureHex);
}

// --- the door, end to end ---------------------------------------------------------------------------
//
// ⚡⚡ **Four claims, and each one is a place a second implementation could quietly differ.** What a
// capability's signature covers; what a redemption's does; what an epoch's header commits to about both,
// including the signatures themselves; and the whole bundle transcript with that commitment in it. ⓘ The
// cross-links are asserted rather than assumed: the gate capability's issuer IS the gate key, each
// redemption spends the capability beside it, and the bundle's digest IS the two exhibits' digest — so
// the fixture cannot drift into being internally false while every individual vector still matches.
const exhibits: Exhibit[] = [];

for (const [i, c] of vectors.admissionCapability.entries()) {
  const seed = fromHex(c.issuerSeedHex);
  const transcript = admitCapTranscript(c.capability);
  expect(`capability[${i}] issuer public`, toHex(ed25519Public(seed)), c.issuerPublicHex);
  expect(`capability[${i}] transcript`, toHex(transcript), c.transcriptHex);
  // ⚡ Derived from the bytes the issuer signed and from nothing else — a name a caller can choose is
  // not a name (D64). ⓘ Same construction as `branchId` and `identityRecordId`: the transcript as ONE
  // length-prefixed field under its own head.
  expect(`capability[${i}] id`,
    b64(await sha256(concat(text('wisy|v5|capability-id'), field(transcript)))), c.capabilityId);
  expect(`capability[${i}] signature`, toHex(ed25519Sign(seed, transcript)), c.signatureHex);

  const r = vectors.admissionRedemption[i]!;
  const rSeed = fromHex(r.joinerSeedHex);
  const rTranscript = admitRedeemTranscript(r.redemption);
  expect(`redemption[${i}] joiner public`, toHex(ed25519Public(rSeed)), r.joinerPublicHex);
  expect(`redemption[${i}] transcript`, toHex(rTranscript), r.transcriptHex);
  expect(`redemption[${i}] signature`, toHex(ed25519Sign(rSeed, rTranscript)), r.signatureHex);
  // The fixture's own coherence: this redemption spends this capability, and nothing else.
  expect(`redemption[${i}] spends capability[${i}]`, c.capabilityId, r.redemption.capabilityId);

  exhibits.push({
    c: c.capability, cSig: ed25519Sign(seed, transcript),
    r: r.redemption, rSig: ed25519Sign(rSeed, rTranscript),
  });
}

// ⓘ A gate publishes no identity record, so its issuer is the verify key itself.
expect('the gate capability names the gate key',
  b64(ed25519Public(fromHex(vectors.admissionCapability[1]!.issuerSeedHex))),
  vectors.admissionCapability[1]!.capability.issuer);

for (const d of vectors.admissionsDigest) {
  const chosen = d.exhibits.map((i) => exhibits[i]!);
  expect(`admissionsDigest [${d.exhibits.join(',')}]`, await admissionsDigest(chosen), d.digest);
  // ⚡⚡ **The same set in the other order is the same digest**, which is what makes the sort a rule
  // rather than a habit of whoever built the list.
  expect(`admissionsDigest [${d.exhibits.join(',')}] reversed`,
    await admissionsDigest([...chosen].reverse()), d.digest);
}

for (const [i, b] of vectors.epochBundle.entries()) {
  const seed = fromHex(b.minterSeedHex);
  const transcript = epochBundleTranscript(b.header);
  expect(`epochBundle[${i}] minter public`, toHex(ed25519Public(seed)), b.minterPublicHex);
  expect(`epochBundle[${i}] transcript`, toHex(transcript), b.transcriptHex);
  expect(`epochBundle[${i}] branchId`,
    b64(await sha256(concat(text('wisy|v5|branch-id'), field(transcript)))), b.branchId);
  expect(`epochBundle[${i}] signature`, toHex(ed25519Sign(seed, transcript)), b.signatureHex);
}

// ⓘ The height-2 bundle commits to the two exhibits, and the genesis-shaped one to the EMPTY list —
// which is a digest and not an omission, so a stripped list cannot read as an honest rotation.
expect('the bundle commits to the exhibits it carries',
  await admissionsDigest(exhibits), vectors.epochBundle[0]!.header.admissionsDigest);
expect('a bundle admitting nobody commits to the empty list',
  await admissionsDigest([]), vectors.epochBundle[1]!.header.admissionsDigest);
expect('the gate the policy names is the gate the capability was issued by',
  vectors.epochBundle[0]!.header.policy.gate!.verifyKey,
  vectors.admissionCapability[1]!.capability.issuer);

// --- the transcript heads, against the catalog ------------------------------------------------------
//
// ⚠⚠ A transcript row's catalog bytes are `transcript(head)` — the head as a length-prefixed FIELD, not
// its raw UTF-8. Pinning the bare string would pin the name and not the framing, so an implementation
// writing the domain as a plain prefix would match the catalog and disagree with every signature. The
// heads below are written from the registry, and the framing from the spec, so this disagrees with the
// engine if either moves.
const TRANSCRIPT_HEADS: Record<string, string> = {
  'epoch-bundle': 'wisy|v5|epoch-bundle',
  'device-wraps': 'wisy|v5|device-wraps',
  'device-claims': 'wisy|v5|device-claims',
  'fork-withdrawal': 'wisy|v5|fork-withdrawal',
  'fork-vote': 'wisy|v5|fork-vote',
  'member-set': 'wisy|v5|member-set',
  identity: 'wisy|v5|identity',
  'identity-rotation': 'wisy|v5|identity-rotation',
  'identity-fingerprint': 'wisy|v5|identity-fingerprint',
  'device-key': 'wisy|v5|device-key',
  'device-renewal': 'wisy|v5|device-renewal',
  'device-key-id': 'wisy|v5|device-key-id',
  'enrollment-claim': 'wisy|v5|enrollment-claim',
  'branch-id': 'wisy|v5|branch-id',
  'identity-record-id': 'wisy|v5|identity-record-id',
  'admit-cap': 'wisy|v5|admit-cap',
  admissions: 'wisy|v5|admissions',
  'capability-id': 'wisy|v5|capability-id',
  'admit-redeem': 'wisy|v5|admit-redeem',
  'epoch-ref-body': 'wisy|v5|epoch-ref-body',
  'archive-entry': 'wisy|v5|archive-entry',
  'archive-body': 'wisy|v5|archive-body',
  'msg-aad': 'wisy|v5|msg-aad',
  'msg-sig': 'wisy|v5|msg-sig',
  'quote-aad': 'wisy|v5|quote-aad',
  'quote-sig': 'wisy|v5|quote-sig',
  'space-genesis': 'wisy|v5|space-genesis',
  'space-id': 'wisy|v5|space-id',
  'space-profile': 'wisy|v5|space-profile',
  'space-profile-id': 'wisy|v5|space-profile-id',
  'space-policy': 'wisy|v5|space-policy',
  'space-policy-id': 'wisy|v5|space-policy-id',
  'space-founder': 'wisy|v5|space-founder',
  'space-founder-accept': 'wisy|v5|space-founder-accept',
  'space-founder-id': 'wisy|v5|space-founder-id',
  // ⚡⚡ Introduced at protocol 6 and still spelled `v5`, because that token is the NAMESPACE and not a
  // version stamp — the Q32.4 finding applied rather than contradicted. A domain separates a purpose;
  // the version fact lives in `introducedIn`, which is checked below.
  'authz-claim': 'wisy|v5|authz-claim',
  'authz-claim-id': 'wisy|v5|authz-claim-id',
  'authz-grant': 'wisy|v5|authz-grant',
  'authz-grant-id': 'wisy|v5|authz-grant-id',
  'authz-revoke': 'wisy|v5|authz-revoke',
  'authz-policy': 'wisy|v5|authz-policy',
  'authz-policy-id': 'wisy|v5|authz-policy-id',
  'authz-head': 'wisy|v5|authz-head',
  'authz-head-id': 'wisy|v5|authz-head-id',
  'authz-live-set': 'wisy|v5|authz-live-set',
  'authz-succession': 'wisy|v5|authz-succession',
  'authz-succession-accept': 'wisy|v5|authz-succession-accept',
  // ⛔⛔ The sealed-envelope family. `social-envelope` is the **private header** AES-GCM authenticates
  // and now also encrypts, and `social-routing` is the short public transcript beside it; getting
  // either framing wrong on one implementation is not a compatibility bug — it is a ciphertext that
  // opens under metadata the other side never agreed to.
  'social-envelope': 'wisy|v5|social-envelope',
  // ⚡⚡ Q40: three fields in the clear and nothing else. A fifth implementation that put a coordinate
  // here would be publishing what this whole layer exists to seal.
  'social-routing': 'wisy|v5|social-routing',
  // ⛔⛔ The per-envelope, per-device delivery label, **keyed under the content key**. It was an
  // unkeyed hash of the locator, the private header and the device key id — two published inputs and
  // one guess, which makes a hash a *test*: propose a header, recompute, and a hit confirms every
  // coordinate at once. A fifth implementation that hashed instead of deriving would reopen it.
  'social-delivery': 'wisy|v5|social-delivery',
  'social-payload': 'wisy|v5|social-payload',
  'social-audience': 'wisy|v5|social-audience',
  // ⚡⚡ The name of one audience generation. Not a counter: an audience reading several claim
  // families re-keys when *any* of them moves, so the generation commits to all of them at once.
  'social-generation': 'wisy|v5|social-generation',
  // ⚡ An attachment's manifest — never published, because it holds the filename, the media type,
  // the exact length and the file key, and it travels inside the parent object's sealed payload.
  'social-attachment': 'wisy|v5|social-attachment',
  // ⚡⚡ The shape, kept apart from the manifest because a chunk has to reconstruct it and a chunk
  // cannot know a filename. Restating any of it stops every chunk of the attachment opening.
  'social-attachment-plan': 'wisy|v5|social-attachment-plan',
  // ⛔⛔ One chunk's authenticated data, and the index lives here and nowhere else. Reorder,
  // omission, duplication and a chunk of another file are one refusal because of this head. ⓘ The
  // chunk's nonce is not in it and cannot be — it is the nonce this associated data is for, it is
  // drawn per seal, and it travels beside its own ciphertext.
  'social-attachment-chunk': 'wisy|v5|social-attachment-chunk',
  // ⛔⛔ The file-key wrap's authenticated data, and it names the **drawn** wrap nonce. A fixed
  // nonce here was sound only while nobody restated the coordinates the wrapping key is derived
  // from — which is a caller's promise, not a property, so the nonce is drawn now.
  'social-attachment-key': 'wisy|v5|social-attachment-key',
};

const catalog = JSON.parse(readFileSync(join(here, 'catalog.json'), 'utf8')) as {
  name: string; feeds: string; introducedIn: number; retiredIn?: number; bytesHex: string;
}[];

// ⛔⛔ A retired row is one this file must NOT implement, and the check is what makes that a rule rather
// than an omission. `gate-wrap` derived the wrapping key for an epoch key addressed to a channel's gate
// — the v4 arrangement where passing a gate delivered the history — and D32.1a reversed it. The row
// stays so the name stays taken: deleting it would free the string for a later version to reuse for
// different bytes, which is the collision domain separation exists to prevent.
// ⓘ `social-payload` was retired in the version that introduced it and never derived a shipped byte:
// an unkeyed digest of a sealed object's plaintext, carried in the *public* metadata, which is a
// dictionary oracle for a relay holding a guessable body. The head stays pinned below because the
// string stays taken; nothing in this file or the engine derives under it.
// ⓘ `social-attachment-nonce` is the second of that kind, and it is the more instructive one: it was
// a *correct* derivation of a chunk nonce from the file key, the manifest and the index. What retired
// it is that its producer took all three as arguments, so "this triple seals one plaintext" was the
// caller's promise rather than the type's — and a re-sealed index was a two-time pad. Chunk nonces
// are drawn now. The head stays pinned; nothing derives under it.
const RETIRED = new Set(['gate-wrap', 'social-payload', 'social-attachment-nonce']);
for (const row of catalog) {
  const retired = row.retiredIn !== undefined;
  if (retired !== RETIRED.has(row.name)) {
    console.error(
      `reference oracle: the catalog says ${row.name} is ${retired ? '' : 'not '}retired and this ` +
      'file says the opposite — a retirement crossed without a second author',
    );
    process.exit(1);
  }
  if (retired && row.retiredIn! < row.introducedIn) {
    failures.push(`catalog row ${row.name} was retired before it existed`);
  }
}
const transcriptRows = catalog.filter((e) => e.feeds === 'transcript');
if (transcriptRows.length !== Object.keys(TRANSCRIPT_HEADS).length) {
  console.error(
    `reference oracle: the catalog has ${transcriptRows.length} transcript rows and this file knows ` +
    `${Object.keys(TRANSCRIPT_HEADS).length} — a row was added or removed without a second author`,
  );
  process.exit(1);
}
for (const row of transcriptRows) {
  const head = TRANSCRIPT_HEADS[row.name];
  if (head === undefined) {
    failures.push(`catalog transcript row ${row.name} is not in this file`);
    continue;
  }
  expect(`catalog transcript head ${row.name}`, toHex(text(head)), row.bytesHex);
}

// --- the account keyring's three labels, rendered from the spec rather than from the engine --------
//
// ⚡⚡ **These five are what a device is given instead of the account**, so a second author matters
// here more than almost anywhere: get `account-key-wrap` wrong on one implementation and a device
// enrolled by a browser cannot open its own index on a phone — silently, and only for the people who
// use both. ⓘ Rendered over the catalog's own fixed inputs: a text segment is its own name, a number
// is 1.
const ACCOUNT_LABELS: Record<string, Uint8Array[]> = {
  'account-key-wrap': [text('wisy|v5|account-key-wrap'), text('did'), text('keyId'), u64(1)],
  'account-key-owner': [text('wisy|v5|account-key-owner'), text('did'), u64(1)],
  'account-index': [text('wisy|v5|account-index'), u64(1)],
  'account-checkpoint': [text('wisy|v5|account-checkpoint'), u64(1)],
  'account-authority': [text('wisy|v5|account-authority'), u64(1)],
  // ⚡⚡ **Six segments, and their ORDER is the whole binding.** A second author writing the digest
  // before the locator, or the recipient before either, produces a wrapping key that differs on every
  // field and agrees on none — so a wrap made by a browser would silently fail to open on a phone, for
  // exactly the people who use both.
  //
  // ⛔⛔ **Four segments left on Q40 and their absence is load-bearing.** The object id, the revision,
  // the audience identity and the generation used to be here, and a recipient has to derive this
  // context *before* it holds the content key — so keeping them would have meant publishing them. The
  // locator and the envelope digest are computable from the published bytes and name nothing.
  // ⓘ Rendered over the catalog's own fixed inputs: a text segment is its own name, a number is 1.
  'social-wrap': [
    text('wisy|v5|social-wrap'),
    u64(1), // suite
    text('envelopeId'),
    text('envelopeDigest'),
    text('recipient'),
    text('identityRecordId'),
    text('keyId'),
  ],
  // ⚡ The one rule a file key ever travels by: derived from the parent object's **content key** and
  // named by this envelope, this attachment and this manifest. There is no second wrap to devices,
  // so an attachment has no recipient set of its own to get wrong.
  'social-attachment-wrap': [
    text('wisy|v5|social-attachment-wrap'),
    text('envelopeId'),
    text('attachmentId'),
    text('manifestId'),
  ],
  // ⛔⛔ **RETIRED in the version that introduced it, and reproduced anyway.** It derived a chunk
  // nonce from the file key, the manifest and the index — uniqueness the low-level producer's caller
  // had to supply and could not be made to, so a re-sealed index was a two-time pad. Nonces are drawn
  // now. ⓘ A fifth binding must still render this byte-for-byte: the head was published in the
  // catalog, so the name stays taken and a later version reusing it for other bytes is exactly the
  // collision domain separation exists to prevent.
  'social-attachment-nonce': [
    text('wisy|v5|social-attachment-nonce'),
    text('manifestId'),
    u64(1), // index
  ],
};
for (const [name, parts] of Object.entries(ACCOUNT_LABELS)) {
  const row = catalog.find((e) => e.name === name);
  if (!row) {
    failures.push(`catalog has no row ${name}`);
    continue;
  }
  expect(`catalog hkdf label ${name}`, toHex(concat(...parts)), row.bytesHex);
}

// --- what a contested height is argued with -------------------------------------------------------
//
// ⚠⚠ Two heads over the same coordinates, on purpose: a withdrawal and a vote say opposite things
// about the signer's own record, and one head would make either signature serve as the other.
//
// ⚡⚡ Since D63 a withdrawal is **targetless** — it renounces a slot and names nothing — so only the
// vote carries the record. The separation still rests on the head and not on the length: a shape is a
// fact about today's fields, and a head is a statement about meaning.
//
// ⚡⚡ **And the declared signing-authority rule, which costs nothing when there is none.** An
// artefact that declares nothing writes no flag and no number — not a `false` tag — so every vector
// written before the field existed reproduces byte for byte, and that reproduction is the whole
// compatibility claim. A declared rule appends one present-flag and the version as a u64.
const declaredAuthority = (v: number | null | undefined): Uint8Array[] =>
  v === null || v === undefined ? [] : [new Uint8Array([1]), u64(v)];

for (const c of vectors.forkEvidence) {
  const slot = [text(c.foundedBy), text(c.channelId), u64(c.height), optText(c.parent)];
  const rule = declaredAuthority(c.authorityVersion);
  expect(`fork withdrawal at ${c.height}/${c.parent}`,
    toHex(concat(text('wisy|v5|fork-withdrawal'), ...slot, ...rule)), c.withdrawalHex);
  expect(`fork vote at ${c.height}/${c.parent}`,
    toHex(concat(text('wisy|v5|fork-vote'), ...slot, text(c.target), ...rule)), c.voteHex);
}

// --- a record's own name, derived from what its author signed --------------------------------------
//
// ⚡⚡ **D64's construction, and it is one construction used three times.** `keyId`, `branchId` and
// `identityRecordId` are each a domain-separated hash of an already-canonical transcript written as a
// SINGLE length-prefixed field — not a second listing of the record's fields, which would be a second
// place two implementations can disagree.
//
// ⓘ Pinned over given transcript bytes rather than over a whole bundle fixture, because what a second
// author can get wrong here is exactly the framing: hashing the transcript raw, or re-listing the
// fields, or forgetting the head. Whether the engine builds the right transcript is what every other
// vector in this file is for.
for (const c of vectors.derivedIds) {
  const head = c.kind === 'branch' ? 'wisy|v5|branch-id' : 'wisy|v5|identity-record-id';
  const bytes = concat(text(head), field(fromHex(c.transcriptHex)));
  expect(`${c.kind} id over ${c.note}`, b64(await sha256(bytes)), c.id);
}

for (const c of vectors.ratchetSeal) {
  let chain = await deriveChainRoot(fromHex(c.rawEpochKeyHex), c.branchId, c.senderDid, c.keyId);
  for (let i = 0; i < c.pos; i++) chain = await advanceChainKey(chain);
  const key = await messageKeyFromChain(chain);
  const aad = ratchetAad(c.branchId, c.senderDid, c.keyId, c.pos);
  const ct = await aesGcmSeal(key, fromHex(c.nonceHex), aad, fromHex(c.plaintextHex));
  expect(`seal ${c.branchId} pos ${c.pos}`, toHex(ct), c.ciphertextHex);
}

// ⚡⚡ A quoted fragment, and the reason it has vectors of its own: it is the one ciphertext in the
// protocol deliberately sealed under an epoch the conversation has LEFT. A second author getting the
// key derivation or the AAD wrong here does not break a conversation — it breaks the one case where
// old members can read something new members cannot, which is the whole point of the shape.
for (const c of vectors.quoteSeal) {
  const key = await hkdf(
    fromHex(c.rawEpochKeyHex), new Uint8Array(), quoteKeyInfo(c.branchId, c.salt), 32);
  expect(`quote key for ${c.branchId}/${c.salt}`, toHex(key), c.quoteKeyHex);
  const aad = quoteAad(c.protocolVersion, c.parent, c.authorDid, c.authorKeyId, c.salt);
  const ct = await aesGcmSeal(key, fromHex(c.nonceHex), aad, fromHex(c.plaintextHex));
  expect(`quote seal for ${c.branchId}/${c.salt}`, toHex(ct), c.ciphertextHex);
}

// ⚡⚡ A Space's genesis, and the reason it is worth an independent author at all: `spaceId` is not a
// derived *name* the way a branch id is — it is the Space's whole identity, and every replica in every
// other person's repository re-derives it from these bytes. Two implementations disagreeing by one
// field would not produce a broken signature; they would produce two Spaces where the network has one,
// and each would be internally consistent.
for (const c of vectors.spaceGenesis) {
  const signingPublic = ed25519Public(fromHex(c.signingSeedHex));
  const transcript = concat(
    text('wisy|v5|space-genesis'),
    u64(c.version),
    text(c.founderDid),
    text(c.createdAt),
    field(fromHex(c.nonceHex)),
    field(signingPublic),
  );
  expect(`space genesis transcript for ${c.founderDid}`, toHex(transcript), c.transcriptHex);
  expect(`space genesis signature for ${c.founderDid}`,
    toHex(ed25519Sign(fromHex(c.signingSeedHex), transcript)), c.signatureHex);
  const id = concat(text('wisy|v5|space-id'), field(transcript));
  expect(`spaceId for ${c.founderDid}`, base32Crockford(await sha256(id)), c.spaceId);
}

// ⚡⚡ **What a Space is allowed to say about itself, and who decides.** These two records are the ones
// arrival order used to decide: a profile was admitted only if it beat the revision already held, and a
// policy only if its number advanced on the one in force — so of two rivals the loser was refused for
// ever, and two readers reached opposite answers from identical bytes.
//
// ⇒ a policy now names its **parent by id**, which is what makes the chain checkable by somebody who
// was not watching. A second author can get exactly two things wrong here and both are pinned: the
// absent parent is a tag byte rather than an empty field, and a record's id covers its transcript
// **and its signature** as two separate fields — without the second, two authorised keys signing the
// same content would produce one id and the chain would fork onto a link that does not exist.
{
  const c = vectors.spaceChain;

  const profileTranscript = concat(
    text('wisy|v5|space-profile'),
    u64(c.profile.version),
    text(c.spaceId),
    u64(c.profile.seq),
    text(c.profile.updatedAt),
    text(c.profile.name),
    optText(c.profile.description),
    optText(c.profile.logo),
    text(c.profile.signerDid),
    field(ed25519Public(fromHex(c.profile.signingSeedHex))),
  );
  expect('space profile transcript', toHex(profileTranscript), c.profile.transcriptHex);
  const profileSig = ed25519Sign(fromHex(c.profile.signingSeedHex), profileTranscript);
  expect('space profile signature', toHex(profileSig), c.profile.signatureHex);
  expect('space profile id', toHex(await sha256(concat(
    text('wisy|v5|space-profile-id'), field(profileTranscript), field(profileSig),
  ))), c.profile.idHex);

  // ⓘ Managers are sorted by key, so two clients assembling one list in different orders sign one
  // transcript — the same rule an identity record's device list follows.
  const policyBytes = (p: typeof c.policyRoot, prev: string | null): Uint8Array => {
    const managers = p.managers
      .map((m) => ({ did: m.did, key: ed25519Public(fromHex(m.signingSeedHex)) }))
      .sort((a, b) => toHex(a.key) < toHex(b.key) ? -1 : 1);
    return concat(
      text('wisy|v5|space-policy'),
      u64(p.version),
      text(c.spaceId),
      optText(prev),
      text(p.updatedAt),
      text(p.signerDid),
      field(ed25519Public(fromHex(p.signingSeedHex))),
      u64(managers.length),
      ...managers.flatMap((m) => [text(m.did), field(m.key)]),
    );
  };
  const policyId = async (p: typeof c.policyRoot, prev: string | null) => {
    const bytes = policyBytes(p, prev);
    const sig = ed25519Sign(fromHex(p.signingSeedHex), bytes);
    return { bytes, sig, id: base32Crockford(await sha256(concat(
      text('wisy|v5|space-policy-id'), field(bytes), field(sig),
    ))) };
  };

  const root = await policyId(c.policyRoot, null);
  expect('space policy root transcript', toHex(root.bytes), c.policyRoot.transcriptHex);
  expect('space policy root signature', toHex(root.sig), c.policyRoot.signatureHex);
  expect('space policy root id', root.id, c.policyRoot.id);

  // ⚡⚡ The link itself: the successor's `prev` is not a stored fact here, it is recomputed from the
  // root. A vector that merely repeated the pinned string would pin a copy and not a chain.
  expect('the successor names the root it succeeds', root.id, c.policyChild.prev);
  const child = await policyId(c.policyChild, root.id);
  expect('space policy child transcript', toHex(child.bytes), c.policyChild.transcriptHex);
  expect('space policy child signature', toHex(child.sig), c.policyChild.signatureHex);
  expect('space policy child id', child.id, c.policyChild.id);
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
