// One-off generator for the **protocol-6** epoch-bundle vector in `protocol5.json`.
//
// ⛔ It generated a `rulesVersion`-3 vector once, and that was the wrong axis: the excluded set is
// signed, so it is the protocol version that gates it. The tail below is unchanged — only what
// switches it on moved.
//
// ⚠⚠ It writes its own framing from the spec, exactly as `reference.mts` does, and imports nothing
// from the engine — so the pin it produces is a **second author's** bytes, which is the only kind of
// pin the Rust KAT proves anything by agreeing with. ⓘ Kept beside the reference rather than deleted:
// the next transcript tail will want it, and a generator nobody can rerun is a pin nobody can audit.
//
//   node tests/kat/gen-exclusion-vector.mjs

import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';

const utf8 = (s) => new TextEncoder().encode(s);
const toHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => new Uint8Array((h.match(/../g) ?? []).map((b) => parseInt(b, 16)));
const concat = (...p) => {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of p) {
    out.set(x, at);
    at += x.length;
  }
  return out;
};
const field = (b) => {
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, true);
  return concat(len, b);
};
const text = (s) => field(utf8(s));
const u64 = (n) => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), true);
  return out;
};
const optText = (s) => (s === null ? new Uint8Array([0]) : concat(new Uint8Array([1]), text(s)));

const header = {
  protocolVersion: 6,
  channelId: 'chan',
  epochId: 'chan_epoch_3',
  epochNumber: 3,
  previousEpochId: 'chan_epoch_2',
  createdBy: 'did:plc:alice',
  createdAt: 1721800000002,
  memberSetHash: 'KWnR0h2je1RsaDdBXcqNLD7AWxkcXCHZKYlW6DOMXkA=',
  previousMemberSetHash: 'hash-of-2',
  previousBranchId: '++MU9pn22+N4lvhlmKJhvtjZKPiBk/mhqEphjY/6/+Q=',
  epochKeyCommitment: 'iFNR3KV58XXr7OD2fYTiJY74psOPS6erwP+VPiF60OQ=',
  policy: {
    rulesVersion: 2,
    join: 'open',
    gate: null,
    mayMint: 'any-member',
    mayAdmit: 'operators',
    mayChangePolicy: 'creator',
    excluded: ['did:plc:mallory', 'did:plc:out'],
  },
  deviceWrapsDigest: 'u6Xv91FEBUYKJqOZwdm/MlRBkMHTpcP3stEvQdhpl4U=',
  deviceClaimsDigest: 'XkmBgMN3bIVt6gwymVckKE1y/bmmO9em26R0onighYY=',
  admissionsDigest: '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
};

// The two version-gated tails, and they are gated by **different versions**: at `rulesVersion` 2 the
// rotating-gate block is written even with no gate (five absent optionals and a zero window), and at
// `protocolVersion` 6 the excluded set follows it as a count then its elements.
const tail = concat(
  optText(null),
  optText(null),
  optText(null),
  optText(null),
  optText(null),
  u64(0),
  u64(header.policy.excluded.length),
  ...header.policy.excluded.map(text),
);

const transcript = concat(
  text('wisy|v5|epoch-bundle'),
  u64(header.protocolVersion),
  text(header.channelId),
  text(header.epochId),
  u64(header.epochNumber),
  optText(header.previousEpochId),
  text(header.createdBy),
  u64(header.createdAt),
  text(header.memberSetHash),
  optText(header.previousMemberSetHash),
  optText(header.previousBranchId),
  text(header.epochKeyCommitment),
  u64(header.policy.rulesVersion),
  text(header.policy.join),
  optText(null),
  optText(null),
  text(header.policy.mayMint),
  text(header.policy.mayAdmit),
  text(header.policy.mayChangePolicy),
  tail,
  text(header.deviceWrapsDigest),
  text(header.deviceClaimsDigest),
  text(header.admissionsDigest),
);

const minterSeedHex = '5353535353535353535353535353535353535353535353535353535353535353';
const seed = fromHex(minterSeedHex);
const key = createPrivateKey({
  key: Buffer.concat([Buffer.from(fromHex('302e020100300506032b657004220420')), Buffer.from(seed)]),
  format: 'der',
  type: 'pkcs8',
});
const pub = createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(12);

console.log(
  JSON.stringify(
    {
      note: 'a height-3 bundle at protocol 6, refusing two DIDs its member set does not contain',
      minterSeedHex,
      minterPublicHex: toHex(new Uint8Array(pub)),
      header,
      transcriptHex: toHex(transcript),
      branchId: createHash('sha256')
        .update(Buffer.from(concat(text('wisy|v5|branch-id'), field(transcript))))
        .digest('base64'),
      signatureHex: toHex(new Uint8Array(sign(null, Buffer.from(transcript), key))),
    },
    null,
    2,
  ),
);
