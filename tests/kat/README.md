# Known-Answer Test vectors

Fixed input/output vectors that pin the protocol. Every binding target must reproduce these
byte-for-byte, which is how we guarantee that web, mobile, CLI, and backend all speak the same
protocol.

These replace the old cross-client conformance tests. The protocol starts clean at version 4, so the
vectors here describe v4 and later only — there is no backward-compatibility surface to cover.

## What's here

- `vectors.json` — generated from the **reference client** (`WEB/src/engine/cryptoPrimitives.ts`,
  WebCrypto only). Byte fields are lowercase hex. Do not hand-edit — regenerate (below).
  `.gitattributes` pins this tree to LF so the bytes never shift.
- `generate.mts` — the generator. It runs the actual reference functions on fixed inputs and writes
  `vectors.json`, so the vectors are the reference client's real output, not a re-derivation.
- `protocol5.json` — the derivations protocol 5 redefines, **re-pinned from the engine**.
- `reference.mts` — an **independent** reference implementation of the protocol-5 label framing, which
  is what makes `protocol5.json` mean anything. It imports nothing from the engine (`node:crypto`
  only), writes its own framing and labels from the specification in `wisy-protocol/src/{framing,
  info}.rs`, recomputes every vector and exits non-zero on the first disagreement. It runs in CI as its
  own job.

⚠⚠ **The two vector files make different claims, and the difference is the point.** `vectors.json` says
*this engine and an independently written client agree*, which is a fact about two implementations.
`protocol5.json` was re-pinned from the engine — protocol 5 length-prefixes every parameterised HKDF
label, so channel-tag and the message ratchet moved, and the frozen reference client will never produce
the new values. ⇒ on its own it could only say *these bytes have not changed since somebody wrote them
down*, which is a claim about nobody.

⚠⚠ **And "wasm, node and uniffi all pass" is not the missing evidence.** All three call the same Rust
core: they prove the binding layer and the ABI, never that a second author reading the spec arrives at
the same bytes. `reference.mts` is the one thing in this repository that can, and it is why the
re-pinned half is checked rather than merely stored.

The Rust engine asserts these in `rust/wisy-protocol/tests/kat.rs` (embedded with `include_str!`, so
editing a vector recompiles the test). It runs as part of `cargo test`.

## Coverage

Increment 1 — the deterministic, keypair-free surface (no npm deps):

- **Crockford base32** (the Shadow-Seal readable encoding).
- **channel-ref / invitee-ref** — two of the three opaque, domain-bound references (HKDF composition +
  base64url encoding). The third, **channel-tag**, takes an interpolated segment and so moved to
  `protocol5.json`.
- **ML-KEM independent seed (v2)** — `HKDF(rootSeed, "", "…|v2|mlkem768-independent-seed")[0..64]`.

Increment 2 — identity keygen + the compositions and AEAD:

- **ML-KEM-768 keygen** — public key from a 64-byte seed. Rust (RustCrypto `ml-kem`) vs the reference's
  `@noble/post-quantum`; the highest-value cross-library check.
- **Ed25519 keygen** — public key from a 32-byte seed. Rust (`ed25519-dalek`) vs `tweetnacl`.
- **ECDH point from scalar** — the reference never derives a P-256 point from a scalar (it keeps the
  WebCrypto JWK), so OpenSSL (`node:crypto`) is the independent standard oracle; Rust (`p256`) matches it.
- **Identity fingerprints + Shadow Seal** — the four fingerprints and the readable seal code + QR.
- **Full v2 identity** — the flipped default: a whole identity from an ECDH scalar + an INDEPENDENT
  ML-KEM root seed (ML-KEM keyed on the root, ECDH + Ed25519 on the scalar), driven through the
  reference's own `deriveAuxSecrets` + `deriveMlkemSeedFromRoot`. Pins the sole engine constructor
  (`Identity::from_scalar_with_pq_root`) end to end.
- **AES-256-GCM** — `ciphertext‖tag` for fixed key / nonce / AAD / plaintext. Rust (`aes-gcm`) vs WebCrypto.

`protocol5.json` — engine-defined:

- **channel-tag** — including a channel id containing `|`, which the old separator form had to refuse
  and the framed form simply carries.
- **Member set** — the sorted snapshot and its hash. ⓘ It arrived here for a second reason on top of the
  framing: an entry stopped carrying the member's identity key fingerprints, because D33/D43 moved the
  recipient authority to the epoch's own `deviceSnapshot`. That is a different *shape*, not a different
  value, so the reference client cannot express it at all.
- **Message ratchet** — chain keys at positions 0–2 and a full `seal_v2` ciphertext. Both derive from
  the `msg-chain` label, which takes three segments.
- **The door, end to end** — a capability's signing transcript, its **derived** id and its signature,
  for both an invite and a gate; a redemption's transcript and signature under the joiner's own key;
  the `admissionsDigest` over both exhibits **and over the empty list**; and a full epoch-bundle
  transcript, branch id and signature carrying that digest. ⚠⚠ A registry head added to `catalog.json`
  pins the *name and its framing* and nothing else — it says nothing about which fields go into the
  document under that head, or in what order. These are the vectors that do.
  - The digest is asserted over the exhibits **reversed**, which is what makes the joiner sort a rule
    rather than a habit of whoever built the list.
  - The genesis-shaped bundle carries the **empty** digest rather than omitting the field: *absent* and
    *none* must be different bytes, or a stripped list reads as an epoch that honestly admitted nobody.
  - ⓘ Computed by `reference.mts` first and pinned from there, so the engine is the party agreeing.
- **A retired head** — `gate-wrap` carries `retiredIn: 5` and keeps its bytes. It derived the wrapping
  key for an epoch key addressed to a channel's gate, which is the v4 arrangement D32.1a reversed: a
  gate authorises entry and delivers no key. ⚠⚠ **The row stays because the registry is a reservation
  and not an inventory** — deleting it would free the string, and a later version reusing it for
  different bytes is the collision domain separation exists to prevent, new to that build and old to a
  record somebody stored. The oracle keeps its own list of retired names and refuses to run if the two
  disagree, so a retirement cannot cross without a second author either.

## Regenerate

Increment 2 drives the reference through the `@engine/*` alias, so it needs `WEB/node_modules`
(for `@noble`/`tweetnacl`) and the alias hook the WEB conformance gate uses. Node ≥ 22:

```
node --experimental-strip-types \
  --import file://<abs>/WEB/tests/engine-alias.register.mjs \
  tests/kat/generate.mts
```

(The increment-1 sections are byte-identical regardless; only increment 2 needs the reference libs.)
