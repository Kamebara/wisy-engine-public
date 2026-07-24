# Known-Answer Test vectors

Fixed input/output vectors that pin the protocol. Every binding target must reproduce these
byte-for-byte, which is how we guarantee that web, mobile, CLI, and backend all speak the same
protocol.

These replace the old cross-client conformance tests. The protocol starts clean at version 4, so the
vectors here describe v4 only — there is no backward-compatibility surface to cover.

## What's here

- `vectors.json` — the committed vectors, generated from the **reference client**
  (`WEB/src/engine/cryptoPrimitives.ts`, WebCrypto only). Byte fields are lowercase hex. Do not
  hand-edit — regenerate (below). `.gitattributes` pins this tree to LF so the bytes never shift.
- `generate.mts` — the generator. It runs the actual reference functions on fixed inputs and writes
  `vectors.json`, so the vectors are the reference client's real output, not a re-derivation.

The Rust engine asserts these in `rust/wisy-protocol/tests/kat.rs` (embedded with `include_str!`, so
editing a vector recompiles the test). It runs as part of `cargo test`.

## Coverage

Increment 1 — the deterministic, keypair-free surface (no npm deps):

- **Crockford base32** (the Shadow-Seal readable encoding).
- **channel-ref / invitee-ref / channel-tag** — the three opaque, domain-bound references (HKDF
  composition + base64url encoding).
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
- **Member set** — sorted snapshot + hash over real member public keys (mixed roles, a keyless member).
- **AES-256-GCM** — `ciphertext‖tag` for fixed key / nonce / AAD / plaintext. Rust (`aes-gcm`) vs WebCrypto.
- **Message ratchet (v2)** — chain keys at positions 0–2 and a full `seal_v2` ciphertext.

## Regenerate

Increment 2 drives the reference through the `@engine/*` alias, so it needs `WEB/node_modules`
(for `@noble`/`tweetnacl`) and the alias hook the WEB conformance gate uses. Node ≥ 22:

```
node --experimental-strip-types \
  --import file://<abs>/WEB/tests/engine-alias.register.mjs \
  tests/kat/generate.mts
```

(The increment-1 sections are byte-identical regardless; only increment 2 needs the reference libs.)
