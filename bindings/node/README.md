# wisy-engine-node

Node.js (N-API) binding for the Wisy cryptographic engine, consumed by the backend (`wisy-core`) and the
terminal client (`wisy-cli`). A thin wrapper over `wisy-engine` — it adds no cryptography, only
marshalling.

## Boundary

- The opaque `Engine` holds the native engine (identity key + held epoch keys) in native memory. Nothing
  but ciphertext, signatures, and public metadata crosses to JS; when the JS object is
  garbage-collected the native engine is dropped and its held keys are zeroized.
- Compound values cross as plain JS objects via `serde` (`Env::to_js_value` / `from_js_value`): keys are
  `camelCase`, byte fields are Node `Buffer`s, and numbers (`epochNumber`, `pos`, `createdAt`) are plain
  JS `number`s.
- Every fallible call throws a JS `Error` on failure, carrying the engine's fixed, secret-free message.

Compound params/returns are typed `unknown` in the generated `.d.ts` for now; the consumers layer their
own typed wrappers over this surface. The Rust DTOs in `wisy_engine::types` are the source shape, and the
same serde derives feed the WASM binding — so both bindings marshal identical shapes with no duplicate
structs.

## Build

Key generation uses the OS randomness source on the host platform — no special build flag. The napi
toolchain needs Rust ≥ 1.77 (higher than the pure crates' MSRV), because napi-build emits the newer
`cargo::` build-script syntax.

```
npm install
npm run build:debug   # -> index.js, index.d.ts, wisy-engine.<triple>.node  (debug; panics unwind to JS)
npm run build         # release build (LTO); note the workspace release profile aborts on panic
npm test              # run the binding smoke tests under Node's test runner
```

`index.js`, `index.d.ts`, and the `.node` addon are build artifacts and are git-ignored.
