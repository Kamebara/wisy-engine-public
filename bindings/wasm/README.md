# wisy-wasm

WebAssembly binding for the Wisy cryptographic engine, consumed by the web client (`wisy-web`). A thin
wrapper over `wisy-engine` — it adds no cryptography, only marshalling.

## Boundary

- The opaque `WasmEngine` holds the `Engine` (identity key + held epoch keys) inside wasm linear memory.
  Nothing but ciphertext, signatures, and public metadata crosses to JS; `free()` (or `Symbol.dispose`)
  drops it and zeroizes the held keys.
- Compound values cross as plain JS objects via `serde-wasm-bindgen`: keys are `camelCase`, byte fields
  are `Uint8Array`, and numbers (`epochNumber`, `pos`, `createdAt`) are plain JS `number`s.
- Every fallible call throws a JS `Error` on failure, carrying the engine's fixed, secret-free message.

Compound params/returns are typed `any` in the generated `.d.ts` for now; the web client layers its own
typed wrappers over this surface. The Rust DTOs in `wisy_engine::types` are the source shape.

## Build

Key generation on `wasm32-unknown-unknown` routes to Web Crypto via getrandom's `wasm_js` backend,
enabled by the `wasm_js` features in `Cargo.toml` (no extra build flag needed).

```
wasm-pack build --target bundler   # -> pkg/ (for a webpack/rollup app such as wisy-web)
wasm-pack test  --node             # run the binding smoke tests under Node
```

`pkg/` is a build artifact and is git-ignored.
