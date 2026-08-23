/*
 * Ask the **actually published** verifier what it makes of an epoch this build signs.
 *
 * ⚡⚡ **Nothing else in this repo can answer this question.** Every other check asks the current
 * engine about the current engine's bytes; the answer is always *self-consistent*, and a claim about
 * what an already-released client does is not a claim about us. So the instrument is the release
 * itself: `@kamebara/wisy-engine-wasm@0.14.0-rc.6`, downloaded from the registry, run unmodified.
 *
 * ⛔⛔ **A KAT cannot stand in for this and it was wrong to think it could.** A KAT pins bytes we
 * produce. What matters here is a *verdict* produced by code we can no longer change — whether the
 * old reader says `UnsupportedVersion` (which is honest: I have not been told this rule) or reports a
 * bad signature (which is a lie: it says the record is forged when the record is fine).
 *
 * The fixture comes from `cargo run -p wisy-engine --example cross_version_fixture`: a genesis under
 * the old rules and a successor carrying a signed exclusion. Both are offered to rc.6 in order.
 *
 * Run:  node tests/cross-version/rc6-verdict.mjs           (report only)
 *       node tests/cross-version/rc6-verdict.mjs --expect  (assert the boundary is correct)
 */
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const PUBLISHED = '@kamebara/wisy-engine-wasm-rc6';

/**
 * The released artefact, loaded unmodified.
 *
 * ⓘ Installed under an alias so it can sit beside the working tree's own build without either one
 * shadowing the other, and `--no-save` so an instrument never becomes a dependency. ⚠ The `web`
 * target rather than `bundler`: it is the one that takes its wasm as bytes, which is the only form
 * available here — there is no bundler in this path and no fetch to a URL.
 */
async function published() {
  try {
    const wasm = await import(`${PUBLISHED}/web`);
    const bytes = await readFile(
      fileURLToPath(import.meta.resolve(`${PUBLISHED}/web/wisy_wasm_bg.wasm`)),
    );
    await wasm.default({ module_or_path: bytes });
    return wasm;
  } catch (error) {
    console.error(
      `\n  Could not load ${PUBLISHED}: ${error?.message ?? error}\n` +
        `  It is the instrument, not a dependency of the build:\n\n` +
        `    npm install --no-save ${PUBLISHED}@npm:@kamebara/wisy-engine-wasm@0.14.0-rc.6\n`,
    );
    process.exit(2);
  }
}

/** The fixture, minted by this working tree rather than committed — so it can never go stale. */
function fixture() {
  const json = execFileSync(
    'cargo',
    ['run', '-q', '-p', 'wisy-engine', '--example', 'cross_version_fixture'],
    { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  );
  return JSON.parse(json);
}

/** What the old reader said, reduced to the one thing that matters: which *kind* of complaint. */
function verdictOf(error) {
  const text = String(error?.message ?? error);
  // ⓘ Matched on the released wording, not on ours — the whole point is that this verifier is one we
  // can no longer change, so its phrasing is a fact to read rather than a contract to assume.
  const kind = /unsupported[\s\w]*version/i.test(text)
    ? 'UnsupportedVersion'
    : /signature/i.test(text)
      ? 'BadSignature'
      : /invalid|malformed|hash|digest|canonical/i.test(text)
        ? 'Corrupt'
        : 'Other';
  return { kind, text };
}

function offer(engine, bundle, f) {
  try {
    engine.acceptEpoch({ next: bundle, foundedBy: f.foundedBy, resolved: f.resolved });
    return { kind: 'Accepted', text: 'accepted' };
  } catch (error) {
    return verdictOf(error);
  }
}

const wasm = await published();
const f = fixture();

// ⓘ Mallory reads. A reader who is *not* the minter is the honest case: an engine offered its own
// output takes a short path that proves less than nothing about a foreign record.
const engine = wasm.WasmEngine.fromIdentitySeed(
  f.reader.did,
  Uint8Array.from(Buffer.from(f.reader.identitySeedHex, 'hex')),
);

const genesis = offer(engine, f.genesis, f);
const ordinary = offer(engine, f.ordinary, f);
const successor = offer(engine, f.successor, f);

console.log(`\n  published verifier : @kamebara/wisy-engine-wasm@0.14.0-rc.6`);
for (const [what, v] of [
  ['genesis, rules as they were  ', genesis],
  ['ordinary rekey, default rules', ordinary],
  ['successor, signed exclusion  ', successor],
]) {
  console.log(`  ${what} → ${v.kind}\n      ${v.text}`);
}
console.log('');

if (!process.argv.includes('--expect')) process.exit(0);

// ⚡⚡ **Two assertions, and the second is the whole point.** An old client must still read the old
// history it already has, and must refuse the new epoch **by name** — *I do not implement this
// version* — rather than by accusing a valid record of being forged.
let failed = false;
const must = (actual, expected, what) => {
  const ok = actual === expected;
  console.log(`  ${ok ? 'ok  ' : 'FAIL'}  ${what}: ${actual}${ok ? '' : ` (expected ${expected})`}`);
  if (!ok) failed = true;
};
must(genesis.kind, 'Accepted', 'rc.6 still reads history written before this change');
must(ordinary.kind, 'Accepted', 'rc.6 still reads an ordinary rekey that refuses nobody');
must(successor.kind, 'UnsupportedVersion', 'rc.6 refuses a Protocol 6 epoch as unsupported');
process.exit(failed ? 1 : 0);
