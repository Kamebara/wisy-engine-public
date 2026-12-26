// Run from bindings/node or bindings/wasm after staging every artifact. The same checks run
// on rehearsals and releases, before the job has a publishing credential.
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';

const binding = process.argv[2];
assert.ok(['node', 'wasm'].includes(binding), 'Expected a node or wasm binding');
const name = `@kamebara/wisy-engine-${binding}`;
const metadata = JSON.parse(execSync('cargo metadata --locked --no-deps --format-version 1'));
const { version } = metadata.packages.find((p) => p.name === `wisy-${binding}`);
const ref = process.env.GITHUB_REF ?? '';
if (process.env.GITHUB_EVENT_NAME === 'push' || ref.startsWith('refs/tags/')) {
  assert.equal(ref, `refs/tags/${binding}-v${version}`, 'Release tag must match the crate');
}

// Inspect npm's actual file list. Never run prepublishOnly, even for a dry run. The Node hook
// publishes each platform separately and can skip a missing binary with only a warning.
function checkPack(cwd, expectedName, required) {
  const [pack] = JSON.parse(execSync('npm pack --offline --dry-run --ignore-scripts --json', { cwd }));
  assert.equal(pack.name, expectedName);
  assert.equal(pack.version, version, `${expectedName} must match the crate`);
  for (const path of ['LICENSE', 'NOTICE', ...required]) {
    assert.ok(pack.files.some((file) => file.path === path && file.size > 0),
      `${expectedName} is missing a nonempty ${path}`);
  }
  console.log(`Checked ${pack.name}@${pack.version}`);
}

if (binding === 'node') {
  const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
  assert.equal(lock.version, version, 'Refresh the Node binding lockfile');
  assert.equal(lock.packages[''].version, version, 'Refresh the Node binding lockfile');
  checkPack('.', name, ['index.js', 'index.d.ts']);
  const platforms = ['darwin-arm64', 'linux-x64-gnu', 'linux-x64-musl', 'win32-x64-msvc'];
  assert.deepEqual(readdirSync('npm').sort(), platforms, 'Expected all four platform packages');
  for (const platform of platforms) {
    const dir = `npm/${platform}`;
    const pkg = JSON.parse(readFileSync(`${dir}/package.json`, 'utf8'));
    const binary = `wisy-engine.${platform}.node`;
    assert.equal(pkg.main, binary, `Unexpected entry point in ${dir}`);
    checkPack(dir, `${name}-${platform}`, [binary]);
  }
} else {
  checkPack('.', name, [
    'bundler/wisy_wasm.js', 'bundler/wisy_wasm_bg.js', 'bundler/wisy_wasm.d.ts',
    'bundler/wisy_wasm_bg.wasm', 'web/wisy_wasm.js', 'web/wisy_wasm.d.ts',
    'web/wisy_wasm_bg.wasm',
  ]);
}
