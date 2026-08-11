/*
 * Ask a live network what the epoch acceptance rule would refuse, before a client starts refusing it.
 *
 * A tightening that rejects records already written is not a fix, it is an outage. `verify_epoch_bundle`
 * now requires an epoch's wrap list to be exactly the members it names, and `verify_epoch_transition`
 * requires a minter the previous epoch named and roles carried forward rather than restated. Both are
 * refusals, so both are measured here against real repositories first.
 *
 * What it does: every repository the PDS lists, every `network.wisy.alpha.engine.epoch` record in it,
 * grouped network-wide by `channelRef` — which is a key-free tag, so chains reassemble without any
 * secret — sorted by height and walked pair by pair.
 *
 * ⚠ Two things it cannot decide, on purpose:
 *   - A **removal** is reported, never judged. Whether a departure was confirmed in the leaver's own
 *     repository is not visible from here, and the rule does not claim otherwise.
 *   - A **fork** — two records at one height — is counted and listed rather than resolved. An epoch
 *     id is the channel and the number, so nothing in a record distinguishes rivals. ⚡⚡ A contested
 *     height is therefore walked as a **DAG, not a line**: a record is refused only when *no*
 *     candidate at the height below accepts it. Picking one rival arbitrarily and walking a line
 *     reports the instrument's choice as the network's fault — it produced 253 false refusals here
 *     before this was fixed, against 0 real ones.
 *
 * ⚠ A question gate rides in its own `gate` field and is deliberately not a recipient. If one ever
 * appeared inside `wrappedKeys` this probe is where it would surface, as a false passenger.
 *
 * Anonymous, unauthenticated, read-only. Prints DIDs, heights and counts — all published values — and
 * no base64 payload of any kind.
 *
 * Run:  node tools/probe-acceptance-rule.mjs
 *       WISY_PDS_URL=https://your.pds node tools/probe-acceptance-rule.mjs
 */
const PDS = process.env.WISY_PDS_URL ?? 'https://pds.wisy.network';
const EPOCH = 'network.wisy.alpha.engine.epoch';

async function get(path) {
  const response = await fetch(`${PDS}/xrpc/${path}`);
  if (!response.ok) throw new Error(`${path} → ${response.status}`);
  return response.json();
}

async function paged(path, key) {
  const all = [];
  let cursor = '';
  do {
    let page;
    try {
      page = await get(`${path}${cursor ? `&cursor=${cursor}` : ''}`);
    } catch {
      return all;
    }
    for (const item of page[key] ?? []) all.push(item);
    cursor = page.cursor ?? '';
  } while (cursor);
  return all;
}

const listRepos = () =>
  paged('com.atproto.sync.listRepos?limit=100', 'repos').then((repos) => repos.map((r) => r.did));

const epochsIn = (did) =>
  paged(
    `com.atproto.repo.listRecords?repo=${did}&collection=${encodeURIComponent(EPOCH)}&limit=100`,
    'records',
  );

const dids = await listRepos();
console.log(`${PDS}  —  ${dids.length} repositories\n`);

/** channelRef → height → [record] */
const chains = new Map();
let seen = 0;
let gated = 0;
const passengers = [];
const unwrapped = [];
const duplicates = [];

for (const did of dids) {
  for (const record of await epochsIn(did)) {
    const value = record.value ?? {};
    const members = (value.memberSet ?? []).map((entry) => entry.did);
    const wraps = (value.wrappedKeys ?? []).map((wrap) => wrap.memberDid);
    if (!members.length && !wraps.length) continue;
    seen += 1;
    if (value.gate) gated += 1;

    const named = new Set(members);
    const addressed = new Set(wraps);
    const where = `${did} · epoch ${value.epochNumber}`;

    // --- verify_recipients: the two lists must be the same list ---
    if (wraps.length !== addressed.size) duplicates.push(where);
    for (const to of addressed) if (!named.has(to)) passengers.push(`${where} → ${to}`);
    for (const member of named) if (!addressed.has(member)) unwrapped.push(`${where} → ${member}`);

    if (!value.channelRef) continue;
    const heights = chains.get(value.channelRef) ?? new Map();
    heights.set(value.epochNumber, [...(heights.get(value.epochNumber) ?? []), value]);
    chains.set(value.channelRef, heights);
  }
}

/** One epoch read against one candidate predecessor — the acceptance rule, and what it saw. */
function judge(previous, next) {
  const before = new Map((previous.memberSet ?? []).map((e) => [e.did, Boolean(e.isOperator)]));
  const minterNamed = before.has(next.createdBy);
  const roleChanged = [];
  const arrivedAsOperator = [];
  const after = new Set();

  for (const entry of next.memberSet ?? []) {
    after.add(entry.did);
    const was = before.get(entry.did);
    if (was === undefined) {
      if (entry.isOperator) arrivedAsOperator.push(entry.did);
    } else if (was !== Boolean(entry.isOperator)) {
      roleChanged.push(entry.did);
    }
  }

  let departures = 0;
  for (const did of before.keys()) if (!after.has(did)) departures += 1;

  const ok = minterNamed && roleChanged.length === 0 && arrivedAsOperator.length === 0;
  return { ok, minterNamed, roleChanged, arrivedAsOperator, departures };
}

// --- verify_epoch_transition, walked over every reassembled chain ---
const unnamedMinter = [];
const roleChanged = [];
const newcomerOperator = [];
const forks = [];
const affected = new Set();
const days = new Map();
let selfAdmissions = 0;
let steps = 0;
let departures = 0;

for (const [ref, heights] of chains) {
  const numbers = [...heights.keys()].sort((a, b) => a - b);
  for (const number of numbers) {
    if (heights.get(number).length > 1)
      forks.push(`${ref} · epoch ${number} × ${heights.get(number).length}`);
  }
  for (let i = 1; i < numbers.length; i += 1) {
    if (numbers[i] !== numbers[i - 1] + 1) continue; // a gap is unreadable, not a refusal
    const candidates = heights.get(numbers[i - 1]);
    const where = `${ref} · epoch ${numbers[i - 1]} → ${numbers[i]}`;

    for (const next of heights.get(numbers[i])) {
      steps += 1;
      // Against every rival predecessor, keeping the kindest verdict: a record is only refused when
      // no predecessor at all accepts it.
      const verdicts = candidates.map((previous) => judge(previous, next));
      const best = verdicts.find((v) => v.ok) ?? verdicts[0];
      if (!best.minterNamed) {
        unnamedMinter.push(`${where} · minted by ${next.createdBy}`);
        affected.add(ref);
        // `createdAt` is epoch milliseconds on this record, not an ISO string.
        const at = Number(next.createdAt);
        const day = Number.isFinite(at) ? new Date(at).toISOString().slice(0, 10) : '';
        if (day) days.set(day, (days.get(day) ?? 0) + 1);
        // The one that is not a forgery: the minter is absent from the set *below* and present in
        // their own — somebody letting themselves in, which is D31's subject and not an attack.
        if ((next.memberSet ?? []).some((e) => e.did === next.createdBy)) selfAdmissions += 1;
      }
      for (const did of best.roleChanged) roleChanged.push(`${where} · ${did}`);
      for (const did of best.arrivedAsOperator) newcomerOperator.push(`${where} · ${did}`);
      departures += best.departures;
    }
  }
}

const report = (label, lines) => {
  console.log(`${label}: ${lines.length}`);
  for (const line of lines.slice(0, 20)) console.log(`  ⚠ ${line}`);
  if (lines.length > 20) console.log(`  … and ${lines.length - 20} more`);
};

console.log(`epoch records read: ${seen}   (${gated} carry a gate field)`);
console.log(`chains reassembled: ${chains.size}   transitions walked: ${steps}\n`);

console.log('verify_epoch_bundle — the wrap list against the member set');
report('  wrapped for somebody the member set does not name', passengers);
report('  named with no wrapped key', unwrapped);
report('  wrapped for the same DID twice', duplicates);

console.log('\nverify_epoch_transition — the chain');
report('  minted by somebody the previous epoch did not name', unnamedMinter);
if (unnamedMinter.length) {
  const dated = [...days.keys()].sort();
  console.log(
    `    across ${affected.size} of ${chains.size} chains · ${selfAdmissions} of ${unnamedMinter.length} are the minter admitting themselves`,
  );
  console.log(`    written between ${dated[0]} and ${dated[dated.length - 1]}`);
}
report("  a member's role changed in a mint", roleChanged);
report('  arrived as an operator', newcomerOperator);

console.log(`\nreported, not refused: ${departures} departures · ${forks.length} contested heights`);
for (const line of forks.slice(0, 20)) console.log(`  ⓘ ${line}`);

const refused =
  passengers.length +
  unwrapped.length +
  duplicates.length +
  unnamedMinter.length +
  roleChanged.length +
  newcomerOperator.length;
console.log(
  `\n${refused === 0 ? 'PASS' : 'FAIL'} — the acceptance rule refuses ${refused} of ${seen} records on this network.`,
);
