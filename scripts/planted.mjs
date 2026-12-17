// Scorecard: which planted problems does this version catch? --require-all fails if a scanner is absent.
import { runPlanted } from '../tests/planted/run.mjs';

const requireAll = process.argv.includes('--require-all');
const { results, ran, notRun, failed } = runPlanted();
const MARK = { found: 'caught', missed: 'known gap', clean: 'quiet', noisy: 'known false alarm' };

for (const r of results) {
  const label = r.ok ? MARK[r.expect] : `WRONG (expected ${r.expect}, was ${r.got})`;
  console.log(`${r.ok ? ' ' : '!'} ${r.by.padEnd(12)} ${r.id.padEnd(34)} ${label}`);
}
// a problem counts as caught when at least one scanner reports it
const tally = (...kinds) => {
  const by = new Map();
  for (const r of results) if (kinds.includes(r.expect)) by.set(r.id, by.get(r.id) || r.got === 'reported');
  return `${[...by.values()].filter(Boolean).length} of ${by.size}`;
};
console.log(`\nreal problems caught by at least one scanner: ${tally('found', 'missed')}`);
console.log(`harmless samples reported by at least one scanner: ${tally('clean', 'noisy')}`);
console.log(`scanners: ${ran.join(', ') || 'none'}${notRun.length ? `; NOT TESTED: ${notRun.join(', ')}` : ''}`);
for (const f of failed) console.log(`scanner failed: ${f}`);
const wrong = results.filter((r) => !r.ok).length;
if (wrong) console.log(`${wrong} case(s) did not behave as recorded in tests/planted/cases.mjs`);
process.exit(wrong || failed.length || !ran.length || (requireAll && notRun.length) ? 1 : 0);
