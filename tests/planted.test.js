import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveTool } from '../src/tools.js';
import { runPlanted } from './planted/run.mjs';

test('planted problems: installed scanners behave exactly as recorded', { skip: !resolveTool('gitleaks').path ? 'gitleaks needed' : false }, () => {
  const { results, failed } = runPlanted();
  assert.deepEqual(failed, []);
  assert.ok(results.some((r) => r.expect === 'found'));
  assert.deepEqual(results.filter((r) => !r.ok).map((r) => `${r.by} ${r.id}: expected ${r.expect}, was ${r.got}`), []);
});
