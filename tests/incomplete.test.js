import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runScan } from '../src/scan.js';
import { ADAPTERS } from '../src/adapters/index.js';
import { toMarkdown, toSuppressedList, toText } from '../src/report.js';

const finding = (over = {}) => ({ tool: 'fake', category: 'sast', ruleId: 'fake/rule', severity: 'high', message: 'm', file: 'a.js', line: 1, snippet: 'x', ...over });

/** Run a CI scan against a stand-in scanner, so these tests do not depend on what is installed. */
async function scanWith(over, { config = {}, opts = {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-inc-'));
  fs.writeFileSync(path.join(dir, 'a.js'), 'x\n');
  fs.writeFileSync(path.join(dir, '.cg-secscan.json'), JSON.stringify(config));
  ADAPTERS.push({ name: 'fake', category: 'sast', applies: () => true, available: () => ({ ok: true, bin: 'fake' }), version: () => '1.0', scan: () => ({ findings: [] }), ...over });
  try { return await runScan(dir, { mode: 'ci', only: ['fake'], ...opts }); }
  finally { ADAPTERS.pop(); fs.rmSync(dir, { recursive: true, force: true }); }
}

test('a complete scan with nothing new passes', async () => {
  const r = await scanWith({});
  assert.equal(r.ok, true);
  assert.match(toText(r), /PASS/);
});

test('a missing scanner is INCOMPLETE and fails CI', async () => {
  const r = await scanWith({ available: () => ({ ok: false, reason: 'not installed' }) });
  assert.equal(r.ok, false);
  for (const out of [toText(r), toMarkdown(r)]) { assert.match(out, /INCOMPLETE/); assert.doesNotMatch(out, /PASS/); }
});

test('a scanner that fails part-way is INCOMPLETE even if it found something', async () => {
  const r = await scanWith({ scan: () => ({ findings: [finding({ severity: 'low' })], error: 'stopped half-way' }) });
  assert.equal(r.ok, false);
  assert.match(toMarkdown(r), /INCOMPLETE[\s\S]*stopped half-way/);
});

test('failOnToolError: false stops the failure but never says PASS', async () => {
  const r = await scanWith({ available: () => ({ ok: false, reason: 'not installed' }) }, { config: { failOnToolError: false } });
  assert.equal(r.ok, true);
  assert.match(toText(r), /INCOMPLETE/);
  assert.doesNotMatch(toText(r), /PASS/);
});

test('leaving a scanner out on purpose is not incomplete; a misspelt name is an error', async () => {
  const missing = { available: () => ({ ok: false, reason: 'not installed' }) };
  const r = await scanWith(missing, { opts: { only: null, skip: ADAPTERS.map((a) => a.name).filter((n) => n !== 'gitleaks').concat('fake') } });
  assert.ok(!r.incomplete.some((x) => x.tool === 'fake'));
  await assert.rejects(scanWith({}, { opts: { only: ['gitleeks'] } }), /unknown scanner: gitleeks/);
});

test('findings of a scanner that did not run are not called resolved', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-res-'));
  fs.mkdirSync(path.join(dir, '.cg-secscan'));
  fs.writeFileSync(path.join(dir, '.cg-secscan', 'baseline.json'), JSON.stringify({ version: 1, updatedAt: 'x', findings: { abc: { tool: 'semgrep', ruleId: 'semgrep/x' } } }));
  ADAPTERS.push({ name: 'fake', category: 'sast', applies: () => true, available: () => ({ ok: true, bin: 'f' }), version: () => '1', scan: () => ({ findings: [] }) });
  try { assert.deepEqual((await runScan(dir, { mode: 'ci', only: ['fake'] })).resolved, []); }
  finally { ADAPTERS.pop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('hidden findings are counted at the top and listed in full', async () => {
  const many = Array.from({ length: 70 }, (_, i) => finding({ snippet: `s${i}`, line: i + 1 }));
  const r = await scanWith({ scan: () => ({ findings: [...many, finding({ file: 'vendor/v.js' }), finding({ file: 'b.js' })] }) },
    { config: { suppress: [{ rule: 'rule', path: 'a.js', reason: 'checked by hand' }] } });
  const head = toMarkdown(r).split('\n').slice(0, 10).join('\n');
  assert.match(head, /1 to review · 70 hidden by suppressions · 0 accepted in the baseline · 1 in excluded paths/);
  assert.match(head, /70 × config: checked by hand/);
  assert.equal(toSuppressedList(r).match(/a\.js:/g).length, 70);
});
