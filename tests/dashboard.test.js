import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { dojoSettings, toDojo, uploadReport } from '../src/defectdojo.js';
import { releaseCheck } from '../src/release.js';

const DAY = 86400000;
const iso = (t) => new Date(t).toISOString();
const sast = (id, over = {}) => ({ tool: 'semgrep', category: 'sast', ruleId: `semgrep/${id}`, severity: 'high', message: 'm', file: 'a.js', line: 1, extra: {}, fingerprint: id, status: 'new', ...over });
const secret = (id, over = {}) => ({ tool: 'gitleaks', category: 'secrets', ruleId: 'gitleaks/key', severity: 'high', message: 'key in a.js: ghp_…yz', file: 'a.js', line: 1, extra: { redacted: 'ghp_…yz' }, fingerprint: id, status: 'new', ...over });
const report = (findings, over = {}) => ({
  scope: { kind: 'full' }, startedAt: iso(Date.now()), finishedAt: iso(Date.now()), incomplete: [], exclude: [], hasGit: true, commit: null, findings,
  toolRuns: [{ tool: 'semgrep', mandatory: true, ran: true, error: null, version: '1' }, { tool: 'gitleaks', mandatory: true, ran: true, error: null, version: '1', allHistory: true }], ...over,
});
const baseline = (entries = {}) => ({ updatedAt: iso(Date.now()), findings: entries });
const entry = (over = {}) => ({ tool: 'semgrep', category: 'sast', severity: 'high', file: 'a.js', addedAt: iso(Date.now()), status: 'open', ...over });
const OK = { reason: 'checked', approvedBy: 'sam' };

/** Just enough of DefectDojo: matches on unique id, updates nothing it already has, pages results. */
function dojo() {
  const tests = new Map(), db = [];
  const answer = (body) => ({ ok: true, status: 200, text: async () => JSON.stringify(body) });
  const fetchFn = async (url, { method, body }) => {
    const u = new URL(url), at = u.pathname.replace('/api/v2/', '');
    if (at === 'reimport-scan/') {
      assert.equal(body.get('close_old_findings'), 'false');
      const key = `${body.get('product_name')}|${body.get('test_title')}`;
      if (!tests.has(key)) tests.set(key, tests.size + 1);
      for (const f of JSON.parse(await body.get('file').text()).findings) if (!db.some((x) => x.test === tests.get(key) && x.unique_id_from_tool === f.unique_id_from_tool)) db.push({ id: db.length + 1, test: tests.get(key), ...f });
      return answer({ test_id: tests.get(key), product_id: 1 });
    }
    if (at === 'findings/') {
      const all = db.filter((f) => f.test === Number(u.searchParams.get('test'))), from = Number(u.searchParams.get('offset')), to = from + Number(u.searchParams.get('limit'));
      return answer({ results: structuredClone(all.slice(from, to)), next: to < all.length ? 'more' : null });
    }
    const [, id, close] = at.match(/^findings\/(\d+)\/(close)?/) || [];
    if (id) Object.assign(db[id - 1], close ? { active: false, is_mitigated: true } : JSON.parse(body));
    return answer({});
  };
  const send = (r, b = baseline()) => uploadReport(r, b, { root: path.join(os.tmpdir(), 'no-such-folder'), product: 'p', settings: { url: 'http://localhost', token: 't' }, fetchFn });
  return { db, fetchFn, send, open: () => db.filter((f) => f.active).map((f) => f.unique_id_from_tool).sort() };
}

test('upload: a fixed finding is closed, the rest stays open', async () => {
  const d = dojo();
  await d.send(report([sast('a'), sast('b'), secret('s')]));
  assert.deepEqual(d.open(), ['a', 'b', 's']);
  const rows = await d.send(report([sast('a'), secret('s')]));
  assert.deepEqual(d.open(), ['a', 's']);
  assert.equal(rows[0].closed, 1);
});

test('upload: nothing is closed that the scan could not have seen', async () => {
  const d = dojo();
  await d.send(report([sast('a'), sast('half', { file: 'half.js' }), sast('out', { file: 'lib/x.js' }), secret('s')]));
  const run = (over = {}) => [{ tool: 'semgrep', mandatory: true, ran: true, error: null, ...over }, { tool: 'gitleaks', mandatory: true, ran: true, error: null }];
  await d.send(report([], { toolRuns: run({ error: 'crashed' }) }));
  assert.equal(d.open().length, 4, 'failed scanner, and history not read for secrets');
  await d.send(report([], { toolRuns: [{ tool: 'semgrep', ran: false }, { tool: 'gitleaks', ran: false }] }));
  assert.equal(d.open().length, 4, 'scanner not run');
  await d.send(report([], { toolRuns: run({ partial: ['half.js'] }), exclude: ['lib/**'] }));
  assert.deepEqual(d.open(), ['half', 'out', 's'], 'half-read and excluded files');
});

test('upload: more findings than fit on one page are all counted and closed', async () => {
  const d = dojo();
  const many = Array.from({ length: 600 }, (_, i) => sast(`f${i}`));
  await d.send(report(many));
  assert.equal(d.open().length, 600);
  await d.send(report(many.slice(0, 10)));
  assert.equal(d.open().length, 10);
});

test('upload: the baseline decides the status, also after a change in DefectDojo', async () => {
  const d = dojo();
  await d.send(report([sast('a')]), baseline({ a: entry({ status: 'false-positive', ...OK }) }));
  assert.equal(d.db[0].false_p, true);
  await d.send(report([sast('a')]), baseline({ a: entry({ owner: 'Web Team' }) }));
  assert.deepEqual([d.db[0].false_p, d.db[0].active, d.db[0].tags.includes('owner:web-team')], [false, true, true]);
  Object.assign(d.db[0], { active: false, risk_accepted: true });
  await d.send(report([sast('a')]));
  assert.deepEqual(d.open(), ['a']);
});

test('upload: refuses a scan of some files, and fails if DefectDojo shows another count', async () => {
  const d = dojo();
  await assert.rejects(d.send(report([], { scope: { kind: 'changed', files: 2 } })), /only a full scan/);
  const losing = async (url, o) => { if (url.includes('reimport') ) d.db.length = 0; const r = await d.fetchFn(url, o); if (url.includes('reimport')) d.db.pop(); return r; };
  await assert.rejects(uploadReport(report([sast('a'), sast('b')]), baseline(), { root: '.', product: 'p', settings: { url: 'http://localhost', token: 't' }, fetchFn: losing }), /shows 1 open semgrep finding\(s\) for p, but the scan has 2/);
});

test('upload: no part of a secret is sent, and repeats are one finding', () => {
  const doc = toDojo(report([secret('s'), secret('s', { line: 9 }), secret('local', { extra: { redacted: 'x', gitignored: true } })]), 'gitleaks', baseline());
  assert.equal(doc.findings.length, 1);
  assert.equal(doc.findings[0].nb_occurences, 2);
  assert.doesNotMatch(JSON.stringify(doc), /ghp_/);
});

test('upload: the token is only sent over https, or to this machine', () => {
  const env = (url) => ({ DEFECTDOJO_URL: url, DEFECTDOJO_TOKEN: 't' });
  assert.throws(() => dojoSettings(env('http://dojo.example.com')), /use https/);
  assert.throws(() => dojoSettings(env('http://localhost.example.com')), /use https/);
  assert.equal(dojoSettings(env('https://dojo.example.com/')).url, 'https://dojo.example.com');
});

test('release check: stops on open secrets, new, overdue, partial, old and incomplete', () => {
  const config = { release: { failOn: 'high', maxReportAgeDays: 2 }, dueDays: { high: 30 } };
  const check = (r, b = baseline()) => { const x = releaseCheck(r, b, { root: os.tmpdir(), config }); return x.ok ? 'ok' : x.reasons.map((y) => y.why).join('; '); };
  const old = iso(Date.now() - 40 * DAY);
  assert.equal(check(report([])), 'ok');
  assert.equal(check(report([sast('a')]), baseline({ a: entry() })), 'ok');
  assert.match(check(report([sast('a')])), /1 new finding/);
  assert.equal(check(report([sast('a', { severity: 'medium' })])), 'ok');
  assert.match(check(report([sast('a')]), baseline({ a: entry({ addedAt: old }) })), /past their due date/);
  assert.match(check(report([secret('s')]), baseline({ s: entry({ category: 'secrets' }) })), /1 secret/);
  assert.equal(check(report([secret('s')]), baseline({ s: entry({ category: 'secrets', status: 'rotated', ...OK }) })), 'ok');
  assert.match(check(report([], { finishedAt: old })), /40 days old/);
  assert.match(check(report([], { scope: { kind: 'changed' } })), /not from a full scan/);
  assert.match(check(report([], { incomplete: [{ tool: 'semgrep', why: 'failed' }] })), /incomplete: semgrep/);
  assert.match(check(report([]), { updatedAt: null, findings: {} }), /no baseline/);
});
