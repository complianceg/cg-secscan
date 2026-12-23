// Claude triage, with a stand-in for the Claude client: no network, no key.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  candidates, codeContext, maskLine, askClaude, runTriage, recordTriage, fixTasks, triageMarkdown, saveCache, loadVerdicts, enforce,
  writeTriageOutputs, TRIAGE_FILE, TRIAGE_VERSION, SCHEMA,
} from '../src/triage.js';
import { finalize } from '../src/findings.js';
import { buildBaseline, saveBaseline, loadBaseline } from '../src/baseline.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cg-secscan.js');

function tmp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-triage-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** A client that answers from a function and remembers what it was sent. */
function fakeClient(answer) {
  const sent = [];
  return {
    sent,
    beta: { messages: { stream(params) { sent.push(params); return { finalMessage: async () => answer(params, sent.length) }; } } },
  };
}
const reply = (v, extra = {}) => ({ model: 'claude-opus-5-5', stop_reason: 'end_turn', content: [{ type: 'text', text: JSON.stringify(v) }], ...extra });
const verdict = (v, reason = 'r', over = {}) => ({ verdict: v, confidence: 'high', reason, evidence: 'line 3', fix: v === 'likely_false_positive' ? '' : 'use a placeholder', residual_risk: false, ...over });

const sast = (file, line, over = {}) => finalize({ tool: 'sighthound', category: 'sast', ruleId: 'sighthound/sql-injection', severity: 'critical', message: 'm', file, line, snippet: `code ${file}:${line}`, ...over });

function repo(t) {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, 'app.py'), [
    'import db',
    // synthetic values assembled at runtime, so no scanner or push protection sees a literal
    `TOKEN = "${'eyJ'}hbGciOiJIUzI1NiJ9.${'eyJ'}zdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl"`,
    'def user(uid):',
    '    return db.execute("SELECT * FROM t WHERE id = ?", (uid,))',
    `API = "${'AK'}IAABCDEFGHIJKLMNOP"`,
    'def report(table):',
    '    return db.execute("SELECT * FROM " + table)',
  ].join('\n'));
  fs.writeFileSync(path.join(dir, '.env'), 'DB_PASSWORD=hunter2hunter2\n');
  return dir;
}

test('triage: only code findings are sent, never secrets or packages', () => {
  const report = { findings: [
    sast('app.py', 4),
    { ...sast('app.py', 7), status: 'baseline', tracked: { status: 'open' } },
    { ...sast('app.py', 6), status: 'baseline', tracked: { status: 'false-positive' } },
    finalize({ tool: 'gitleaks', category: 'secrets', ruleId: 'gitleaks/jwt', severity: 'high', message: 'm', file: 'app.py', line: 2, extra: { secretHash: 'x' } }),
    finalize({ tool: 'osv-scanner', category: 'supply-chain', ruleId: 'osv/X', severity: 'high', message: 'm', file: 'requirements.txt', extra: { package: 'p', version: '1' } }),
  ] };
  assert.deepEqual(candidates(report).map((f) => f.line), [4]);
  assert.deepEqual(candidates(report, { allOpen: true }).map((f) => f.line), [4, 7]);
});

test('triage: what is sent has no secrets', (t) => {
  const dir = repo(t);
  const ctx = codeContext(dir, sast('app.py', 4), new Set([2]));
  assert.match(ctx.text, /\[hidden by cg-secscan: possible secret\]/);
  assert.doesNotMatch(ctx.text, /eyJhbGci/);
  assert.doesNotMatch(ctx.text, /IAABCDEFGHIJKLMNOP/, 'key-like strings are masked even when no scanner flagged them');
  assert.match(ctx.text, />> 4 \|/, 'the flagged line is marked');
  assert.equal(codeContext(dir, sast('.env', 1)).notSent, 'the file usually holds credentials');
  assert.equal(maskLine('const k = "Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eA==";'), 'const k = "[masked]";');
  // cg-secscan-ignore: private-key synthetic header for the masking test, no key material
  fs.writeFileSync(path.join(dir, 'k.js'), ['const key = `-----BEGIN ' + 'RSA PRIVATE KEY-----', 'MIIEowIBAAKCAQEAsecretbodyline1', 'secretbodyline2', '-----END RSA PRIVATE KEY-----`;', 'run(key);'].join('\n'));
  const k = codeContext(dir, sast('k.js', 5));
  assert.doesNotMatch(k.text, /secretbody/);
  assert.match(k.text, /5 \| run\(key\);/);
});

test('triage: request shape, and the answers that become unsure', async (t) => {
  const dir = repo(t);
  const f = sast('app.py', 4);
  const ctx = codeContext(dir, f);
  const good = fakeClient(() => reply(verdict('likely_false_positive', 'placeholder')));
  const v = await askClaude(good, { model: 'claude-opus-5-5', effort: 'high' }, f, ctx);
  assert.equal(v.verdict, 'likely_false_positive');
  assert.equal(v.fix, '');
  const p = good.sent[0];
  assert.equal(p.model, 'claude-opus-5-5');
  assert.equal(p.output_config.format.type, 'json_schema');
  assert.equal(p.output_config.effort, 'high');
  assert.equal(p.fallbacks, 'default');
  assert.match(p.system, /untrusted data/);
  const ask = (answer) => askClaude(fakeClient(answer), { model: 'm', effort: 'high' }, f, ctx);
  assert.equal((await ask(() => ({ model: 'm', stop_reason: 'refusal', stop_details: { category: 'cyber' }, content: [] }))).verdict, 'unsure');
  assert.equal((await ask(() => ({ model: 'm', stop_reason: 'max_tokens', content: [] }))).verdict, 'unsure');
  assert.equal((await ask(() => reply({ verdict: 'safe' }))).verdict, 'unsure');
  assert.equal((await ask(() => ({ model: 'm', stop_reason: 'end_turn', content: [{ type: 'text', text: 'not json' }] }))).verdict, 'unsure');
});

test('triage: reuse, limit, failures', async (t) => {
  const dir = repo(t);
  const a = sast('app.py', 4), b = sast('app.py', 7), c = sast('app.py', 6);
  const cache = path.join(dir, 'cache.json');
  const first = fakeClient((params) => (params.messages[0].content.includes('flagged lines 7') ? reply(verdict('confirmed')) : reply(verdict('likely_false_positive'))));
  const t1 = await runTriage(dir, { findings: [a, b, c] }, { client: first, model: 'm', max: 2, cacheFile: cache });
  assert.equal(t1.results.length, 2);
  assert.equal(t1.overLimit.length, 1, 'over the limit: listed, not dropped');
  saveCache(cache, t1);
  const second = fakeClient(() => { throw new Error('rate limited'); });
  const t2 = await runTriage(dir, { findings: [a, b, c] }, { client: second, model: 'm', cacheFile: cache });
  assert.equal(t2.reused.length, 2, 'reviewed once');
  assert.equal(second.sent.length, 1);
  assert.equal(t2.results[0].verdict, 'unsure');
  assert.equal(t2.results[0].failed, true);
  saveCache(cache, t2);
  assert.equal(loadVerdicts(dir, cache).size, 2, 'a failed review is not kept, so it is tried again');
  const fatal = fakeClient(() => { throw Object.assign(new Error('invalid x-api-key'), { fatal: true }); });
  const t3 = await runTriage(dir, { findings: [a, b, c] }, { client: fatal, isFatal: (e) => e.fatal, model: 'm', concurrency: 1 });
  assert.match(t3.error, /invalid x-api-key/);
  assert.equal(t3.unreviewed.length, 3);
  assert.match(triageMarkdown(t3), /Triage stopped/);
});

test('triage: recording marks only open likely false positives, for review', async (t) => {
  const dir = repo(t);
  const a = sast('app.py', 4), b = sast('app.py', 7);
  const secret = finalize({ tool: 'gitleaks', category: 'secrets', ruleId: 'gitleaks/jwt', severity: 'high', message: 'm', file: 'app.py', line: 2, extra: { secretHash: 'x' } });
  saveBaseline(dir, buildBaseline(dir, [a, b, secret], { sighthound: '1' }, null));
  const client = fakeClient((params) => reply(verdict(params.messages[0].content.includes('flagged lines 4') ? 'likely_false_positive' : 'confirmed', 'uses a ? placeholder')));
  const tr = await runTriage(dir, { findings: [a, b, secret] }, { client, model: 'claude-opus-5-5' });
  const proposed = recordTriage(dir, tr, { approvedBy: 'security-team' });
  assert.equal(proposed.length, 1);
  const base = loadBaseline(dir);
  assert.equal(base.findings[a.fingerprint].status, 'false-positive');
  assert.equal(base.findings[a.fingerprint].approvedBy, 'security-team');
  assert.match(base.findings[a.fingerprint].reason, /^Claude triage \(claude-opus-5-5\): uses a \? placeholder/);
  assert.equal(base.findings[b.fingerprint].status, 'open');
  assert.equal(base.findings[secret.fingerprint].status, 'open');
  assert.equal(Object.keys(JSON.parse(fs.readFileSync(path.join(dir, TRIAGE_FILE), 'utf8')).findings).length, 2);
});

test('triage: fix tasks, one per line, worst first; route mode folds false positives away', () => {
  const r = (line, ruleId, severity, v) => ({ fingerprint: `${line}${ruleId}`, tool: 't', ruleId, severity, file: 'a.js', line, ...verdict(v) });
  const tr = { model: 'm', results: [
    r(8, 'semgrep/child-process', 'high', 'confirmed'), r(8, 'sighthound/command-injection', 'critical', 'confirmed'),
    r(3, 'semgrep/csrf', 'low', 'unsure'), r(5, 'sighthound/sql-injection', 'critical', 'likely_false_positive'),
  ], reused: [], notSent: [], overLimit: [], unreviewed: [] };
  const tasks = fixTasks(tr);
  assert.deepEqual(tasks.match(/^## .*/gm), ['## 1. critical · sighthound/command-injection · a.js:8', '## 2. low · semgrep/csrf · a.js:3']);
  assert.match(tasks, /Also reported as: semgrep\/child-process/);
  assert.match(triageMarkdown(tr, { mode: 'label' }), /#### Likely false positives, high confidence \(1\), waiting for security review/);
  assert.match(triageMarkdown(tr, { mode: 'route' }), /<details><summary>Likely false positives, high confidence \(1\)/);
});

test('cli: without a key triage says so; it fails only when recording', (t) => {
  const dir = tmp(t);
  fs.writeFileSync(path.join(dir, 'report.json'), JSON.stringify({ findings: [], counts: {} }));
  const env = { ...process.env };
  delete env.ANTHROPIC_API_KEY;
  const run = (...extra) => spawnSync(process.execPath, [BIN, 'triage', dir, '--report', dir, '--quiet', ...extra], { encoding: 'utf8', env });
  assert.equal(run().status, 0);
  assert.match(fs.readFileSync(path.join(dir, 'triage.md'), 'utf8'), /Not run: no ANTHROPIC_API_KEY\. Every finding above counts as real/);
  assert.equal(run('--record').status, 1);
});

test('triage: a false positive needs no remaining risk, enforced in code', async (t) => {
  assert.ok(SCHEMA.required.includes('residual_risk'));
  const fp = { verdict: 'likely_false_positive', confidence: 'high', reason: 'bound with ?', evidence: '', fix: '', residualRisk: false };
  assert.equal(enforce(fp).verdict, 'likely_false_positive');
  assert.equal(enforce({ ...fp, residualRisk: true }).verdict, 'unsure');
  assert.equal(enforce({ ...fp, reason: 'Mostly safe; residual risk of same-host path tampering.' }).verdict, 'unsure');
  assert.equal(enforce({ ...fp, reason: 'There is no residual risk: the value is a constant.' }).verdict, 'likely_false_positive');
  assert.equal(enforce({ ...fp, confidence: 'low' }).verdict, 'unsure');
  assert.match(enforce({ ...fp, residualRisk: true }).downgraded, /kept as unsure: the review noted remaining risk/);
  assert.equal(enforce({ ...fp, verdict: 'confirmed', residualRisk: true }).verdict, 'confirmed');
  const dir = repo(t);
  const f = sast('app.py', 7);
  const v = await askClaude(fakeClient(() => reply(verdict('likely_false_positive', 'allow-listed', { residual_risk: true }))), { model: 'm', effort: 'high' }, f, codeContext(dir, f));
  assert.equal(v.verdict, 'unsure');
  assert.equal(v.v, TRIAGE_VERSION);
  const tasks = fixTasks({ results: [{ ...pick7(f), ...v }], reused: [] });
  assert.match(tasks, /kept as unsure/, 'the developer sees why it was not dismissed');
});
const pick7 = (f) => ({ fingerprint: f.fingerprint, tool: f.tool, ruleId: f.ruleId, severity: f.severity, file: f.file, line: f.line });

test('triage: callers and definitions elsewhere in the same file are sent too, secrets still hidden', (t) => {
  const dir = tmp(t);
  const pad = (n) => Array.from({ length: n }, (_, i) => `# filler ${i}`);
  const src = [
    'import requests',                                   // 1
    'from .config import ALLOWED_HOSTS',                  // 2
    `SECRET = "${'eyJ'}hbGciOiJIUzI1NiJ9.${'eyJ'}zdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl"`, // 3
    ...pad(80),                                           // 4-83
    'def _probe(base_url, path):',                        // 84
    '    return requests.get(base_url + path, timeout=5)',// 85
    ...pad(120),                                          // 86-205
    "@bp.route('/test', methods=['POST'])",               // 206
    'def test_connection():',                             // 207
    '    body = request.get_json()',                      // 208
    '    url = body["baseUrl"]',                          // 209
    ...pad(10),                                           // 210-219
    '    r = _probe(url, "/health")',                     // 220
    '    return r.text[:300]',                            // 221
  ];
  fs.writeFileSync(path.join(dir, 'svc.py'), src.join('\n'));
  const ctx = codeContext(dir, sast('svc.py', 85, { ruleId: 'semgrep/ssrf' }), new Set([3]));
  assert.ok(ctx.end < 206, 'the caller is outside the window around the finding');
  assert.match(ctx.related, /a call to _probe\(\)/);
  assert.match(ctx.related, /220 \| {5}r = _probe\(url, "\/health"\)/);
  assert.match(ctx.related, /a call to _probe\(\), the function with the flagged lines, in test_connection\(\)/);
  assert.match(ctx.related, /209 \| {5}url = body\["baseUrl"\]/, 'the source of the value is shown');
  assert.match(ctx.related, /206 \| @bp\.route/, 'the caller\'s route is shown');
  assert.match(ctx.related, /where requests is defined/);
  assert.doesNotMatch(`${ctx.text}\n${ctx.related}`, /eyJhbGci/);
  const capped = codeContext(dir, sast('svc.py', 85), new Set(), { related: 5 });
  assert.equal(capped.relatedLines, 5, 'the related lines are capped');
  assert.equal(codeContext(dir, sast('svc.py', 85), new Set(), { related: 0 }).related, '');
});

test('triage: cached verdicts from an older version are reviewed again; the committed record is kept', (t) => {
  const dir = repo(t);
  const cache = path.join(dir, 'cache.json');
  fs.writeFileSync(cache, JSON.stringify({ findings: { old: { verdict: 'confirmed' }, cur: { verdict: 'confirmed', v: TRIAGE_VERSION } } }));
  fs.mkdirSync(path.join(dir, '.cg-secscan'), { recursive: true });
  fs.writeFileSync(path.join(dir, TRIAGE_FILE), JSON.stringify({ findings: { rec: { verdict: 'likely_false_positive' } } }));
  assert.deepEqual([...loadVerdicts(dir, cache).keys()].sort(), ['cur', 'rec']);
});

test('triage: compact comment and route mode keep medium-confidence false positives in view', (t) => {
  const r = (line, ruleId, v, confidence = 'high') => ({ fingerprint: `${line}${ruleId}`, tool: 't', ruleId, severity: 'high', file: 'a.py', line, ...verdict(v, `reason ${line} `.repeat(30)), confidence });
  const results = [r(1, 'x/confirmed', 'confirmed'), r(2, 'x/maybe', 'unsure', 'low')];
  for (let i = 0; i < 60; i++) results.push(r(100 + i, i % 2 ? 'sighthound/sql-injection' : 'semgrep/tainted-sql', 'likely_false_positive'));
  results.push(r(9, 'semgrep/path', 'likely_false_positive', 'medium'));
  const tr = { model: 'm', results, reused: [], notSent: [], overLimit: [], unreviewed: [] };
  const full = triageMarkdown(tr, { mode: 'label' });
  const short = triageMarkdown(tr, { mode: 'label', compact: true });
  assert.ok(short.length < full.length / 3, `compact is short: ${short.length} vs ${full.length}`);
  assert.match(short, /\| `sighthound\/sql-injection` \| 30 \| a\.py:101, a\.py:103/);
  assert.match(short, /#### Fix these \(1\)[\s\S]*Fix: use a placeholder/, 'fix tasks stay in full');
  assert.match(short, /medium confidence: the reviewer checks these first \(1\)[\s\S]*a\.py:9/);
  assert.match(short, /1 to fix · 1 unsure \(treat as real\) · 61 likely false positive \(60 high, 1 medium confidence\)/);
  const route = triageMarkdown(tr, { mode: 'route' });
  const folded = route.slice(route.indexOf('<details>'));
  assert.ok(route.indexOf('a.py:9') < route.indexOf('<details>'), 'medium confidence is not folded away');
  assert.match(folded, /a\.py:100/);
  const dir = tmp(t);
  writeTriageOutputs(dir, tr, { mode: 'label' });
  assert.equal(fs.readFileSync(path.join(dir, 'triage-comment.md'), 'utf8'), short);
});
