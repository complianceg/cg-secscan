import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { resolveScope, copyScope } from '../src/scope.js';
import { runScan } from '../src/scan.js';
import { ADAPTERS } from '../src/adapters/index.js';
import { coverage } from '../src/adapters/semgrep.js';
import { resolveTool } from '../src/tools.js';
import { toMarkdown, toText } from '../src/report.js';
import { buildBaseline, saveBaseline } from '../src/baseline.js';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cg-secscan.js');
const git = (dir, ...a) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
const write = (dir, f, text) => { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), text); };

/** A repo with `main`, and a branch checked out that changes b.js and adds "new file.js". */
function repo(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-scope-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'config', 'core.autocrlf', 'false');
  write(dir, 'a.js', 'a\n'); write(dir, 'b.js', 'b\n'); write(dir, 'gone.js', 'x\n');
  git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'one');
  git(dir, 'checkout', '-qb', 'feature');
  write(dir, 'b.js', 'b2\n'); write(dir, 'sub/new file.js', 'n\n'); fs.rmSync(path.join(dir, 'gone.js'));
  git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'two');
  return dir;
}

/** Scan with a stand-in scanner that reports every line containing BAD in the folder it is given. */
async function scan(dir, opts = {}, adapter = {}) {
  const seen = [];
  const real = ADAPTERS.splice(0); // no mandatory scanner to miss: only the stand-in exists
  ADAPTERS.push({
    name: 'fake', category: 'sast', mandatory: true, applies: () => true, available: () => ({ ok: true, bin: 'fake' }), version: () => '1',
    scan: ({ root }) => {
      const findings = [];
      for (const f of fs.readdirSync(root, { recursive: true })) {
        const abs = path.join(root, f), file = String(f).split(path.sep).join('/');
        if (file.startsWith('.git') || file.startsWith('.cg-secscan') || !fs.statSync(abs).isFile()) continue;
        seen.push(file);
        fs.readFileSync(abs, 'utf8').split('\n').forEach((l, i) => { if (l.includes('BAD')) findings.push({ tool: 'fake', category: 'sast', ruleId: 'fake/bad', severity: 'high', message: 'm', file, line: i + 1, endLine: i + 1, snippet: null }); });
      }
      return { findings };
    },
    ...adapter,
  });
  try { return { r: await runScan(dir, { mode: 'ci', ...opts }), seen: seen.sort() }; } finally { ADAPTERS.splice(0, Infinity, ...real); }
}

test('scope changed: scanners are given only the files changed on the branch', async (t) => {
  const dir = repo(t);
  write(dir, 'untracked.js', 'u\n');
  const { r, seen } = await scan(dir, { scope: 'changed', base: 'main' });
  assert.deepEqual(seen, ['b.js', 'sub/new file.js', 'untracked.js']);
  assert.deepEqual(r.scope, { kind: 'changed', base: 'main', files: 3 });
  for (const out of [toText(r), toMarkdown(r)]) assert.match(out, /3 file\(s\) changed since main; the rest of the repository was not scanned/);
  assert.deepEqual((await scan(dir, {})).seen, ['a.js', 'b.js', 'sub/new file.js', 'untracked.js'], 'full reads everything');
});

test('scope changed: a problem outside the changed files is left to the full scan', async (t) => {
  const dir = repo(t);
  git(dir, 'checkout', '-q', 'main'); write(dir, 'a.js', 'BAD\n'); git(dir, 'commit', '-qam', 'old'); git(dir, 'checkout', '-q', 'feature'); git(dir, 'merge', '-q', 'main');
  assert.equal((await scan(dir, { scope: 'changed', base: 'main' })).r.ok, true);
  assert.equal((await scan(dir, {})).r.ok, false);
});

test('scope changed: an unusable base is an error, never an empty passing scan', async (t) => {
  const dir = repo(t);
  await assert.rejects(scan(dir, { scope: 'changed', base: 'no-such-branch' }), /"no-such-branch" is not a known branch/);
  git(dir, 'checkout', '-q', '--orphan', 'alone'); git(dir, 'commit', '-qm', 'alone');
  await assert.rejects(scan(dir, { scope: 'changed', base: 'main' }), /share no history/);
  assert.throws(() => resolveScope(dir, { scope: 'changd' }), /unknown scope/);
  assert.throws(() => resolveScope(dir, { scope: 'full', base: 'main' }), /only applies/);
  assert.equal(spawnSync(process.execPath, [BIN, 'scan', '--scope', 'changed', '--base', 'nope', '--quiet'], { cwd: dir }).status, 2);
});

test('scope changed: no changed files says so instead of PASS', async (t) => {
  const dir = repo(t);
  const { r } = await scan(dir, { scope: 'changed', base: 'HEAD' });
  assert.match(toText(r), /NOTHING TO SCAN/);
  assert.doesNotMatch(toText(r), /PASS/);
});

test('scope staged: the staged version is read, not the one on disk', (t) => {
  const dir = repo(t);
  write(dir, 'b.js', 'staged\n'); git(dir, 'add', 'b.js'); write(dir, 'b.js', 'edited again\n');
  const copy = copyScope(dir, resolveScope(dir, { scope: 'staged' }));
  assert.equal(fs.readFileSync(path.join(copy.dir, 'b.js'), 'utf8'), 'staged\n');
  assert.ok(!fs.existsSync(path.join(copy.dir, 'a.js')));
  copy.remove();
  assert.ok(!fs.existsSync(copy.dir));
});

test('scope changed: a secret added and deleted again on the branch is still found', { skip: !resolveTool('gitleaks').path ? 'gitleaks needed' : false }, async (t) => {
  const dir = repo(t);
  write(dir, 'leak.js', `const clientSecret = '${randomBytes(20).toString('hex')}';\n`);
  git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'leak'); fs.rmSync(path.join(dir, 'leak.js')); git(dir, 'commit', '-qam', 'remove');
  const r = await runScan(dir, { mode: 'ci', only: ['gitleaks'], scope: 'changed', base: 'main' });
  assert.deepEqual(r.findings.map((f) => [f.file, f.extra.historyOnly]), [['leak.js', true]]);
});

async function accept(dir) {
  const { r } = await scan(dir, { useBaseline: false });
  saveBaseline(dir, buildBaseline(dir, r.findings, r.toolVersions));
}

test('baseline: the same bad line pasted somewhere else in the file is new', async (t) => {
  const dir = repo(t);
  write(dir, 'a.js', 'one\nBAD\n'); await accept(dir);
  write(dir, 'a.js', 'one\nBAD\ntwo\nBAD\n');
  const { r } = await scan(dir);
  assert.equal(r.counts.new, 1);
  assert.equal(r.ok, false);
  assert.match(toMarkdown(r), /Same code at lines 2, 4/);
});

test('baseline: findings without a snippet survive moving, but not changing, the code', async (t) => {
  const dir = repo(t);
  write(dir, 'a.js', 'one\n  BAD(x)\n'); await accept(dir);
  write(dir, 'a.js', 'new\nnew\none\n    BAD(x)\n');
  assert.equal((await scan(dir)).r.counts.new, 0, 'moved and re-indented');
  write(dir, 'a.js', 'one\n  BAD(y)\n');
  assert.equal((await scan(dir)).r.counts.new, 1, 'changed');
});

test('semgrep: unfinished rules are a failure, half-parsed files are a stated gap', async (t) => {
  const c = coverage({ errors: [
    { level: 'warn', type: 'Timeout', path: 'big.js', message: 'x' }, { level: 'warn', type: 'Timeout', path: 'big.js', message: 'x' },
    { level: 'warn', type: ['PartialParsing', []], path: 'odd.ts', message: 'x' },
  ] }, os.tmpdir());
  assert.match(c.error, /ran out of time or memory on 1 file\(s\): big\.js/);
  assert.deepEqual(c.partial, ['odd.ts']);
  assert.deepEqual(coverage({ errors: [] }, os.tmpdir()), { error: undefined, partial: [] });
  const { r } = await scan(repo(t), {}, { scan: () => ({ findings: [], partial: ['odd.ts'] }) });
  assert.match(toText(r), /1 file\(s\) were only partly read by fake/);
});
