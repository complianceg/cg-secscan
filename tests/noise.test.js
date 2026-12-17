import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { looksLikeRecordId } from '../src/identifiers.js';
import { parse, historyOnly } from '../src/adapters/gitleaks.js';
import { finalize } from '../src/findings.js';
import { groupByPackage } from '../src/supplychain.js';
import { parseYarnLock, yarnUsage } from '../src/yarnlock.js';
import { which, IS_WIN } from '../src/util.js';

const ID = randomUUID();
const OPAQUE = randomBytes(15).toString('hex');
const check = (over = {}) => {
  const line = over.line ?? `key: '${ID}'`;
  const secret = over.secret ?? ID;
  return looksLikeRecordId({
    ruleId: 'generic-api-key', file: 'src/roles.ts', match: line, secret,
    readText: () => `export const ROLE = {\n  ${line},\n  name: 'Platform Administrator'\n};`, ...over,
  });
};

test('record ids: a UUID in a plain key field is recognised', () => {
  assert.equal(check(), true);
  assert.equal(check({ line: `"key": "${ID}"`, file: 'docs/record-type.json' }), true);
});

test('record ids: other shapes do not get the label', () => {
  const cases = {
    'credential field': { line: `apiKey: '${ID}'` },
    'other field name': { line: `instanceKey: '${ID}'` },
    'npm token is also a UUID': { line: `//npm.example.com/:_authToken=${ID}`, file: 'app/.npmrc' },
    'env file': { line: `key=${ID}`, file: '.env' },
    'settings file': { line: `"key": "${ID}"`, file: 'src/appsettings.json' },
    'not a UUID': { secret: OPAQUE, line: `key: '${OPAQUE}'` },
    'provider-specific rule': { ruleId: 'stripe-access-token' },
    'credential words nearby': { readText: () => `const auth = { header: 'x-api-key',\n  key: '${ID}' };` },
    'same value used as a credential further down': { readText: () => `key: '${ID}'\n${' '.repeat(500)}\nconst token = '${ID}';` },
    'file content unavailable': { readText: () => null },
  };
  for (const [name, over] of Object.entries(cases)) assert.equal(check(over), false, name);
});

test('record ids are only labelled: same severity, still new', () => {
  const [f] = parse([{ RuleID: 'generic-api-key', File: 'a.ts', StartLine: 1, Match: `key: '${ID}'`, Secret: ID }], os.tmpdir(), { readText: () => `key: '${ID}'` }).map(finalize);
  assert.equal(f.extra.possibleRecordId, true);
  assert.equal(f.severity, 'high');
  assert.equal(f.status, 'new');
  assert.ok(!JSON.stringify(f).includes(ID));
});

test('gitleaks: the hash ignores line endings, so a Windows baseline matches Linux CI', () => {
  const row = (Secret) => ({ RuleID: 'private-key', File: 'k.ts', StartLine: 1, Match: Secret, Secret });
  const [a] = parse([row('BEGIN\r\nabc\r\nEND')], os.tmpdir()).map(finalize);
  const [b] = parse([row('BEGIN\nabc\nEND')], os.tmpdir()).map(finalize);
  assert.equal(a.fingerprint, b.fingerprint);
});

test('gitleaks: history adds only what the tree lacks, once per secret and file', () => {
  const row = (Secret, File, Commit) => ({ RuleID: 'x', File, Commit, StartLine: 1, Match: Secret, Secret });
  const tree = parse([row('live', 'a.js')], os.tmpdir());
  const past = parse([row('live', 'a.js', 'c1'), row('gone', 'b.js', 'c1'), row('gone', 'b.js', 'c2')], os.tmpdir());
  const out = historyOnly(past, tree);
  assert.equal(out.length, 1);
  assert.equal(out[0].file, 'b.js');
  assert.equal(out[0].extra.commits, 2);
  assert.equal(out[0].extra.historyOnly, true);
});

test('packages: advisories collapse to one row with the version that clears them', () => {
  const adv = (id, pkg, severity, fixedIn) => finalize({ tool: 'osv-scanner', category: 'supply-chain', ruleId: `osv/${id}`, severity, message: 'm', file: 'yarn.lock', extra: { package: pkg, version: '1.0.0', fixedIn } });
  const out = groupByPackage([adv('A', 'b', 'high', '1.2.0'), adv('B', 'a', 'high', '1.9.0'), adv('C', 'a', 'critical', '1.10.0'), adv('D', 'a', 'low', null)]);
  assert.deepEqual(out.map((p) => p.package), ['a', 'b'], 'worst first');
  assert.equal(out[0].upgradeTo, '1.10.0', 'compared as numbers');
  assert.equal(out[0].unfixed, 1);
  assert.equal(out[0].total, 3);
});

test('yarn: direct and dev-only packages are told apart', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-yarn-'));
  fs.mkdirSync(path.join(dir, 'modules', 'm'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ devDependencies: { tool: '^1.0.0' } }));
  fs.writeFileSync(path.join(dir, 'modules', 'm', 'package.json'), JSON.stringify({ dependencies: { '@s/app': '1.0.0' } }));
  fs.writeFileSync(path.join(dir, 'yarn.lock'), `# yarn lockfile v1

"@s/app@1.0.0":
  version "1.0.0"
  dependencies:
    shared "^2.0.0"

only-tool@^3.0.0:
  version "3.1.0"

shared@^2.0.0, shared@^2.1.0:
  version "2.1.0"

tool@^1.0.0:
  version "1.5.0"
  dependencies:
    only-tool "^3.0.0"
    shared "^2.1.0"
`);
  const u = yarnUsage(path.join(dir, 'yarn.lock'));
  assert.deepEqual(u.get('@s/app@1.0.0'), { direct: true, dev: false });
  assert.deepEqual(u.get('tool@1.5.0'), { direct: true, dev: true });
  assert.deepEqual(u.get('only-tool@3.1.0'), { direct: false, dev: true });
  assert.deepEqual(u.get('shared@2.1.0'), { direct: false, dev: false }, 'shared with production');
  assert.equal(parseYarnLock('__metadata:\n  version: 8\n').size, 0, 'berry format is left alone');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('which: can skip placeholder executables', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-which-'));
  const exe = path.join(dir, IS_WIN ? 'fake-tool.exe' : 'fake-tool');
  fs.writeFileSync(exe, '');
  assert.equal(which('fake-tool', [dir])?.toLowerCase(), exe.toLowerCase());
  assert.equal(which('fake-tool', [dir], { skip: /cg-secscan-which-/ }), null);
  fs.rmSync(dir, { recursive: true, force: true });
});
