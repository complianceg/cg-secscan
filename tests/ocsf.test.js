import test from 'node:test';
import assert from 'node:assert/strict';
import { toOcsfEvents, toOcsf } from '../src/ocsf.js';

const SUPPLY = {
  tool: 'osv-scanner', ruleId: 'GHSA-4mxg-3p6v-xgq3', severity: 'critical', category: 'supply-chain',
  status: 'new', fingerprint: 'abc123', message: 'passport-saml 3.2.4 is affected',
  file: 'app/yarn.lock', line: null, snippet: null, cwe: null,
  extra: { package: 'passport-saml', version: '3.2.4', ecosystem: 'npm', aliases: ['CVE-2025-54419'], fixedIn: '5.1.0', advisory: 'https://osv.dev/vulnerability/GHSA-4mxg-3p6v-xgq3', title: 'Signature verification bypass' },
};

const SECRET = {
  tool: 'gitleaks', ruleId: 'gitleaks/github-pat', severity: 'high', category: 'secrets',
  status: 'suppressed', suppressedBy: 'inline: test fixture', fingerprint: 'def456',
  message: 'GitHub PAT in config.js: ghp_...eg', file: 'config.js', line: 2,
  snippet: 'const token = "ghp_REALSECRETVALUE123"', cwe: null, extra: {},
};

test('a supply-chain finding becomes a 2002 event with its CVE and affected package', () => {
  const [e] = toOcsfEvents([SUPPLY], { cgSecscanVersion: '0.2.4', now: 1700000000000 });
  assert.equal(e.class_uid, 2002);
  assert.equal(e.category_uid, 2);
  assert.equal(e.type_uid, 200201);
  assert.equal(e.severity_id, 5, 'critical maps to 5');
  assert.equal(e.status_id, 1, 'new maps to New');
  assert.equal(e.vulnerabilities[0].cve.uid, 'CVE-2025-54419', 'CVE lifted out of aliases');
  assert.equal(e.vulnerabilities[0].affected_packages[0].name, 'passport-saml');
  assert.equal(e.vulnerabilities[0].affected_packages[0].fixed_in_version, '5.1.0');
  assert.equal(e.metadata.product.name, 'cg-secscan');
  assert.equal(e.metadata.log_provider, 'osv-scanner');
});

test('NO SNIPPET IS EVER EMITTED, so a secret value cannot reach the log pipeline', () => {
  const json = toOcsf([SECRET], { cgSecscanVersion: '0.2.4' });
  assert.ok(!json.includes('ghp_REALSECRETVALUE123'), 'the raw secret must not appear');
  assert.ok(!json.includes('snippet'), 'no snippet field at all');
  assert.ok(json.includes('config.js'), 'file and line still locate it');
});

test('baseline is reported as Other with the word itself, not forced into a nearer slot', () => {
  const [e] = toOcsfEvents([{ ...SUPPLY, status: 'baseline' }]);
  assert.equal(e.status_id, 99);
  assert.match(e.status_detail, /baseline/);
});

test('suppressed maps to Suppressed and keeps the reason', () => {
  const [e] = toOcsfEvents([SECRET]);
  assert.equal(e.status_id, 3);
  assert.equal(e.unmapped.suppressed_by, 'inline: test fixture');
});

test('output is newline-delimited: one event per line', () => {
  const json = toOcsf([SUPPLY, SECRET]);
  const lines = json.split('\n');
  assert.equal(lines.length, 2);
  for (const l of lines) assert.doesNotThrow(() => JSON.parse(l));
});

test('no findings yields an empty string rather than a stray newline', () => {
  assert.equal(toOcsf([]), '');
});
