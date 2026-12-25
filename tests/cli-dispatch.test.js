import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cg-secscan.js');

const run = (args, cwd) => {
  try {
    return execFileSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return `${e.stdout || ''}${e.stderr || ''}`;
  }
};

// cg-workspace has a tools/ directory. Before this was fixed, "tools status" there was
// parsed as "scan ./tools", so CI installed nothing and gitleaks never ran -- under a
// green tick. The repository being scanned must never change which command runs.
test('a directory named like a command does not hijack the command', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-dispatch-'));
  for (const name of ['tools', 'scan', 'deps', 'init', 'detect', 'baseline', 'hook']) {
    mkdirSync(path.join(dir, name));
  }
  writeFileSync(path.join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}');

  const out = run(['tools', 'status'], dir);
  assert.match(out, /tools dir:/, '"tools status" must report tool status, not scan ./tools');
  assert.doesNotMatch(out, /new, \d+ baseline/, 'a scan summary here means the command was hijacked');
});

test('an explicit path still scans that path', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-dispatch-'));
  mkdirSync(path.join(dir, 'tools'));
  writeFileSync(path.join(dir, 'tools', 'a.js'), 'const x = 1;\n');
  const out = run(['scan', 'tools', '--no-baseline', '--only', 'nothing', '--quiet'], dir);
  assert.doesNotMatch(out, /tools dir:/, 'scan with a path argument must still scan');
});

test('--version and --help are not affected by a directory of that name', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cg-dispatch-'));
  mkdirSync(path.join(dir, 'version'));
  assert.match(run(['version'], dir), /^\d+\.\d+\.\d+/);
});

