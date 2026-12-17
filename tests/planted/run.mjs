import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { CASES } from './cases.mjs';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'bin', 'cg-secscan.js');
const SCANNERS = [...new Set(CASES.map((c) => c.by))];

/**
 * Plant every case in a temp git repo and run the real CLI on it in CI mode.
 * Returns { results: [{ id, group, by, expect, got, ok }], ran, notRun, failed }.
 */
export function runPlanted() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-planted-'));
  const git = (...a) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: 'ignore' });
  try {
    for (const c of CASES) {
      fs.mkdirSync(path.join(dir, path.dirname(c.file)), { recursive: true });
      fs.writeFileSync(path.join(dir, c.file), `${c.text}\n`);
    }
    git('init', '-q'); git('add', '-Af'); git('commit', '-qm', 'planted');
    for (const c of CASES.filter((x) => x.history)) fs.rmSync(path.join(dir, c.file));
    git('add', '-A'); git('commit', '-qm', 'remove');

    const r = spawnSync(process.execPath, [BIN, 'scan', dir, '--ci', '--quiet', '--format', 'json', '--only', SCANNERS.join(',')], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
    let report;
    try { report = JSON.parse(r.stdout); } catch { throw new Error(`scan gave no report (exit ${r.status}): ${r.stderr.slice(0, 500)}`); }
    // the same result twice means a scanner read a file twice
    const seen = new Set();
    const repeated = report.findings.filter((f) => { const k = `${f.fingerprint}|${f.line}|${f.endLine}|${f.message}`; return seen.has(k) || !seen.add(k); });
    const ran = new Set(report.toolRuns.filter((t) => t.ran).map((t) => t.tool));
    return {
      results: CASES.filter((c) => ran.has(c.by)).map((c) => judge(c, report.findings)),
      ran: [...ran],
      notRun: SCANNERS.filter((s) => !ran.has(s)),
      failed: [...report.toolRuns.filter((t) => t.ran && t.error).map((t) => `${t.tool}: ${t.error}`), ...repeated.map((f) => `${f.tool} reported ${f.ruleId} in ${f.file} twice`)],
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function judge(c, findings) {
  // only `new` counts: a finding that was suppressed is a finding nobody sees
  const hits = findings.filter((f) => f.status === 'new' && f.file === c.file && f.tool === c.by
    && (!c.package || f.extra.package === c.package)
    && (!c.rule || c.rule.test(f.ruleId)));
  const reported = hits.length > 0;
  const wanted = c.expect === 'found' || c.expect === 'noisy';
  return { id: c.id, group: c.group, by: c.by, expect: c.expect, got: reported ? 'reported' : 'not reported', ok: reported === wanted, rules: [...new Set(hits.map((f) => f.ruleId))] };
}
