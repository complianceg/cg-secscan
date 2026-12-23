import path from 'node:path';
import { readJson, exists } from './util.js';

export const CONFIG_FILE = '.cg-secscan.json';
export const STATE_DIR = '.cg-secscan';
export const BASELINE_FILE = path.join(STATE_DIR, 'baseline.json');
export const INVARIANTS_FILE = path.join(STATE_DIR, 'invariants.md');

export const DEFAULTS = {
  version: 1,
  // Mandatory on every scan, whatever is set here: semgrep, gitleaks, osv-scanner. If one is missing or
  // fails, the scan is INCOMPLETE, which fails the run in ci mode.
  // Additional, never affect the result: sighthound, npm-audit, pip-audit. "auto" runs them on full scans
  // when the repo looks like they apply, true on every scan, false never.
  adapters: { sighthound: 'auto', semgrep: 'auto', 'npm-audit': 'auto', 'osv-scanner': 'auto', 'pip-audit': 'auto', gitleaks: 'auto' },
  exclude: ['**/node_modules/**', '**/dist/**', '**/build/**', '**/coverage/**', '**/*.min.js', '**/vendor/**'],
  // Minimum severity of a NEW finding that fails the run, per mode.
  failOn: { local: 'none', ci: 'high', hook: 'none' },
  // The commit hook always fails on a new secret, whatever failOn.hook says.
  hookFailOnSecrets: true,
  // Scanners still running after this many minutes are stopped, which makes the scan INCOMPLETE.
  timeLimitMinutes: { changed: 10, full: 60 },
  // Days from when a problem is first accepted into the baseline until it is overdue; null = no due date.
  dueDays: { critical: 7, high: 30, medium: 90, low: null, info: null },
  // release-check stops on overdue findings from this severity up, and on a scan older than this.
  release: { failOn: 'high', maxReportAgeDays: 2 },
  // Suppressions: [{ tool?, rule?, path?, reason, expires? (YYYY-MM-DD) }]
  suppress: [],
  // configs: [] picks rule packs for the languages found (see suggestedSemgrep)
  semgrep: { configs: [], extraArgs: [] },
  gitleaks: { history: { local: false, ci: true } },
  // Claude triage (cg-secscan triage): advisory. mode "label" lists likely false positives with the rest; "route"
  // folds them away for the security reviewer. reviewer is recorded as approved-by on what a triage PR marks.
  triage: { model: 'claude-opus-5-5', effort: 'high', max: 40, mode: 'label', reviewer: '' },
  supplyChain: { registryMetadata: { local: false, ci: true }, allowedRegistryHosts: ['registry.npmjs.org'] },
};

export function loadConfig(root) {
  const file = path.join(root, CONFIG_FILE);
  const user = exists(file) ? readJson(file) : {};
  return deepMerge(structuredClone(DEFAULTS), user);
}

export function deepMerge(base, over) {
  if (Array.isArray(over)) return over.slice();
  if (over && typeof over === 'object') {
    const out = { ...(base && typeof base === 'object' && !Array.isArray(base) ? base : {}) };
    for (const [k, v] of Object.entries(over)) out[k] = deepMerge(out[k], v);
    return out;
  }
  return over === undefined ? base : over;
}
