import fs from 'node:fs';
import path from 'node:path';
import { run, relPosix, sha256, gitShow } from '../util.js';
import { tempDir } from '../exec.js';
import { resolveTool } from '../tools.js';
import { looksLikeRecordId } from '../identifiers.js';

export const name = 'gitleaks';
export const category = 'secrets';
export const mandatory = true;

export function applies() { return true; }

export function available() {
  const r = resolveTool('gitleaks');
  return r.path ? { ok: true, bin: r.path } : { ok: false, reason: r.reason };
}

export function version(bin) {
  const r = run(bin, ['version']);
  return ((r.stdout + r.stderr).match(/\d+\.\d+\.\d+/) || [null])[0];
}

/**
 * mode.hook: staged changes only. Otherwise the files in scope, plus git history: all of it when
 * gitleaks.history is on for this mode, or just the branch's own commits when only changed files
 * are scanned. History alone is not enough: gitleaks' git mode reads diffs and can miss a secret
 * that is sitting in the tree today.
 */
export async function scan({ root, repoRoot = root, scope, bin, config, mode, detect, exec, history = null }) {
  const readText = fileReader(root, repoRoot);
  if (mode === 'hook' && detect.hasGit) {
    const r = await leaks(exec, repoRoot, bin, ['git', '--pre-commit', '--staged']);
    return { findings: parse(r.rows, repoRoot, { readText }), error: r.error };
  }
  const tree = await leaks(exec, root, bin, ['dir']);
  const findings = parse(tree.rows, root, { readText });
  const errors = [tree.error];
  const wantHistory = history ?? (mode === 'ci' ? config.gitleaks?.history?.ci : config.gitleaks?.history?.local);
  const range = scope?.from ? [`--log-opts=${scope.from}..HEAD`] : [];
  if (detect.hasGit && (range.length || (wantHistory && scope?.kind !== 'staged'))) {
    const past = await leaks(exec, repoRoot, bin, ['git', ...range]);
    errors.push(past.error);
    findings.push(...historyOnly(parse(past.rows, repoRoot, { readText }), findings));
  }
  // a secret that only lives in history can only be called gone after reading all of it
  const allHistory = detect.hasGit && !range.length && !!wantHistory;
  return { findings, allHistory, error: errors.filter(Boolean).join('; ') || undefined };
}

async function leaks(exec, root, bin, command) {
  const { dir, remove } = tempDir('cg-secscan-gitleaks-');
  const report = path.join(dir, 'report.json'); // holds raw secrets: private dir, always removed
  try {
    const r = await exec(bin, [...command, '--report-format', 'json', '--report-path', report, '--exit-code', '0', '--no-banner', '--no-color', '.'], { cwd: root });
    if (r.error) return { rows: [], error: r.error.message };
    const failed = r.status !== 0 ? r.stderr.trim().slice(0, 300) || `exit ${r.status}` : undefined;
    if (!fs.existsSync(report)) return { rows: [], error: failed || 'no report written' };
    return { rows: JSON.parse(fs.readFileSync(report, 'utf8') || '[]'), error: failed };
  } catch (e) {
    return { rows: [], error: `bad report: ${e.message}` };
  } finally {
    try { remove(); } catch { /* a stopped gitleaks can still hold it: removed at exit */ }
  }
}

function fileReader(root, repoRoot) {
  const cache = new Map();
  // a history row is judged against the file as it was in that commit
  return (rel, commit) => {
    const key = `${commit || ''}:${rel}`;
    if (!cache.has(key)) {
      let text = null;
      try { text = commit ? gitShow(repoRoot, commit, rel) : fs.readFileSync(path.join(root, rel), 'utf8'); } catch { /* unreadable */ }
      cache.set(key, text);
    }
    return cache.get(key);
  };
}

/** History rows not already found in the tree, one per secret and file however many commits carry it. */
export function historyOnly(past, current) {
  const id = (f) => `${f.ruleId}|${f.file}|${f.extra.secretHash}`;
  const inTree = new Set(current.map(id));
  const out = new Map();
  for (const f of past) {
    if (inTree.has(id(f))) continue;
    const seen = out.get(id(f));
    if (seen) { seen.extra.commits++; continue; }
    f.extra.historyOnly = true;
    f.extra.commits = 1;
    f.message = `[git history] ${f.message}`;
    out.set(id(f), f);
  }
  return [...out.values()];
}

function redact(s) {
  const t = String(s || '');
  if (t.length <= 8) return '****';
  return t.slice(0, 4) + '…' + t.slice(-2);
}

export function parse(arr, root, { readText = () => null } = {}) {
  return (arr || []).map((l) => ({
    tool: name,
    category,
    ruleId: `gitleaks/${l.RuleID}`,
    severity: 'high',
    message: `${l.Description || l.RuleID} in ${relPosix(root, l.File)}${l.Commit ? ` (commit ${String(l.Commit).slice(0, 8)})` : ''}: ${redact(l.Secret)}`,
    file: relPosix(root, l.File),
    line: l.StartLine || null,
    endLine: l.EndLine || null,
    snippet: null, // never carry the secret
    cwe: 'CWE-798',
    extra: {
      // line endings differ between a Windows checkout and CI; the hash must not
      secretHash: sha256(String(l.Secret || '').replace(/\r\n/g, '\n')).slice(0, 16),
      commit: l.Commit || null,
      author: l.Author || null,
      entropy: l.Entropy ?? null,
      redacted: redact(l.Secret),
      ...(looksLikeRecordId({ ruleId: l.RuleID, file: relPosix(root, l.File), match: l.Match, secret: l.Secret, readText: () => readText(relPosix(root, l.File), l.Commit) }) ? { possibleRecordId: true } : {}),
    },
  }));
}
