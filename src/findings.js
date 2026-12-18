import fs from 'node:fs';
import path from 'node:path';
import { sha256, matchesAny, SEVERITY_ORDER } from './util.js';

/**
 * Unified finding:
 * { tool, ruleId, category: 'sast'|'secrets'|'supply-chain', severity, message,
 *   file (repo-relative posix) | null, line | null, endLine | null, snippet | null,
 *   cwe | null, extra: {}, fingerprint, status: 'new'|'baseline'|'suppressed', suppressedBy? }
 */

function normalizeSnippet(s) {
  return String(s || '').replace(/\s+/g, ' ').trim().slice(0, 400);
}

/**
 * Stable identity for a finding across edits elsewhere in the file:
 * SAST: tool + rule + file + the flagged code, whitespace normalised. Semgrep CE gives no snippet, so
 *   the code is read from the file (readCode); the line number is only used when that fails too.
 * Secrets: tool + rule + file + hash of the secret (never the secret itself). A scanner that does not
 *   give the secret (Semgrep) gets a hash of the flagged line instead, then the line number.
 * Supply chain: tool + vuln id + package + version + lockfile.
 */
export function fingerprint(f, code = null) {
  let key;
  if (f.category === 'supply-chain') {
    key = ['sc', f.tool, f.ruleId, f.extra?.package, f.extra?.version, f.file].join('|');
  } else if (f.category === 'secrets') {
    const lineHash = code?.trim() ? sha256(code.replace(/\s+/g, ' ').trim()).slice(0, 16) : null;
    key = ['sec', f.tool, f.ruleId, f.file, f.extra?.secretHash || lineHash || f.line].join('|');
  } else {
    // hashed first: it can contain a secret, and unlike a snippet it is never cut short
    const body = f.snippet ? normalizeSnippet(f.snippet) : code?.trim() ? sha256(code.replace(/\s+/g, ' ').trim()) : `L${f.line}`;
    key = ['sast', f.tool, f.ruleId, f.file, body].join('|');
  }
  return sha256(key).slice(0, 32);
}

export function finalize(f, code = null) {
  f.severity = f.severity || 'medium';
  f.extra = f.extra || {};
  f.fingerprint = fingerprint(f, typeof code === 'string' ? code : null);
  f.status = 'new';
  return f;
}

/** The flagged lines, for a code finding that came without a snippet, or a secret without its hash. Only ever hashed. */
export function readCode(root, f, cache) {
  const wanted = f.category === 'sast' ? !f.snippet : f.category === 'secrets' && !f.extra?.secretHash;
  if (!wanted || !f.file || !f.line) return null;
  if (!cache.has(f.file)) {
    let lines = null;
    try { lines = fs.readFileSync(path.join(root, f.file), 'utf8').split(/\r?\n/); } catch { /* unreadable */ }
    cache.set(f.file, lines);
  }
  return cache.get(f.file)?.slice(f.line - 1, f.endLine || f.line).join('\n') ?? null;
}

/**
 * The same code can be flagged several times in one file, e.g. one vulnerable line pasted into a
 * second route. Number the repeats, or accepting the first would accept every later copy unseen.
 * The first keeps its plain fingerprint. Which copy is the added one cannot be told from the code,
 * so the finding lists the lines of all of them.
 */
export function numberRepeats(findings) {
  const groups = new Map();
  for (const f of findings) {
    if (f.category !== 'sast') continue;
    if (!groups.has(f.fingerprint)) groups.set(f.fingerprint, []);
    groups.get(f.fingerprint).push(f);
  }
  for (const [fp, list] of groups) {
    if (list.length < 2) continue;
    list.sort((a, b) => (a.line || 0) - (b.line || 0));
    const lines = list.map((f) => f.line);
    list.forEach((f, i) => {
      f.extra.sameCodeAtLines = lines;
      if (i) f.fingerprint = sha256(`${fp}|repeat ${i + 1}`).slice(0, 32);
    });
  }
  return findings;
}

const INLINE_RE = /cg-secscan-ignore(?::\s*([\w./:-]+))?(?:\s+(.*))?/;

/** Inline suppression: a `cg-secscan-ignore[: rule-id] [reason]` comment on the finding line or the line above. */
export function inlineSuppression(root, f, cache) {
  if (!f.file || !f.line) return null;
  const abs = path.join(root, f.file);
  let lines = cache.get(abs);
  if (lines === undefined) {
    try { lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/); } catch { lines = null; }
    cache.set(abs, lines);
  }
  if (!lines) return null;
  for (const idx of [f.line - 1, f.line - 2]) {
    const text = lines[idx];
    if (!text) continue;
    const m = text.match(INLINE_RE);
    if (!m) continue;
    const rule = m[1];
    if (!rule || rule === f.ruleId || rule === f.tool || f.ruleId.endsWith('/' + rule)) {
      return { kind: 'inline', reason: (m[2] || '').trim() || 'inline cg-secscan-ignore', line: idx + 1 };
    }
  }
  return null;
}

/** Config suppression: matches on tool, rule (exact or suffix), and path glob; honours expiry. */
export function configSuppression(f, rules = [], today = new Date()) {
  for (const s of rules) {
    if (s.expires && new Date(s.expires) < today) continue;
    if (s.tool && s.tool !== f.tool) continue;
    if (s.rule && !(s.rule === f.ruleId || f.ruleId.endsWith('/' + s.rule))) continue;
    if (s.path && !(f.file && matchesAny(f.file, [s.path]))) continue;
    if (!s.tool && !s.rule && !s.path) continue; // an empty rule would suppress everything
    return { kind: 'config', reason: s.reason || 'suppressed by .cg-secscan.json', expires: s.expires || null };
  }
  return null;
}

export function applyExcludes(findings, excludeGlobs) {
  if (!excludeGlobs?.length) return findings;
  return findings.filter((f) => !(f.file && matchesAny(f.file, excludeGlobs)));
}

export function meetsThreshold(sev, threshold) {
  if (!threshold || threshold === 'none') return false;
  return (SEVERITY_ORDER[sev] ?? 0) >= (SEVERITY_ORDER[threshold] ?? 99);
}

export function sortFindings(a, b) {
  const d = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
  if (d) return d;
  return (a.file || '').localeCompare(b.file || '') || (a.line || 0) - (b.line || 0);
}
