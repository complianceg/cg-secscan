import path from 'node:path';
import { readJson, writeJson, exists, nowIso, gitHead, gitShow, matchesAny, SEVERITY_ORDER } from './util.js';
import { BASELINE_FILE, CONFIG_FILE, DEFAULTS } from './config.js';

/**
 * Baseline file: { version, createdAt, updatedAt, commit, tools: {name: version},
 *   findings: { [fingerprint]: { tool, ruleId, category, severity, file, line, message, addedAt,
 *     status, owner?, due?, reason?, approvedBy? } } }
 *
 * Being in the baseline means known, not fixed. Statuses:
 *   open            still to be fixed, by `due`
 *   accepted        a risk taken on purpose until `due`, when it counts as open again
 *   false-positive  checked, not a problem
 *   rotated         a secret that no longer works
 * Everything but open needs a reason and the name of who approved it.
 */
export const STATUSES = ['open', 'accepted', 'false-positive', 'rotated'];

export function loadBaseline(root) {
  const file = path.join(root, BASELINE_FILE);
  if (!exists(file)) return { version: 2, createdAt: null, updatedAt: null, commit: null, tools: {}, findings: {} };
  const b = readJson(file);
  b.findings = b.findings || {};
  return b;
}

export function saveBaseline(root, baseline) {
  writeJson(path.join(root, BASELINE_FILE), baseline);
}

const day = (d) => new Date(d).toISOString().slice(0, 10);
const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s));

function dueDate(severity, from, dueDays = DEFAULTS.dueDays) {
  const days = dueDays?.[severity];
  return typeof days === 'number' ? day(Date.parse(from) + days * 86400000) : null;
}

/** Why an entry cannot have the status it claims, or null. */
export function statusProblem(e) {
  if (!STATUSES.includes(e.status)) return `unknown status "${e.status}" (use ${STATUSES.join(', ')})`;
  if (e.due && !isDate(e.due)) return `due must be a date like 2027-01-31, not "${e.due}"`;
  if (e.status === 'open') return null;
  if (!e.reason || !e.approvedBy) return `"${e.status}" needs a reason and approved-by`;
  if (e.status === 'rotated' && e.category !== 'secrets') return '"rotated" is only for secrets';
  if (e.status === 'accepted' && e.category === 'secrets') return 'a secret cannot be accepted: rotate it, or mark it false-positive';
  if (e.status === 'accepted' && !e.due) return '"accepted" needs a due date for the next review';
  return null;
}

/**
 * Where an entry stands today. The file is edited by hand too, so anything that does not hold up
 * counts as open, and an entry from an older version gets its due date from when it was added.
 */
export function standing(entry, { dueDays, today = day(Date.now()) } = {}) {
  const e = { ...entry, status: entry.status || 'open' };
  const problem = statusProblem(e);
  if (problem) e.status = 'open';
  if (e.due && !isDate(e.due)) e.due = null;
  if (!e.due && e.status === 'open' && e.addedAt && !Number.isNaN(Date.parse(e.addedAt))) e.due = dueDate(e.severity, e.addedAt, dueDays);
  const overdue = ['open', 'accepted'].includes(e.status) && !!e.due && e.due < today;
  if (overdue) e.status = 'open';
  return { status: e.status, owner: e.owner || null, due: e.due || null, overdue, addedAt: e.addedAt || null, ...(problem ? { problem } : {}) };
}

/**
 * Mark findings that are already in the baseline. Mutates status. An open secret stays `new`: it goes
 * on failing the scan until someone rotates it or marks it a false positive. A possible record ID is
 * not known to be a secret, so it is tracked like any other finding.
 */
export function applyBaseline(findings, baseline, { dueDays } = {}) {
  for (const f of findings) {
    const entry = baseline.findings[f.fingerprint];
    if (f.status !== 'new' || !entry) continue;
    f.tracked = standing(entry, { dueDays });
    if (f.category === 'secrets' && !f.extra?.possibleRecordId && f.tracked.status === 'open') continue;
    f.status = 'baseline';
  }
  return findings;
}

/**
 * Replace the baseline with the current findings, keeping what people recorded on the old entries.
 * `unchecked`: fingerprints this scan could not have seen (its scanner failed, say), which stay.
 */
export function buildBaseline(root, findings, toolVersions, previous = null, { dueDays, unchecked = [] } = {}) {
  const now = nowIso();
  const out = {
    version: 2,
    createdAt: previous?.createdAt || now,
    updatedAt: now,
    commit: gitHead(root),
    tools: { ...(unchecked.length ? previous?.tools : {}), ...toolVersions },
    findings: {},
  };
  for (const fp of unchecked) if (previous?.findings?.[fp]) out.findings[fp] = previous.findings[fp];
  for (const f of findings) {
    if (f.status === 'suppressed' || f.extra?.gitignored) continue; // a local file is nobody else's baseline
    const prev = previous?.findings?.[f.fingerprint];
    const addedAt = prev?.addedAt || now;
    let due = prev?.due || dueDate(f.severity, addedAt, dueDays);
    // an advisory that was re-rated upwards gets the shorter deadline, counted from today
    if (prev && SEVERITY_ORDER[f.severity] > (SEVERITY_ORDER[prev.severity] ?? 0)) {
      const sooner = dueDate(f.severity, now, dueDays);
      if (sooner && (!due || sooner < due)) due = sooner;
    }
    out.findings[f.fingerprint] = {
      tool: f.tool, ruleId: f.ruleId, severity: f.severity, category: f.category,
      file: f.file, line: f.line, message: String(f.message || '').slice(0, 200),
      addedAt,
      status: prev?.status || 'open',
      ...(due ? { due } : {}),
      ...(prev?.owner ? { owner: prev.owner } : {}),
      ...(prev?.reason ? { reason: prev.reason } : {}),
      ...(prev?.approvedBy ? { approvedBy: prev.approvedBy } : {}),
    };
  }
  return out;
}

/** Change status, owner, due, reason or approvedBy on entries. All or nothing. */
export function setEntries(baseline, fingerprints, change) {
  const next = fingerprints.map((fp) => {
    const e = { ...baseline.findings[fp], status: baseline.findings[fp].status || 'open', ...change };
    if (change.status === 'open') { delete e.reason; delete e.approvedBy; }
    const problem = statusProblem(e);
    if (problem) throw new Error(`${fp.slice(0, 8)} ${e.ruleId} ${e.file || ''}: ${problem}`);
    return [fp, e];
  });
  for (const [fp, e] of next) baseline.findings[fp] = e;
  return next.length;
}

/**
 * Could this scan have reported `x` ({ tool, category, file }) if it were still there? Only then does its
 * absence mean it was fixed: its own scanner finished, on the whole tree, in a file it could read. A
 * deleted secret is still in history, so for secrets all of that has to be read as well.
 */
export function couldSee(report, x, root) {
  if (report.scope.kind !== 'full') return false;
  if (x.category !== 'secrets' && x.file && exists(root) && !exists(path.resolve(root, x.file))) return true; // the file is gone
  const run = report.toolRuns.find((t) => t.tool === x.tool && t.ran && !t.error);
  return !!run && !run.partial?.includes(x.file) && !(x.file && matchesAny(x.file, report.exclude || []))
    && (x.category !== 'secrets' || report.hasGit === false || !!run.allHistory);
}

/** Findings in the baseline that no longer occur (fixed or moved). */
export function resolvedSince(findings, baseline) {
  const seen = new Set(findings.map((f) => f.fingerprint));
  return Object.entries(baseline.findings).filter(([fp]) => !seen.has(fp)).map(([fp, v]) => ({ fingerprint: fp, ...v }));
}

/**
 * Every known problem in the repo, whatever this scan covered, so a scan of a few files cannot make
 * the rest look fixed. Leaves out what the same report already counts elsewhere.
 */
export function backlog(findings, baseline, resolved, { dueDays } = {}) {
  const elsewhere = new Set([...resolved.map((x) => x.fingerprint), ...findings.filter((f) => f.status !== 'baseline').map((f) => f.fingerprint)]);
  const out = { open: 0, overdue: 0, unowned: 0, secrets: 0, accepted: 0, falsePositive: 0, rotated: 0, bySeverity: {}, overdueList: [] };
  for (const [fp, entry] of Object.entries(baseline.findings)) {
    if (elsewhere.has(fp)) continue;
    const s = standing(entry, { dueDays });
    if (s.status === 'accepted') { out.accepted++; continue; }
    if (s.status === 'false-positive') { out.falsePositive++; continue; }
    if (s.status === 'rotated') { out.rotated++; continue; }
    out.open++;
    out.bySeverity[entry.severity] = (out.bySeverity[entry.severity] || 0) + 1;
    if (!s.owner) out.unowned++;
    if (entry.category === 'secrets') out.secrets++;
    if (s.overdue) { out.overdue++; out.overdueList.push({ fingerprint: fp, severity: entry.severity, ruleId: entry.ruleId, file: entry.file, line: entry.line, owner: s.owner, due: s.due }); }
  }
  out.overdueList.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0) || a.due.localeCompare(b.due));
  return out;
}

/**
 * What a branch changes about its own gate. Accepting a finding in the same branch that adds it is
 * allowed, but never silently. Returns null when nothing changed.
 */
export function gateChanges(root, from) {
  if (!from) return null;
  const then = (file) => gitShow(root, from, `./${file.split(path.sep).join('/')}`);
  const parse = (text) => { try { return JSON.parse(text); } catch { return null; } };
  const before = parse(then(BASELINE_FILE))?.findings || {};
  const now = loadBaseline(root).findings;
  const rule = (e) => JSON.stringify([e.status || 'open', e.due || null, e.reason || null, e.approvedBy || null]);
  const out = {
    added: Object.keys(now).filter((fp) => !before[fp]).length,
    removed: Object.keys(before).filter((fp) => !now[fp]).length,
    edited: Object.keys(now).filter((fp) => before[fp] && rule(before[fp]) !== rule(now[fp])).length,
    config: JSON.stringify(parse(then(CONFIG_FILE))) !== JSON.stringify(exists(path.join(root, CONFIG_FILE)) ? readJson(path.join(root, CONFIG_FILE)) : null),
  };
  return out.added || out.removed || out.edited || out.config ? out : null;
}
