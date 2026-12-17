import { standing } from './baseline.js';
import { meetsThreshold } from './findings.js';
import { run } from './util.js';

/**
 * Can this be released? Looks at a full scan report together with the baseline as it is now, so marking a
 * finding after the scan counts. Returns { ok, reasons: [{ why, items }], notes }.
 */
export function releaseCheck(report, baseline, { root, config, now = Date.now() }) {
  const { failOn = 'high', maxReportAgeDays = 2 } = config.release || {};
  const reasons = [], notes = [];
  const stop = (why, items = []) => reasons.push({ why, items });

  if (report.scope?.kind !== 'full') stop('the report is not from a full scan');
  for (const x of report.incomplete || []) stop(`the scan was incomplete: ${x.tool} (${String(x.why).slice(0, 200)})`);
  const age = (now - Date.parse(report.finishedAt)) / 86400000;
  if (!(age <= maxReportAgeDays)) stop(`the scan is ${Math.floor(age)} days old, the limit is ${maxReportAgeDays}`);
  if (!baseline.updatedAt) stop('there is no baseline');
  if (report.commit) {
    const since = run('git', ['rev-list', '--count', `${report.commit}..HEAD`, '--', '.', ':(exclude).cg-secscan'], { cwd: root });
    if (since.status !== 0) stop('the scanned commit is not part of this branch');
    else if (Number(since.stdout) > 0) stop(`${since.stdout.trim()} commit(s) were added after the scan`);
  } else notes.push('this report does not say which commit was scanned');

  const mandatory = new Set(report.toolRuns.filter((t) => t.mandatory).map((t) => t.tool));
  const unsettled = [], unknown = [], overdue = [], seen = new Set();
  for (const f of report.findings) {
    if (seen.has(f.fingerprint) || f.status === 'suppressed' || f.extra?.gitignored) continue;
    seen.add(f.fingerprint);
    const entry = baseline.findings[f.fingerprint];
    const s = entry && standing(entry, { dueDays: config.dueDays });
    if (s && s.status !== 'open') continue;
    if (f.category === 'secrets' && !f.extra?.possibleRecordId) unsettled.push(f);
    else if (!mandatory.has(f.tool) || !meetsThreshold(f.severity, failOn)) continue;
    else if (!s) unknown.push(f);
    else if (s.overdue) overdue.push({ ...f, due: s.due, owner: s.owner });
  }
  if (unsettled.length) stop(`${unsettled.length} secret(s) not yet rotated or ruled out`, unsettled);
  if (unknown.length) stop(`${unknown.length} new finding(s) at ${failOn} or above`, unknown);
  if (overdue.length) stop(`${overdue.length} finding(s) at ${failOn} or above past their due date`, overdue);
  return { ok: reasons.length === 0, reasons, notes };
}
