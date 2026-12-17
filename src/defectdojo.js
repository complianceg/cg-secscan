import os from 'node:os';
import path from 'node:path';
import { readJson } from './util.js';
import { standing, couldSee } from './baseline.js';

const SCAN_TYPE = 'Generic Findings Import';
const SEVERITY = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

/** Where DefectDojo is. Environment first; scripts/dashboard.mjs writes the file for a local one. */
export function dojoSettings(env = process.env) {
  const saved = readJson(path.join(os.homedir(), '.cg-secscan', 'dashboard.json'), {});
  const url = (env.DEFECTDOJO_URL || saved.url || '').replace(/\/+$/, '');
  const token = env.DEFECTDOJO_TOKEN || (url === saved.url ? saved.token : null);
  if (!url || !token) throw new Error('set DEFECTDOJO_URL and DEFECTDOJO_TOKEN, or start a local DefectDojo with: node scripts/dashboard.mjs up');
  const u = new URL(url);
  if (u.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) throw new Error(`refusing to send findings and a token over ${u.protocol}// to ${u.hostname}: use https`);
  return { url, token };
}

const OPEN = { active: true, false_p: false, risk_accepted: false, out_of_scope: false, is_mitigated: false };
const FLAGS = {
  open: OPEN,
  accepted: { ...OPEN, active: false, risk_accepted: true },
  'false-positive': { ...OPEN, active: false, false_p: true },
  rotated: { ...OPEN, active: false, is_mitigated: true },
  suppressed: { ...OPEN, active: false, out_of_scope: true },
};

function title(f) {
  if (f.category === 'supply-chain') return `${f.extra?.package}@${f.extra?.version}: ${f.extra?.title || f.ruleId.split('/').pop()}`;
  const rule = f.ruleId.split(/[/.]/).pop().replace(/-/g, ' ');
  return f.category === 'secrets' ? `Secret (${rule}) in ${f.file}${f.extra?.historyOnly ? ' [git history]' : ''}` : `${rule} in ${f.file}`;
}

/**
 * One scanner's findings in DefectDojo's generic format. The same secret on several lines of a file is
 * one finding here, as it is in the baseline. Status, owner and due date come from the baseline.
 */
export function toDojo(report, tool, baseline, { dueDays } = {}) {
  const run = report.toolRuns.find((t) => t.tool === tool);
  const by = new Map();
  for (const f of report.findings) {
    if (f.tool !== tool || f.extra?.gitignored) continue;
    if (by.has(f.fingerprint)) by.get(f.fingerprint).lines.push(f.line); else by.set(f.fingerprint, { f, lines: [f.line] });
  }
  const findings = [...by].map(([fp, { f, lines }]) => {
    const entry = baseline.findings[fp];
    const s = entry ? standing(entry, { dueDays }) : { status: 'open', owner: null, due: null };
    const status = f.status === 'suppressed' ? 'suppressed' : s.status;
    // not even the masked form of a secret leaves the machine
    const message = f.extra?.redacted ? f.message.split(f.extra.redacted).join('(hidden)') : f.message;
    const flags = FLAGS[status];
    return {
      title: title(f).slice(0, 500),
      severity: SEVERITY[f.severity] || 'Info',
      description: [message, `Rule: ${f.ruleId}`, `Scanner: ${tool}`, lines.length > 1 ? `Lines: ${lines.join(', ')}` : '',
        status === 'suppressed' ? `Suppressed in the repository: ${f.suppressedBy}` : '',
        !['open', 'suppressed'].includes(status) ? `${status}: ${entry.reason} (approved by ${entry.approvedBy})` : '', `cg-secscan id: ${fp}`].filter(Boolean).join('\n\n'),
      ...(f.extra?.fixedIn ? { mitigation: `Upgrade ${f.extra.package} to ${f.extra.fixedIn} or later.`, fix_available: true, fix_version: String(f.extra.fixedIn).slice(0, 100) } : {}),
      ...(f.extra?.advisory ? { references: f.extra.advisory } : {}),
      date: (entry?.addedAt || report.startedAt).slice(0, 10),
      ...(s.due ? { planned_remediation_date: s.due } : {}),
      ...(f.cwe ? { cwe: Number(f.cwe.replace(/\D/g, '')) } : {}),
      file_path: f.file, ...(f.line ? { line: f.line } : {}),
      ...(f.category === 'supply-chain' ? { component_name: f.extra?.package, component_version: String(f.extra?.version || '').slice(0, 100) } : {}),
      ...(f.category === 'supply-chain' ? { vulnerability_ids: [f.ruleId.split('/').pop(), ...(f.extra?.aliases || [])] } : {}),
      unique_id_from_tool: fp, vuln_id_from_tool: f.ruleId.slice(0, 200), nb_occurences: lines.length,
      static_finding: true, dynamic_finding: false, verified: false,
      ...flags, ...(flags.is_mitigated ? { mitigated: report.finishedAt } : {}),
      tags: [run?.mandatory === false ? 'additional' : 'mandatory', f.category, s.owner ? `owner:${slug(s.owner)}` : 'no-owner',
        f.extra?.possibleRecordId ? 'possible-record-id' : '', f.extra?.historyOnly ? 'git-history' : '', f.extra?.dev ? 'dev-only' : '',
        s.overdue ? 'overdue' : '', status === 'suppressed' ? 'suppressed' : ''].filter(Boolean),
    };
  });
  return { name: tool, version: run?.version || undefined, findings };
}

const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9_.-]+/g, '-');

function client({ url, token }, fetchFn) {
  return async (method, at, body) => {
    const form = body instanceof FormData;
    const r = await fetchFn(`${url}/api/v2/${at}`, { method, headers: { authorization: `Token ${token}`, ...(body && !form ? { 'content-type': 'application/json' } : {}) }, body: body && !form ? JSON.stringify(body) : body, redirect: 'error' });
    const text = await r.text();
    if (!r.ok) throw new Error(`DefectDojo answered ${r.status} to ${method} ${at.split('?')[0]}: ${text.slice(0, 300)}`);
    return text ? JSON.parse(text) : null;
  };
}

async function findingsOf(call, test) {
  const out = [];
  for (let offset = 0; ; offset += 250) {
    const page = await call('GET', `findings/?test=${test}&limit=250&offset=${offset}&o=id`);
    out.push(...page.results);
    if (!page.next) return out;
  }
}

/**
 * Bring DefectDojo in line with a full scan. One test per scanner, so a scanner that did not run leaves
 * its findings alone. DefectDojo is never asked to close what is missing from the file: a finding is
 * closed only when this scan could have seen it. The baseline decides the status, so a status changed
 * in DefectDojo is set back. Ends by comparing the open count there with ours.
 */
export async function uploadReport(report, baseline, { root, product, settings, dueDays, fetchFn = fetch, log = () => {} }) {
  if (report.scope?.kind !== 'full') throw new Error(`only a full scan can be uploaded: this one covered ${report.scope?.files} ${report.scope?.kind} file(s), and everything else would look fixed`);
  const call = client(settings, fetchFn);
  const out = [];
  for (const run of report.toolRuns.filter((t) => t.ran)) {
    const doc = toDojo(report, run.tool, baseline, { dueDays });
    const form = new FormData();
    for (const [k, v] of Object.entries({
      scan_type: SCAN_TYPE, product_type_name: 'cg-secscan', product_name: product, engagement_name: 'Full scans', test_title: run.tool,
      auto_create_context: 'true', close_old_findings: 'false', minimum_severity: 'Info', version: run.version || '', ...(report.commit ? { commit_hash: report.commit } : {}),
    })) form.append(k, v);
    form.append('file', new Blob([JSON.stringify(doc)], { type: 'application/json' }), `${run.tool}.json`);
    const { test, test_id: testId = test, product_id: productId } = await call('POST', 'reimport-scan/', form);
    if (!out.length && productId) await call('PATCH', `products/${productId}/`, { enable_simple_risk_acceptance: true });

    const wanted = new Map(doc.findings.map((f) => [f.unique_id_from_tool, f]));
    const row = { tool: run.tool, product: productId, test: testId, sent: wanted.size, closed: 0, kept: 0, reset: 0 };
    for (const there of await findingsOf(call, testId)) {
      const want = wanted.get(there.unique_id_from_tool);
      if (want) {
        const change = difference(want, there);
        if (change) { await call('PATCH', `findings/${there.id}/`, change); row.reset++; }
      } else if (there.active) {
        const category = (there.tags || []).find((t) => ['sast', 'secrets', 'supply-chain'].includes(t));
        if (category && couldSee(report, { tool: run.tool, category, file: there.file_path }, root)) {
          await call('POST', `findings/${there.id}/close/`, { is_mitigated: true, note: `No longer found by ${run.tool} in the full scan of ${report.startedAt}${report.commit ? ` at ${report.commit.slice(0, 8)}` : ''}.` });
          row.closed++;
        } else row.kept++;
      }
    }
    const expected = doc.findings.filter((f) => f.active).length + row.kept;
    row.open = (await findingsOf(call, testId)).filter((f) => f.active).length;
    if (row.open !== expected) throw new Error(`DefectDojo shows ${row.open} open ${run.tool} finding(s) for ${product}, but the scan has ${expected}. Do not rely on the dashboard until this is sorted out.`);
    log(`  ${run.tool.padEnd(12)} ${row.open} open · ${row.closed} closed · ${row.reset} updated${row.kept ? ` · ${row.kept} kept open, not checked by this scan` : ''}`);
    out.push(row);
  }
  return out;
}

/** What to change on a finding DefectDojo already had, or null. A re-import there updates very little. */
function difference(want, there) {
  const change = {};
  for (const k of Object.keys(OPEN)) if (there[k] !== want[k]) change[k] = want[k];
  if (change.is_mitigated === false) change.mitigated = null;
  if (change.is_mitigated === true) change.mitigated = want.mitigated;
  if (there.severity !== want.severity) change.severity = want.severity;
  if ((there.planned_remediation_date || null) !== (want.planned_remediation_date || null)) change.planned_remediation_date = want.planned_remediation_date || null;
  if (want.line && there.line !== want.line) change.line = want.line;
  if (there.description !== want.description) change.description = want.description;
  if ([...(there.tags || [])].sort().join() !== [...want.tags].sort().join()) change.tags = want.tags;
  return Object.keys(change).length ? change : null;
}
