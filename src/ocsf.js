/**
 * Render unified findings as OCSF Vulnerability Finding (class_uid 2002) events, one JSON
 * object per finding, newline-delimited by the caller.
 *
 * Why 2002 for everything, including secrets and SAST: a consumer gets one class to decode
 * rather than three, and `unmapped.category` says which scanner layer it came from. The
 * alternative -- 2004 Detection Finding for secrets -- is arguably more correct per schema
 * and makes every downstream decoder twice the size.
 *
 * SNIPPETS ARE NEVER EMITTED. A gitleaks snippet can contain the matched credential, and
 * these events are written to a log pipeline that is readable by more people than the
 * repository is. File and line are enough to find it; the value is not ours to broadcast.
 */

const SEVERITY_ID = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

// OCSF finding status: 1 New, 2 In Progress, 3 Suppressed, 4 Resolved, 99 Other.
// "baseline" is neither new nor resolved -- it is accepted, deliberately -- so it goes to
// Other with the word itself in status_detail rather than being forced into a nearer-looking
// slot that would misreport it.
const STATUS = {
  new: { status_id: 1, status: 'New' },
  suppressed: { status_id: 3, status: 'Suppressed' },
  baseline: { status_id: 99, status: 'Other', status_detail: 'baseline: accepted before this scan' },
};

const CVE_RE = /CVE-\d{4}-\d{4,}/i;

function cveOf(f) {
  const pool = [f.ruleId, ...(f.extra?.aliases || [])].filter(Boolean).map(String);
  for (const s of pool) { const m = CVE_RE.exec(s); if (m) return m[0].toUpperCase(); }
  return null;
}

export function toOcsfEvents(findings, { toolVersions = {}, cgSecscanVersion = '0.0.0', repo = null, now = Date.now() } = {}) {
  return findings.map((f) => {
    const cve = cveOf(f);
    const pkg = f.extra?.package || null;
    const status = STATUS[f.status] || { status_id: 0, status: 'Unknown' };

    const vulnerability = {
      title: (f.extra?.title || f.message || f.ruleId || '').slice(0, 200),
      severity: f.severity || 'unknown',
      ...(cve ? { cve: { uid: cve } } : {}),
      ...(f.extra?.advisory ? { references: [f.extra.advisory] } : {}),
      ...(f.extra?.fixedIn ? { fix_available: true, remediation: { desc: `fixed in ${f.extra.fixedIn}` } } : {}),
      ...(pkg ? {
        affected_packages: [{
          name: pkg,
          version: f.extra?.version || null,
          package_manager: f.extra?.ecosystem || null,
          ...(f.extra?.fixedIn ? { fixed_in_version: String(f.extra.fixedIn) } : {}),
        }],
      } : {}),
      ...(f.file ? { affected_code: [{ file: { path: f.file }, ...(f.line ? { start_line: f.line } : {}) }] } : {}),
    };

    return {
      class_uid: 2002,
      category_uid: 2,
      activity_id: 1,
      type_uid: 200201,
      time: now,
      severity_id: SEVERITY_ID[f.severity] ?? 0,
      ...status,
      finding_info: {
        uid: f.fingerprint,
        title: (f.extra?.title || f.message || f.ruleId || '').slice(0, 200),
        desc: f.message || null,
        created_time: now,
        ...(f.extra?.advisory ? { src_url: f.extra.advisory } : {}),
      },
      vulnerabilities: [vulnerability],
      metadata: {
        version: '1.10.0',
        product: { name: 'cg-secscan', vendor_name: 'ComplianceG', version: cgSecscanVersion },
        log_provider: f.tool,
        ...(toolVersions[f.tool] ? { log_version: String(toolVersions[f.tool]) } : {}),
        ...(repo ? { labels: [`repo:${repo}`] } : {}),
      },
      // Fields with no OCSF home, kept so a decoder can route on them.
      unmapped: {
        category: f.category,
        tool: f.tool,
        rule_id: f.ruleId,
        cg_secscan_status: f.status,
        ...(f.cwe ? { cwe: f.cwe } : {}),
        ...(f.suppressedBy ? { suppressed_by: f.suppressedBy } : {}),
      },
    };
  });
}

/** Newline-delimited JSON: one event per line, which is what a log pipeline ingests. */
export function toOcsf(findings, opts = {}) {
  return toOcsfEvents(findings, opts).map((e) => JSON.stringify(e)).join('\n');
}
