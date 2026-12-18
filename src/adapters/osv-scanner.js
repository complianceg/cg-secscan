import fs from 'node:fs';
import path from 'node:path';
import { run, relPosix, cvssToSeverity, normalizeSeverity, cmpVer } from '../util.js';
import { resolveTool } from '../tools.js';

export const name = 'osv-scanner';
export const category = 'supply-chain';
export const mandatory = true;

export function applies(detect) {
  return detect.anyLockfile;
}

export function available() {
  const r = resolveTool('osv-scanner');
  return r.path ? { ok: true, bin: r.path } : { ok: false, reason: r.reason };
}

export function version(bin) {
  const r = run(bin, ['--version']);
  return ((r.stdout + r.stderr).match(/\d+\.\d+\.\d+/) || [null])[0];
}

export async function scan({ root, bin, exec }) {
  // Exit code 1 means "vulnerabilities found", not an error.
  const r = await exec(bin, ['scan', 'source', '--format', 'json', '--recursive', '.'], { cwd: root });
  if (r.error) return { findings: [], error: r.error.message };
  const text = r.stdout.trim();
  const start = text.indexOf('{');
  if (start < 0) {
    if (r.status === 0 || /no package sources found/i.test(r.stderr)) return { findings: [] };
    return { findings: [], error: r.stderr.trim().slice(0, 300) || `exit ${r.status}` };
  }
  let json;
  try { json = JSON.parse(text.slice(start)); } catch (e) { return { findings: [], error: `bad JSON: ${e.message}` }; }
  return { findings: markEstimated(parse(json, root), root), error: r.status > 1 ? r.stderr.trim().slice(0, 300) : undefined };
}

function severityOf(vuln, groups) {
  const g = groups.find((gr) => (gr.ids || []).includes(vuln.id) || (gr.aliases || []).includes(vuln.id));
  if (g?.max_severity) return cvssToSeverity(g.max_severity);
  const dbs = vuln.database_specific?.severity;
  if (dbs) return normalizeSeverity(dbs);
  const cvss = (vuln.severity || []).find((s) => /CVSS/i.test(s.type));
  if (cvss?.score && /^\d/.test(cvss.score)) return cvssToSeverity(cvss.score);
  return 'medium';
}

/** The fixed version for the range that actually contains the installed version. */
function fixedVersion(vuln, pkg) {
  let fallback = null;
  for (const a of vuln.affected || []) {
    if (a.package?.name !== pkg.name) continue;
    for (const r of a.ranges || []) {
      let introduced = '0', fixed = null;
      for (const e of r.events || []) {
        if (e.introduced !== undefined) introduced = e.introduced;
        if (e.fixed !== undefined) fixed = e.fixed;
      }
      if (!fixed) continue;
      fallback = fallback || fixed;
      if (pkg.version && cmpVer(pkg.version, introduced) >= 0 && cmpVer(pkg.version, fixed) < 0) return fixed;
    }
  }
  return fallback;
}

export function parse(json, root) {
  const out = [];
  for (const res of json.results || []) {
    const file = relPosix(root, res.source?.path);
    for (const p of res.packages || []) {
      const pkg = p.package || {};
      const groups = p.groups || [];
      for (const v of p.vulnerabilities || []) {
        const fixed = fixedVersion(v, pkg);
        out.push({
          tool: name,
          category,
          ruleId: `osv/${v.id}`,
          severity: severityOf(v, groups),
          message: `${pkg.name}@${pkg.version} (${pkg.ecosystem}): ${v.summary || v.id}${fixed ? `. Fixed in ${fixed}` : ''}`,
          file,
          line: null,
          snippet: null,
          cwe: null,
          extra: {
            package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem,
            aliases: v.aliases || [], fixedIn: fixed, advisory: `https://osv.dev/vulnerability/${v.id}`,
            title: v.summary || null,
          },
        });
      }
    }
  }
  return out;
}

/** pip's spelling rules: case, and runs of - _ . are the same name. */
function pipName(n) { return String(n || '').toLowerCase().replace(/[-_.]+/g, '-'); }

/**
 * Exact pins (`name==1.2.3`) in a requirements file and the files it includes with -r or -c.
 * Anything else (a range, no version, an unreadable file) is not a pin.
 */
export function requirementPins(abs, seen = new Set()) {
  const pins = new Map();
  if (seen.has(abs)) return pins;
  seen.add(abs);
  let text;
  try { text = fs.readFileSync(abs, 'utf8'); } catch { return pins; }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, '').trim();
    const inc = line.match(/^(?:-r|--requirement|-c|--constraint)[=\s]+(\S+)/);
    if (inc) { for (const [k, v] of requirementPins(path.resolve(path.dirname(abs), inc[1]), seen)) if (!pins.has(k)) pins.set(k, v); continue; }
    const m = line.match(/^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;,]+)\s*(?:;.*)?$/);
    if (m && !pins.has(pipName(m[1]))) pins.set(pipName(m[1]), m[2]);
  }
  return pins;
}

/**
 * For a requirements file osv-scanner also works out the packages it does not pin, and picks a version
 * for each: not necessarily the one installed. Those findings stay, and count, but say so.
 */
export function markEstimated(findings, root) {
  const cache = new Map();
  for (const f of findings) {
    if (f.extra?.ecosystem !== 'PyPI' || !/\.(txt|in)$/i.test(f.file || '')) continue;
    if (!cache.has(f.file)) cache.set(f.file, requirementPins(path.join(root, f.file)));
    const pin = cache.get(f.file).get(pipName(f.extra.package));
    if (pin && cmpVer(pin, f.extra.version) === 0) continue;
    f.extra.versionEstimated = true;
    f.message += ` [version estimated: ${f.extra.package} is not pinned in ${path.basename(f.file)}, so the installed version may differ]`;
  }
  return findings;
}
