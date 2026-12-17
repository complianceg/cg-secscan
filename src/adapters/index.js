import * as sighthound from './sighthound.js';
import * as semgrep from './semgrep.js';
import * as npmAudit from './npm-audit.js';
import * as osv from './osv-scanner.js';
import * as gitleaks from './gitleaks.js';
import * as pipAudit from './pip-audit.js';

export const ADAPTERS = [sighthound, semgrep, npmAudit, osv, pipAudit, gitleaks];

/**
 * Decide which adapters run. Returns [{ adapter, enabled, bin, version, reason }].
 * config.adapters[name]: 'auto' | true | false. `only` restricts to a list of names, `skip` leaves some out.
 * A row with `missing` applies to this repo but is not installed.
 *
 * Mandatory scanners (semgrep, gitleaks, osv-scanner) run on every scan and decide the result. A repo
 * cannot switch them off, and a row with `leftOut` (--only, --skip) makes the scan incomplete.
 * The others are additional: they run on full scans, or on any scan with `additional`, --only or
 * a config setting of true, and never affect the result.
 */
export function selectAdapters(config, detect, { only = null, skip = null, mode = 'local', additional = true } = {}) {
  const unknown = [...(only || []), ...(skip || [])].filter((n) => !ADAPTERS.some((a) => a.name === n));
  if (unknown.length) throw new Error(`unknown scanner: ${unknown.join(', ')} (known: ${ADAPTERS.map((a) => a.name).join(', ')})`);
  const out = [];
  for (const a of ADAPTERS) {
    const mandatory = !!a.mandatory;
    const wanted = config.adapters?.[a.name] ?? 'auto';
    const setting = mandatory && wanted === false ? 'auto' : wanted;
    const row = { adapter: a, name: a.name, category: a.category, mandatory, enabled: false, bin: null, version: null, reason: null };
    if (setting === false) { row.reason = 'disabled in config'; out.push(row); continue; }
    if (setting === 'auto' && !a.applies(detect)) { row.reason = 'does not apply to this repo'; out.push(row); continue; }
    if (only && !only.includes(a.name)) { row.leftOut = mandatory; row.reason = 'left out with --only'; out.push(row); continue; }
    if (skip?.includes(a.name)) { row.leftOut = mandatory; row.reason = 'left out with --skip'; out.push(row); continue; }
    if (mode === 'hook' && a.category === 'sast' && a.name === 'semgrep') { row.reason = 'skipped in hook mode'; out.push(row); continue; }
    if (!mandatory && !additional && setting !== true && !only) { row.reason = 'additional: runs on full scans, or with --additional'; out.push(row); continue; }
    const av = a.available();
    if (!av.ok) { row.missing = true; row.reason = av.reason; out.push(row); continue; }
    row.enabled = true;
    row.bin = av.bin;
    try { row.version = a.version(av.bin); } catch { row.version = null; }
    out.push(row);
  }
  return out;
}
