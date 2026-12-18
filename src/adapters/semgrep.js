import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { run, relPosix } from '../util.js';
import { resolveTool } from '../tools.js';

const SAST_LANGS = ['javascript', 'typescript', 'python', 'java', 'go', 'ruby', 'php', 'csharp', 'html'];

// Rules of our own, for gaps in the public packs. Used whatever packs a repo has configured.
const OWN_RULES = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'rules');

export const name = 'semgrep';
export const category = 'sast';
export const mandatory = true;

export function applies(detect) {
  return SAST_LANGS.some((l) => detect.languages.has(l));
}

export function available() {
  const r = resolveTool('semgrep');
  return r.path ? { ok: true, bin: r.path } : { ok: false, reason: r.reason };
}

export function version(bin) {
  const r = run(bin, ['--version']);
  return (r.stdout.match(/\d+\.\d+\.\d+/) || [null])[0];
}

/** Rule packs for the languages in the repo. p/expressjs carries SQL injection rules the general packs lack. */
export function suggestedSemgrep(detect) {
  const c = ['p/default', 'p/secrets'];
  if (detect.languages.has('javascript') || detect.languages.has('typescript')) c.push('p/javascript', 'p/nodejs', 'p/expressjs', 'p/react', 'p/typescript');
  if (detect.languages.has('python')) c.push('p/python', 'p/django', 'p/flask');
  if (detect.languages.has('go')) c.push('p/golang');
  if (detect.languages.has('java')) c.push('p/java');
  if (detect.languages.has('ruby')) c.push('p/ruby');
  if (detect.languages.has('php')) c.push('p/php');
  if (detect.languages.has('csharp')) c.push('p/csharp');
  c.push('p/owasp-top-ten');
  return [...new Set(c)];
}

export async function scan({ root, bin, config, detect, exec }) {
  const configs = config.semgrep?.configs?.length ? config.semgrep.configs : suggestedSemgrep(detect);
  const args = ['scan', '--json', '--metrics=off', '--quiet', '--disable-version-check',
    // the defaults give up on a rule after 5 s and drop a file after 3 such rules, without saying so
    '--timeout=30', '--timeout-threshold=0'];
  for (const c of [...configs, OWN_RULES]) args.push('--config', c);
  // `--exclude=x`, never two arguments: on Windows semgrep expands a bare `.git/**` into the files it
  // matches and scans them all, so excluded files were scanned and others reported twice.
  for (const g of config.exclude || []) args.push(`--exclude=${g.replace(/^\*\*\//, '')}`);
  args.push(...(config.semgrep?.extraArgs || []), '.');
  const r = await exec(bin, args, { cwd: root, env: { ...process.env, SEMGREP_SEND_METRICS: 'off' } });
  if (r.error) return { findings: [], error: r.error.message };
  const text = r.stdout.trim();
  const start = text.indexOf('{');
  if (start < 0) return { findings: [], error: r.stderr.trim().slice(0, 500) || 'no JSON output' };
  let json;
  try { json = JSON.parse(text.slice(start)); } catch (e) { return { findings: [], error: `bad JSON: ${e.message}` }; }
  return { findings: parse(json, root), ...coverage(json, root) };
}

/**
 * What semgrep could not check, which it only mentions in `errors`, mostly at level "warn".
 * A rule that did not finish on a file is a failure (`error`). A file with a part semgrep could
 * not parse is a gap (`partial`): the rest of it was checked.
 */
export function coverage(json, root) {
  const failed = [], unfinished = new Set(), partial = new Set();
  for (const e of json.errors || []) {
    const type = String(Array.isArray(e.type) ? e.type[0] : e.type || '');
    const file = e.path ? relPosix(root, e.path) : null;
    if (/timeout|memory|overflow|too ?many/i.test(type)) unfinished.add(file || 'unknown file');
    else if (/pars|syntax|lexical/i.test(type) && file) partial.add(file);
    else if (e.level === 'error') failed.push(e.message || type);
  }
  if (unfinished.size) failed.push(`ran out of time or memory on ${unfinished.size} file(s): ${[...unfinished].slice(0, 5).join(', ')}${unfinished.size > 5 ? ', ...' : ''}`);
  return { error: failed.length ? failed.slice(0, 3).join('; ') : undefined, partial: [...partial] };
}

function sev(extra) {
  const s = String(extra?.severity || '').toUpperCase();
  const conf = String(extra?.metadata?.confidence || '').toUpperCase();
  const impact = String(extra?.metadata?.impact || '').toUpperCase();
  if (s === 'ERROR') return impact === 'HIGH' && conf === 'HIGH' ? 'critical' : 'high';
  if (s === 'WARNING') return 'medium';
  return 'low';
}

// Hard-coded credentials, the CWE ids Semgrep's secret rules carry
const SECRET_CWES = new Set(['CWE-798', 'CWE-259', 'CWE-321', 'CWE-547']);

/**
 * A rule that finds a credential in the code reports a secret, not a code issue: it must keep failing
 * until the secret is rotated or marked false-positive, and can never be accepted, like gitleaks' own.
 */
export function isSecretRule(checkId, cwes) {
  return /(^|\.)secrets?\./i.test(checkId) || cwes.some((c) => SECRET_CWES.has(c));
}

export function parse(json, root) {
  return (json.results || []).map((r) => {
    const cwe = r.extra?.metadata?.cwe;
    const cwes = (Array.isArray(cwe) ? cwe : cwe ? [cwe] : []).map((c) => (String(c).match(/CWE-\d+/i) || [''])[0].toUpperCase()).filter(Boolean);
    const secret = isSecretRule(r.check_id, cwes);
    return {
      tool: name,
      category: secret ? 'secrets' : category,
      // semgrep puts the folder in front of a local rule's id, and that differs per machine
      ruleId: `semgrep/${r.check_id.replace(/^.*\.(?=cg-secscan-)/, '')}`,
      severity: sev(r.extra),
      message: r.extra?.message || r.check_id,
      file: relPosix(root, r.path),
      line: r.start?.line || null,
      endLine: r.end?.line || null,
      // never carry a secret's line, even where semgrep gives it
      snippet: !secret && r.extra?.lines && r.extra.lines !== 'requires login' ? r.extra.lines : null,
      cwe: cwes[0] || null,
      extra: {
        confidence: r.extra?.metadata?.confidence || null,
        likelihood: r.extra?.metadata?.likelihood || null,
        impact: r.extra?.metadata?.impact || null,
        owasp: r.extra?.metadata?.owasp || null,
        references: r.extra?.metadata?.references?.slice(0, 3) || null,
      },
    };
  });
}
