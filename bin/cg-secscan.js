#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { gitRoot, writeJson, exists, readJson, matchesAny } from '../src/util.js';
import { CONFIG_FILE, STATE_DIR, INVARIANTS_FILE, BASELINE_FILE, DEFAULTS, loadConfig } from '../src/config.js';
import { detectRepo, summarizeDetection } from '../src/detect.js';
import { selectAdapters } from '../src/adapters/index.js';
import { suggestedSemgrep } from '../src/adapters/semgrep.js';
import { runScan, CG_SECSCAN_VERSION } from '../src/scan.js';
import { toMarkdown, toText, toSuppressedList } from '../src/report.js';
import { toSarif } from '../src/sarif.js';
import { loadBaseline, saveBaseline, buildBaseline, setEntries, standing } from '../src/baseline.js';
import { installTool, toolStatus, toolsDir, MANIFEST } from '../src/tools.js';
import { installHook, uninstallHook } from '../src/hook.js';
import { npmLockDiff } from '../src/deps.js';
import { dojoSettings, uploadReport } from '../src/defectdojo.js';
import { releaseCheck } from '../src/release.js';
import { runTriage, saveCache, writeTriageOutputs, recordTriage, decisionsMarkdown } from '../src/triage.js';

const HELP = `cg-secscan ${CG_SECSCAN_VERSION} — SAST + secrets + supply chain, one report, fingerprinted baseline.

Usage:
  cg-secscan scan [path] [options]      run a scan (default command)
  cg-secscan init [path] [--hook]       write ${CONFIG_FILE}, ${INVARIANTS_FILE}, scan, write baseline
  cg-secscan baseline update [path]     full scan, then record what it found as known
  cg-secscan baseline show [path]       print baseline summary
  cg-secscan baseline list [filters]    list known findings with id, owner and due date
  cg-secscan baseline set [filters] [changes]   give findings an owner, a due date or another status
  cg-secscan upload [path] --report <dir>          send a full scan to DefectDojo (--product <name>)
  cg-secscan release-check [path] --report <dir>   exit 1 if secrets, new or overdue findings should stop a release
  cg-secscan triage [path] --report <dir>   Claude reads the code around new code findings; advisory (ANTHROPIC_API_KEY)
  cg-secscan deps [path] [--since ref]  lockfile diff (added/changed/removed, install scripts, odd hosts)
  cg-secscan tools [status|install [name…]]
  cg-secscan hook [install|uninstall] [path]
  cg-secscan detect [path]              what the repo looks like and which adapters would run

Scan options:
  Mandatory on every scan: semgrep, gitleaks, osv-scanner. They decide the result, and the scan is
  INCOMPLETE without them. Additional, for review only: sighthound, npm-audit, pip-audit.

  --ci                 CI mode: thresholds from failOn.ci (default high), gitleaks history, registry metadata
  --hook               pre-commit mode: staged files only, fast tools, fails on a new secret
  --scope full|changed   the whole repo (default), or only files changed on this branch
  --base <ref>         what --scope changed compares with (default: the PR's target branch, or origin's default branch)
  --changed[=<ref>]    short for --scope changed --base <ref>; without a ref, staged files only
  --additional         run the additional scanners on changed files too (a full scan always does)
  --only a,b           run only these scanners; leaving out a mandatory one makes the scan INCOMPLETE
  --skip a,b           leave these scanners out; same rule
  --time-limit <min>   stop scanners still running after this long (default: 10 changed, 60 full)
  --fail-on <sev>      override threshold: critical|high|medium|low|info|none
  --no-baseline        report everything as new
  --format md|text|json|sarif   stdout format (default: text locally, md in --ci)
  --out <dir>          also write report.md, suppressed.md, report.json, results.sarif into <dir>
  --quiet              suppress progress on stderr
  --update-baseline    after the scan, write the baseline (like baseline update)

Triage options (advisory: never changes a scan's result, sends no secrets):
  --report <dir>       the --out folder of a scan; triage.md, triage-comment.md, triage.json and
                       fix-tasks.md are written there
  --max <n>            review at most n findings (default triage.max, 40); the rest are listed as not reviewed
  --all-open           also review known findings that are still open, not only new ones
  --cache <file>       reuse and keep verdicts across runs
  --mode label|route   list likely false positives with the rest (label, default) or fold away the
                       high-confidence ones (route); medium-confidence ones stay listed
  --record             write .cg-secscan/triage.json and mark likely false positives in the baseline, for a
                       pull request a security reviewer approves (--approved-by, default triage.reviewer)

Baseline filters, combined with "and":
  --id a,b   --tool <name>   --rule <id>   --path <glob>   --severity <sev>
  --overdue  --unowned       --with-status <status>
Baseline changes:
  --owner <who>   --due <YYYY-MM-DD>   --reason <text>   --approved-by <who>
  --status open|accepted|false-positive|rotated   anything but open needs --reason and --approved-by

Environment:
  DEFECTDOJO_URL, DEFECTDOJO_TOKEN   for upload; not needed for a dashboard started with scripts/dashboard.mjs
  ANTHROPIC_API_KEY       for triage
  CG_SECSCAN_DEBUG        set to 1 to see where an error came from
  CG_SECSCAN_TOOLS_DIR    where downloaded binaries live (default ~/.cg-secscan/bin)
`;

const FILTER_FLAGS = ['id', 'tool', 'rule', 'path', 'severity', 'with-status'];
const CHANGE_FLAGS = ['status', 'owner', 'due', 'reason', 'approved-by'];
const VALUE_FLAGS = ['only', 'skip', 'scope', 'base', 'fail-on', 'format', 'out', 'since', 'time-limit', 'report', 'product', 'max', 'cache', 'mode', ...FILTER_FLAGS, ...CHANGE_FLAGS];

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { args._.push(...argv.slice(i + 1)); break; }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) args.flags[a.slice(2, eq)] = a.slice(eq + 1);
      else if (VALUE_FLAGS.includes(a.slice(2)) && argv[i + 1] && !argv[i + 1].startsWith('--')) args.flags[a.slice(2)] = argv[++i];
      else args.flags[a.slice(2)] = true;
    } else args._.push(a);
  }
  return args;
}

/** An explicit path is scanned as given (it may be a subdirectory); otherwise the git root of cwd. */
function resolveRoot(p) {
  if (p) return path.resolve(p);
  return gitRoot(process.cwd()) || process.cwd();
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0] && !args._[0].includes(path.sep) && !args._[0].includes('/') && !exists(args._[0]) ? args._.shift() : 'scan';
  const quiet = !!args.flags.quiet;
  const log = quiet ? () => {} : (m) => console.error(m);

  if (args.flags.help || cmd === 'help' || cmd === '--help') { console.log(HELP); return 0; }
  if (args.flags.version || cmd === 'version') { console.log(CG_SECSCAN_VERSION); return 0; }

  switch (cmd) {
    case 'scan': return cmdScan(args, log);
    case 'init': return cmdInit(args, log);
    case 'baseline': return cmdBaseline(args, log);
    case 'upload': return cmdUpload(args);
    case 'release-check': return cmdRelease(args);
    case 'triage': return cmdTriage(args, log);
    case 'deps': return cmdDeps(args);
    case 'tools': return cmdTools(args, log);
    case 'hook': return cmdHook(args);
    case 'detect': return cmdDetect(args);
    default: console.error(`unknown command: ${cmd}\n`); console.log(HELP); return 2;
  }
}

async function cmdScan(args, log) {
  const root = resolveRoot(args._[0]);
  const mode = args.flags.hook ? 'hook' : args.flags.ci ? 'ci' : 'local';
  let scope = args.flags.scope || (args.flags.base ? 'changed' : 'full');
  let base = args.flags.base || null;
  if (mode === 'hook' || args.flags.changed === true) { scope = 'staged'; base = null; }
  else if (typeof args.flags.changed === 'string') { scope = 'changed'; base = args.flags.changed; }
  const list = (v) => (v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : null);
  const only = list(args.flags.only);
  const skip = list(args.flags.skip);
  if (args.flags['update-baseline'] && scope !== 'full') throw new Error('--update-baseline needs a full scan: a partial one would drop every finding it did not look at');
  const r = await runScan(root, {
    mode, only, skip, scope, base, additional: !!args.flags.additional, history: args.flags['update-baseline'] ? true : null,
    timeLimit: args.flags['time-limit'] === undefined ? null : Number(args.flags['time-limit']),
    useBaseline: !args.flags['no-baseline'], failOn: args.flags['fail-on'] || null, log,
  });
  const format = args.flags.format || (mode === 'ci' ? 'md' : 'text');
  emit(r, format);
  if (args.flags.out) writeOutputs(r, path.resolve(args.flags.out), log);
  if (args.flags['update-baseline']) {
    writeBaseline(root, r, log);
  }
  return r.ok ? 0 : 1;
}

/** Record what a full scan found. Says what the baseline does not cover, and which secrets it cannot settle. */
function writeBaseline(root, r, log) {
  const b = buildBaseline(root, r.findings, r.toolVersions, loadBaseline(root), { dueDays: r.config.dueDays, unchecked: r.unchecked });
  saveBaseline(root, b);
  const entries = Object.values(b.findings);
  log(`[cg-secscan] baseline written: ${entries.length} known finding(s) in ${BASELINE_FILE}. Known is not fixed: see \`cg-secscan baseline list\``);
  for (const x of r.incomplete) log(`[cg-secscan] WARNING: not covered by this baseline: ${x.tool} (${String(x.why).slice(0, 200)})`);
  if (r.unchecked.length) log(`[cg-secscan] ${r.unchecked.length} older entries could not be checked in this scan and were kept`);
  const secrets = r.findings.filter((f) => f.category === 'secrets' && f.status !== 'suppressed' && !f.extra.possibleRecordId && !f.extra.gitignored
    && ['open', undefined].includes(b.findings[f.fingerprint]?.status)).length;
  if (secrets) log(`[cg-secscan] ${secrets} secret(s) still fail a CI scan that reads them, until marked rotated or false-positive with \`cg-secscan baseline set\``);
  return b;
}

function emit(r, format) {
  if (format === 'json') console.log(JSON.stringify(stripConfig(r), null, 2));
  else if (format === 'sarif') console.log(JSON.stringify(toSarif(r.findings, { toolVersions: r.toolVersions, cgSecscanVersion: r.cgSecscanVersion }), null, 2));
  else if (format === 'md') console.log(toMarkdown(r));
  else console.log(toText(r));
}

function stripConfig(r) { const { config, ...rest } = r; return rest; }

function writeOutputs(r, dir, log) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'report.md'), toMarkdown(r) + '\n');
  fs.writeFileSync(path.join(dir, 'suppressed.md'), toSuppressedList(r) + '\n');
  writeJson(path.join(dir, 'report.json'), stripConfig(r));
  writeJson(path.join(dir, 'results.sarif'), toSarif(r.findings, { toolVersions: r.toolVersions, cgSecscanVersion: r.cgSecscanVersion }));
  log(`[cg-secscan] wrote report.md, suppressed.md, report.json, results.sarif to ${dir}`);
}

async function cmdInit(args, log) {
  const root = resolveRoot(args._[0]);
  const detect = detectRepo(root);
  log(`[cg-secscan] ${root}\n[cg-secscan] ${summarizeDetection(detect)}`);
  const cfgPath = path.join(root, CONFIG_FILE);
  if (!exists(cfgPath)) {
    const cfg = { version: 1, adapters: { ...DEFAULTS.adapters }, exclude: DEFAULTS.exclude, failOn: DEFAULTS.failOn, suppress: [], semgrep: { configs: suggestedSemgrep(detect) } };
    writeJson(cfgPath, cfg);
    log(`[cg-secscan] wrote ${CONFIG_FILE}`);
  } else log(`[cg-secscan] ${CONFIG_FILE} exists, kept`);
  const invPath = path.join(root, INVARIANTS_FILE);
  if (!exists(invPath)) {
    fs.mkdirSync(path.dirname(invPath), { recursive: true });
    fs.writeFileSync(invPath, INVARIANTS_TEMPLATE);
    log(`[cg-secscan] wrote ${INVARIANTS_FILE} (edit it: these are the rules Claude checks the diff against)`);
  }
  for (const row of selectAdapters(loadConfig(root), detect)) {
    log(`[cg-secscan] ${row.enabled ? 'will run ' : 'skipping '} ${row.name.padEnd(12)} ${row.enabled ? row.version || '' : row.reason}`);
  }
  const r = await runScan(root, { mode: 'local', useBaseline: false, history: true, log });
  console.log(toText(r));
  writeBaseline(root, r, log);
  log('[cg-secscan] review them with: cg-secscan scan --no-baseline --format md');
  if (args.flags.hook) { const h = installHook(root); log(`[cg-secscan] hook ${h.action}: ${h.file}`); }
  log(`[cg-secscan] commit ${CONFIG_FILE} and ${STATE_DIR}/ to share the baseline with CI.`);
  return 0;
}

async function cmdTriage(args, log) {
  const root = resolveRoot(args._[0]);
  if (!args.flags.report || args.flags.report === true) throw new Error('give --report <dir>: the --out folder of a scan');
  const dir = path.resolve(args.flags.report);
  const report = readJson(path.join(dir, 'report.json'));
  const cfg = loadConfig(root).triage;
  const mode = args.flags.mode || cfg.mode;
  if (!['label', 'route'].includes(mode)) throw new Error('--mode is label or route');
  const max = args.flags.max === undefined ? cfg.max : Number(args.flags.max);
  if (!(max >= 0)) throw new Error('--max needs a number');
  const record = !!args.flags.record;
  const skip = (why) => {
    fs.writeFileSync(path.join(dir, 'triage.md'), `### Claude triage (advisory)\n\nNot run: ${why}. Every finding above counts as real.\n`);
    fs.rmSync(path.join(dir, 'triage-comment.md'), { force: true }); // an older run's comment would contradict this
    fs.rmSync(path.join(dir, 'fix-tasks.md'), { force: true });
    log(`[cg-secscan] triage not run: ${why}`);
    return record ? 1 : 0;
  };
  if (!process.env.ANTHROPIC_API_KEY) return skip('no ANTHROPIC_API_KEY');
  let Anthropic;
  try { ({ default: Anthropic } = await import('@anthropic-ai/sdk')); } catch { return skip('the Anthropic SDK is not installed (npm ci in the cg-secscan folder)'); }
  const client = new Anthropic({ maxRetries: 4 });
  const isFatal = (e) => e instanceof Anthropic.AuthenticationError || e instanceof Anthropic.PermissionDeniedError || e instanceof Anthropic.NotFoundError;
  const cache = args.flags.cache && args.flags.cache !== true ? path.resolve(args.flags.cache) : null;
  const t = await runTriage(root, report, { client, isFatal, model: cfg.model, effort: cfg.effort, max, allOpen: !!args.flags['all-open'], cacheFile: cache, log });
  saveCache(cache, t);
  writeTriageOutputs(dir, t, { mode });
  const n = (v) => [...t.results, ...t.reused].filter((r) => r.verdict === v).length;
  const kept = [...t.results, ...t.reused].filter((r) => r.downgraded).length;
  console.log(`triage: ${n('confirmed')} confirmed, ${n('unsure')} unsure${kept ? ` (${kept} kept from a false positive)` : ''}, ${n('likely_false_positive')} likely false positive; ${t.results.length} reviewed now, ${t.reused.length} before${t.error ? `; stopped: ${t.error}` : ''}`);
  if (record) {
    const approvedBy = args.flags['approved-by'] && args.flags['approved-by'] !== true ? args.flags['approved-by'] : cfg.reviewer || 'security review of the cg-secscan triage pull request';
    const proposed = recordTriage(root, t, { approvedBy, dueDays: loadConfig(root).dueDays });
    fs.writeFileSync(path.join(dir, 'decisions.md'), decisionsMarkdown(t, proposed, { newlyKnown: report.counts?.new || 0, reviewer: cfg.reviewer }));
    console.log(`recorded: ${proposed.length} marked false-positive for review`);
  }
  return t.error && record ? 1 : 0;
}

async function cmdBaseline(args, log) {
  const sub = ['update', 'show', 'list', 'set'].includes(args._[0]) ? args._.shift() : 'show';
  const root = resolveRoot(args._[0]);
  if (sub === 'update') {
    const r = await runScan(root, { mode: 'local', useBaseline: false, history: true, log });
    const b = writeBaseline(root, r, log);
    console.log(`baseline updated: ${Object.keys(b.findings).length} finding(s) at ${b.commit?.slice(0, 8) || 'no commit'}`);
    return 0;
  }
  const b = loadBaseline(root);
  if (!b.updatedAt) { console.log('no baseline'); return 0; }
  const dueDays = loadConfig(root).dueDays;
  if (sub === 'list' || sub === 'set') {
    const picked = pickEntries(b, args.flags, dueDays);
    if (sub === 'list') { for (const [fp, e] of picked) console.log(entryLine(fp, e, dueDays)); console.log(`${picked.length} finding(s)`); return 0; }
    const change = {};
    for (const k of CHANGE_FLAGS) {
      if (args.flags[k] === undefined) continue;
      if (args.flags[k] === true) throw new Error(`--${k} needs a value`);
      change[k === 'approved-by' ? 'approvedBy' : k] = args.flags[k];
    }
    if (!Object.keys(change).length) throw new Error(`nothing to change: give ${CHANGE_FLAGS.map((k) => `--${k}`).join(', ')}`);
    if (!FILTER_FLAGS.concat('overdue', 'unowned').some((k) => args.flags[k])) throw new Error('say which findings: --id, --tool, --rule, --path, --severity, --overdue, --unowned or --with-status');
    if (!picked.length) { console.error('no known finding matches'); return 1; }
    const n = setEntries(b, picked.map(([fp]) => fp), change);
    saveBaseline(root, b);
    for (const [fp] of picked.slice(0, 20)) console.log(entryLine(fp, b.findings[fp], dueDays));
    console.log(`${n} finding(s) updated`);
    return 0;
  }
  const by = {};
  for (const f of Object.values(b.findings)) by[`${f.tool} ${f.severity}`] = (by[`${f.tool} ${f.severity}`] || 0) + 1;
  console.log(`baseline: ${Object.keys(b.findings).length} finding(s), updated ${b.updatedAt}, commit ${b.commit || '-'}`);
  for (const [k, n] of Object.entries(by).sort()) console.log(`  ${n.toString().padStart(4)}  ${k}`);
  return 0;
}

function readReport(args) {
  const at = args.flags.report;
  if (!at || at === true) throw new Error('say which scan: --report <folder written by scan --out>');
  const file = fs.statSync(at).isDirectory() ? path.join(at, 'report.json') : at;
  return readJson(file);
}

async function cmdUpload(args) {
  const root = resolveRoot(args._[0]);
  const report = readReport(args);
  const product = args.flags.product || path.basename(root);
  const settings = dojoSettings();
  const rows = await uploadReport(report, loadBaseline(root), { root, product, settings, dueDays: loadConfig(root).dueDays, log: console.log });
  const open = rows.reduce((n, r) => n + r.open, 0);
  console.log(`${product}: ${open} open in DefectDojo, same as the scan. ${settings.url}/product/${rows[0]?.product}/finding/open`);
  for (const x of report.incomplete || []) console.log(`  INCOMPLETE  ${x.tool}: its findings there may be out of date`);
  return 0;
}

function cmdRelease(args) {
  const root = resolveRoot(args._[0]);
  const r = releaseCheck(readReport(args), loadBaseline(root), { root, config: loadConfig(root) });
  console.log(r.ok ? 'RELEASE OK: nothing overdue, no open secrets, nothing new' : 'DO NOT RELEASE');
  for (const { why, items } of r.reasons) {
    console.log(`  - ${why}`);
    for (const f of items.slice(0, 10)) console.log(`      ${f.severity.padEnd(8)} ${f.fingerprint.slice(0, 12)}  ${f.ruleId}  ${f.file || ''}${f.line ? `:${f.line}` : ''}${f.due ? `  due ${f.due}, ${f.owner || 'no owner'}` : ''}`);
    if (items.length > 10) console.log(`      …and ${items.length - 10} more`);
  }
  for (const n of r.notes) console.log(`  note: ${n}`);
  return r.ok ? 0 : 1;
}

function pickEntries(b, flags, dueDays) {
  for (const k of FILTER_FLAGS) if (flags[k] === true) throw new Error(`--${k} needs a value`);
  const ids = flags.id?.split(',').map((s) => s.trim()).filter(Boolean);
  for (const id of ids || []) {
    const n = Object.keys(b.findings).filter((fp) => fp.startsWith(id)).length;
    if (n !== 1) throw new Error(n ? `id ${id} matches ${n} findings: give more of it` : `no known finding with id ${id}`);
  }
  return Object.entries(b.findings).filter(([fp, e]) => {
    const s = standing(e, { dueDays });
    return (!ids || ids.some((id) => fp.startsWith(id)))
      && (!flags.tool || e.tool === flags.tool)
      && (!flags.rule || e.ruleId === flags.rule || e.ruleId.endsWith(`/${flags.rule}`))
      && (!flags.path || (!!e.file && matchesAny(e.file, [flags.path])))
      && (!flags.severity || e.severity === flags.severity)
      && (!flags['with-status'] || s.status === flags['with-status'])
      && (!flags.overdue || s.overdue)
      && (!flags.unowned || !s.owner);
  });
}

function entryLine(fp, e, dueDays) {
  const s = standing(e, { dueDays });
  return `${fp.slice(0, 12)}  ${e.severity.padEnd(8)} ${s.status.padEnd(14)} ${(s.due || '-').padEnd(10)}${s.overdue ? ' OVERDUE' : ''}  ${s.owner || 'no owner'}  ${e.ruleId}  ${e.file || ''}${e.line ? `:${e.line}` : ''}${s.problem ? `  (counted as open: ${s.problem})` : ''}`;
}

function cmdDeps(args) {
  const root = resolveRoot(args._[0]);
  const detect = detectRepo(root);
  const since = args.flags.since || loadBaseline(root).commit || null;
  const cfg = loadConfig(root);
  if (!detect.lockfiles.npm.length) { console.log('no package-lock.json found'); return 0; }
  for (const lock of detect.lockfiles.npm) {
    const d = npmLockDiff(root, lock, since, { allowedHosts: cfg.supplyChain?.allowedRegistryHosts });
    console.log(`${d.lockfile}: ${d.total} packages, since ${since ? since.slice(0, 8) : '(none: everything counts as added)'}: +${d.added.length} ~${d.changed.length} -${d.removed.length}`);
    for (const fl of d.flags) console.log(`  ⚠ ${fl.kind.padEnd(14)} ${fl.package}@${fl.version}  ${fl.detail}`);
    for (const p of d.added.slice(0, 50)) console.log(`  + ${p.name}@${p.version}${p.dev ? ' (dev)' : ''}${p.hasInstallScript ? '  [install script]' : ''}`);
    for (const p of d.changed.slice(0, 50)) console.log(`  ~ ${p.name} ${p.from} → ${p.version}`);
    for (const p of d.removed.slice(0, 20)) console.log(`  - ${p.name}@${p.version}`);
  }
  return 0;
}

async function cmdTools(args, log) {
  const sub = args._[0] === 'install' || args._[0] === 'status' ? args._.shift() : 'status';
  if (sub === 'install') {
    const names = args._.length ? args._ : Object.keys(MANIFEST).filter((n) => MANIFEST[n].assets);
    let failed = 0;
    for (const n of names) {
      try { const p = await installTool(n, { log }); console.log(`${n}: ${p}`); }
      catch (e) { failed++; console.error(`${n}: ${e.message}`); }
    }
    return failed ? 1 : 0;
  }
  console.log(`tools dir: ${toolsDir()}`);
  for (const t of toolStatus()) {
    console.log(`  ${t.name.padEnd(12)} pinned ${t.pinned.padEnd(8)} ${t.path ? `${t.version || '?'} at ${t.path}` : `missing — ${t.reason}`}`);
  }
  return 0;
}

function cmdHook(args) {
  const sub = args._[0] === 'install' || args._[0] === 'uninstall' ? args._.shift() : 'install';
  const root = resolveRoot(args._[0]);
  const r = sub === 'install' ? installHook(root) : uninstallHook(root);
  console.log(`${r.action}: ${r.file}`);
  return 0;
}

function cmdDetect(args) {
  const root = resolveRoot(args._[0]);
  const detect = detectRepo(root);
  console.log(`${root}\n${summarizeDetection(detect)}`);
  for (const row of selectAdapters(loadConfig(root), detect)) {
    console.log(`  ${row.enabled ? '✓' : '·'} ${row.name.padEnd(12)} ${row.enabled ? `${row.version || ''} ${row.bin}` : row.reason}`);
  }
  return 0;
}

const INVARIANTS_TEMPLATE = `# Security invariants

Plain-language rules that must hold in this repo. The cg-secscan triager checks each diff
against them. Scanners cannot see these; only a reader of the code can.

<!-- Replace the examples with the rules for this codebase. Keep each one testable by reading code. -->

- Every query on a table that has a tenant/workspace/org column filters by the caller's tenant.
- Every inbound webhook validates the provider's signature before reading the body.
- No user- or tenant-supplied text is interpolated into an LLM system prompt.
- Outbound HTTP requests to user-supplied URLs go through the egress allow-list.
- Secrets are read from the environment or a secrets manager, never from source or config files.
`;

// Outside Windows a pipe is written in the background: exiting at once would cut a long report short.
main().then((code) => process.stdout.write('', () => process.exit(code))).catch((e) => { console.error(`cg-secscan: ${process.env.CG_SECSCAN_DEBUG ? e.stack : e.message}`); process.exit(2); });
