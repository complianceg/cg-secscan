import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJson, exists, nowIso, relPosix, matchesAny, gitIgnored } from './util.js';
import { loadConfig } from './config.js';
import { detectRepo } from './detect.js';
import { selectAdapters } from './adapters/index.js';
import { resolveScope, copyScope } from './scope.js';
import { runner } from './exec.js';
import { finalize, readCode, numberRepeats, inlineSuppression, configSuppression, applyExcludes, meetsThreshold, sortFindings } from './findings.js';
import { loadBaseline, applyBaseline, resolvedSince, backlog, gateChanges } from './baseline.js';
import { npmLockDiff, registryMeta } from './deps.js';
import { dedupeSupplyChain, groupByPackage } from './supplychain.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CG_SECSCAN_VERSION = readJson(path.join(HERE, '..', 'package.json')).version;

/**
 * Run a scan. mode: 'local' | 'ci' | 'hook'.
 * scope: 'full' | 'changed' (files that differ from `base`) | 'staged'. Outside full, code and secret
 * scanners read only those files, and package scanners run only if a lockfile is among them.
 * additional: also run the additional scanners (default: on full scans only).
 * history: read all of git history for secrets (default: gitleaks.history for this mode).
 */
export async function runScan(root, {
  mode = 'local', only = null, skip = null, scope: wantScope = 'full', base = null, useBaseline = true, failOn = null,
  additional = false, timeLimit = null, history = null, log = () => {},
} = {}) {
  const startedAt = Date.now();
  const config = loadConfig(root);
  // never report on cg-secscan's own checkout or output inside a scanned workspace (CI), whatever the config says
  config.exclude = [...new Set([...(config.exclude || []), '**/.cg-secscan-tool/**', '**/cg-secscan-out/**', '**/.git/**', '**/node_modules/**', '**/.venv/**', '**/venv/**', '**/__pycache__/**'])];
  const detect = detectRepo(root);
  // excluded paths never feed the supply-chain adapters either (e.g. a vulnerable fixture lockfile)
  for (const k of Object.keys(detect.lockfiles)) {
    // cg-secscan-ignore: object-property-injection keys are the fixed ecosystem names from detect.js
    detect.lockfiles[k] = detect.lockfiles[k].filter((abs) => !matchesAny(relPosix(root, abs), config.exclude || []));
  }
  detect.anyLockfile = Object.values(detect.lockfiles).some((a) => a.length > 0);
  const selection = selectAdapters(config, detect, { only, skip, mode, additional: additional || wantScope === 'full' });

  const scope = resolveScope(root, { scope: wantScope, base, exclude: config.exclude });
  const changedFiles = scope.files || null;
  if (changedFiles) log(`[cg-secscan] scanning ${changedFiles.size} changed file(s)`);
  const lockfileChanged = !changedFiles || Object.values(detect.lockfiles).flat().some((abs) => changedFiles.has(relPosix(root, abs)));
  const subset = changedFiles ? copyScope(root, scope) : null;
  const scanRoot = subset?.dir || root;
  const minutes = timeLimit ?? config.timeLimitMinutes?.[changedFiles ? 'changed' : 'full'];
  if (!(minutes > 0)) throw new Error(`the time limit must be a number of minutes above 0, not ${minutes}`);
  const exec = runner(minutes, startedAt);

  const toolRuns = [];
  let findings = [];
  const codeCache = new Map();
  try {
    const scanOne = async (row) => {
      const about = { tool: row.name, mandatory: row.mandatory };
      const notRun = (reason) => ({ run: { ...about, ran: false, reason }, list: [] });
      if (!row.enabled) return { run: { ...about, ran: false, reason: row.reason, ...(row.missing ? { missing: true } : {}), ...(row.leftOut ? { leftOut: true } : {}) }, list: [] };
      const packages = row.category === 'supply-chain';
      if (packages && !lockfileChanged) return notRun('no lockfile changed');
      // a branch can add a secret and delete the file again, so secrets still run on its commits
      if (!packages && subset?.count === 0 && !(row.category === 'secrets' && scope.from)) return notRun('no changed files');
      const t0 = Date.now();
      log(`[cg-secscan] ${row.name} ${row.version || ''}`.trim());
      let res;
      const where = packages ? root : scanRoot;
      try { res = await row.adapter.scan({ root: where, repoRoot: root, scope, bin: row.bin, config, detect, mode, exec, history }); }
      catch (e) { res = { findings: [], error: e.message }; }
      const list = (res.findings || []).map((f) => finalize(f, readCode(where, f, codeCache)));
      return { list, run: { ...about, ran: true, version: row.version, ms: Date.now() - t0, count: list.length, error: res.error || null, ...(res.partial?.length ? { partial: res.partial } : {}), ...(res.allHistory ? { allHistory: true } : {}) } };
    };
    // Side by side, but the mandatory ones first: the others must not slow them down or use up their time.
    const done = new Map();
    for (const mandatory of [true, false]) {
      await Promise.all(selection.filter((row) => row.mandatory === mandatory).map(async (row) => done.set(row, await scanOne(row))));
    }
    for (const row of selection) { const { run, list } = done.get(row); toolRuns.push(run); for (const f of list) findings.push(f); }
  } finally { subset?.remove(); }
  numberRepeats(findings);

  const included = applyExcludes(findings, config.exclude);
  const excluded = findings.length - included.length;
  findings = dedupeSupplyChain(included, root);
  markGitignoredSecrets(findings, root, detect);
  if (changedFiles) {
    findings = findings.filter((f) => f.category === 'supply-chain' || f.extra.historyOnly || (f.file && changedFiles.has(f.file)));
  }

  // suppressions
  const cache = new Map();
  for (const f of findings) {
    const s = inlineSuppression(root, f, cache) || configSuppression(f, config.suppress);
    if (s) { f.status = 'suppressed'; f.suppressedBy = `${s.kind}: ${s.reason}`; }
  }

  // baseline
  const baseline = loadBaseline(root);
  if (useBaseline) applyBaseline(findings, baseline, config);
  findings.sort(sortFindings);

  // supply-chain diff since the baseline commit
  const deps = [];
  const wantRegistry = mode === 'ci' ? config.supplyChain?.registryMetadata?.ci : config.supplyChain?.registryMetadata?.local;
  for (const lockAbs of detect.lockfiles.npm) {
    try {
      const d = npmLockDiff(root, lockAbs, baseline.commit, { allowedHosts: config.supplyChain?.allowedRegistryHosts });
      if (wantRegistry) {
        const look = [...d.added, ...d.changed].slice(0, 40);
        const metas = await Promise.all(look.map((p) => registryMeta(p.name, p.version)));
        for (const [i, p] of look.entries()) {
          const m = metas[i];
          if (!m) continue;
          p.meta = m;
          if (m.ageDays !== null && m.ageDays < 7) d.flags.push({ kind: 'fresh-publish', package: p.name, version: p.version, detail: `published ${m.ageDays} day(s) ago` });
          if (m.deprecated) d.flags.push({ kind: 'deprecated', package: p.name, version: p.version, detail: 'version is deprecated' });
        }
      }
      deps.push(d);
    } catch (e) { deps.push({ lockfile: lockAbs, error: e.message, added: [], removed: [], changed: [], flags: [] }); }
  }

  const threshold = failOn || config.failOn?.[mode] || 'none';
  const newFindings = findings.filter((f) => f.status === 'new');
  const mandatoryTools = new Set(selection.filter((row) => row.mandatory).map((row) => row.name));
  const serious = newFindings.filter((f) => meetsThreshold(f.severity, threshold)
    || (mode === 'hook' && config.hookFailOnSecrets && f.category === 'secrets'));
  const blocking = serious.filter((f) => mandatoryTools.has(f.tool));

  // Zero findings only means something if every mandatory scanner that applies here ran to the end.
  const problems = toolRuns.filter((t) => t.missing || t.leftOut || t.error)
    .map((t) => ({ tool: t.tool, mandatory: t.mandatory, why: t.missing ? 'not installed' : t.leftOut ? t.reason : `failed: ${t.error}` }));
  const pick = (mandatory) => problems.filter((p) => p.mandatory === mandatory).map(({ tool, why }) => ({ tool, why }));
  const incomplete = pick(true);
  const notes = [];
  for (const name of mandatoryTools) if (config.adapters?.[name] === false) notes.push(`adapters.${name}: false is ignored, because ${name} is mandatory`);
  if (config.failOnToolError === false) notes.push('failOnToolError: false is ignored: an incomplete scan always fails CI');
  if (!changedFiles && !toolRuns.some((t) => t.ran)) incomplete.push({ tool: 'all', why: 'no scanner ran' });
  // A finding can only be called resolved by the scanner that reported it, looking at the whole tree, in
  // a file it could read. A deleted secret is still in history, so that has to be read as well.
  const clean = new Map(toolRuns.filter((t) => t.ran && !t.error).map((t) => [t.tool, t]));
  const couldSee = (x) => {
    if (changedFiles) return false;
    if (x.category !== 'secrets' && x.file && !exists(path.resolve(root, x.file))) return true; // the file is gone
    const run = clean.get(x.tool);
    return !!run && !run.partial?.includes(x.file) && !(x.file && matchesAny(x.file, config.exclude))
      && (x.category !== 'secrets' || !detect.hasGit || !!run.allHistory);
  };
  const gone = resolvedSince(findings, baseline);
  const resolved = useBaseline ? gone.filter(couldSee) : [];
  const toolVersions = Object.fromEntries(toolRuns.filter((t) => t.ran).map((t) => [t.tool, t.version]));
  return {
    cgSecscanVersion: CG_SECSCAN_VERSION,
    root, mode, startedAt: new Date(startedAt).toISOString(), finishedAt: nowIso(), ms: Date.now() - startedAt,
    detect: { languages: Object.fromEntries(detect.languages), lockfiles: Object.fromEntries(Object.entries(detect.lockfiles).map(([k, v]) => [k, v.length])), files: detect.fileCount },
    scope: { kind: scope.kind, base: scope.base || null, files: changedFiles ? changedFiles.size : null },
    partial: toolRuns.flatMap((t) => (t.partial || []).map((file) => ({ tool: t.tool, file }))),
    toolRuns, toolVersions,
    threshold,
    counts: { ...summarize(findings), excluded },
    suppressedBy: groupSuppressions(findings),
    findings,
    newFindings,
    newPackages: groupByPackage(newFindings),
    blocking,
    advisory: serious.length - blocking.length,
    resolved,
    backlog: useBaseline ? backlog(findings, baseline, resolved, config) : null,
    unchecked: changedFiles ? [] : gone.filter((x) => !couldSee(x)).map((x) => x.fingerprint),
    gateChanges: gateChanges(root, scope.from),
    timeLimit: minutes,
    baseline: { exists: !!baseline.updatedAt, commit: baseline.commit, updatedAt: baseline.updatedAt, size: Object.keys(baseline.findings).length },
    deps,
    incomplete,
    warnings: pick(false),
    notes,
    config,
    ok: blocking.length === 0 && !(mode === 'ci' && incomplete.length > 0),
  };
}

/**
 * gitleaks' directory mode does not honour .gitignore, so a developer's local .env shows up
 * as if it were in the repo. Those stay visible (a laptop leak still matters) but drop to
 * low, never block, and are labelled so the baseline does not fill with local files.
 */
function markGitignoredSecrets(findings, root, detect) {
  if (!detect.hasGit) return;
  const secrets = findings.filter((f) => f.category === 'secrets' && f.file && !f.extra?.commit);
  if (!secrets.length) return;
  const ignored = gitIgnored(root, [...new Set(secrets.map((f) => f.file))]);
  for (const f of secrets) {
    if (!ignored.has(f.file)) continue;
    f.severity = 'low';
    f.extra.gitignored = true;
    f.message = `[gitignored, local file only] ${f.message}`;
  }
}

/** What each suppression hides, biggest first. */
function groupSuppressions(findings) {
  const by = new Map();
  for (const f of findings) if (f.status === 'suppressed') by.set(f.suppressedBy, (by.get(f.suppressedBy) || 0) + 1);
  return [...by].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count);
}

function summarize(findings) {
  const c = { total: findings.length, new: 0, baseline: 0, suppressed: 0, bySeverity: {}, byTool: {}, byCategory: {} };
  for (const f of findings) {
    c[f.status] = (c[f.status] || 0) + 1;
    if (f.status === 'new') {
      c.bySeverity[f.severity] = (c.bySeverity[f.severity] || 0) + 1;
      c.byTool[f.tool] = (c.byTool[f.tool] || 0) + 1;
      c.byCategory[f.category] = (c.byCategory[f.category] || 0) + 1;
    }
  }
  return c;
}
