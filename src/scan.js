import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readJson, nowIso, relPosix, matchesAny, gitIgnored } from './util.js';
import { loadConfig } from './config.js';
import { detectRepo } from './detect.js';
import { selectAdapters } from './adapters/index.js';
import { resolveScope, copyScope } from './scope.js';
import { finalize, readCode, numberRepeats, inlineSuppression, configSuppression, applyExcludes, meetsThreshold, sortFindings } from './findings.js';
import { loadBaseline, applyBaseline, resolvedSince } from './baseline.js';
import { npmLockDiff, registryMeta } from './deps.js';
import { dedupeSupplyChain, groupByPackage } from './supplychain.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CG_SECSCAN_VERSION = readJson(path.join(HERE, '..', 'package.json')).version;

/**
 * Run a scan. mode: 'local' | 'ci' | 'hook'.
 * scope: 'full' | 'changed' (files that differ from `base`) | 'staged'. Outside full, code and secret
 * scanners read only those files, and package scanners run only if a lockfile is among them.
 */
export async function runScan(root, {
  mode = 'local', only = null, skip = null, scope: wantScope = 'full', base = null, useBaseline = true, failOn = null, log = () => {},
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
  const selection = selectAdapters(config, detect, { only, skip, mode });

  const scope = resolveScope(root, { scope: wantScope, base, exclude: config.exclude });
  const changedFiles = scope.files || null;
  if (changedFiles) log(`[cg-secscan] scanning ${changedFiles.size} changed file(s)`);
  const lockfileChanged = !changedFiles || Object.values(detect.lockfiles).flat().some((abs) => changedFiles.has(relPosix(root, abs)));
  const subset = changedFiles ? copyScope(root, scope) : null;
  const scanRoot = subset?.dir || root;

  const toolRuns = [];
  let findings = [];
  const codeCache = new Map();
  try {
    for (const row of selection) {
      if (!row.enabled) { toolRuns.push({ tool: row.name, ran: false, reason: row.reason, ...(row.missing ? { missing: true } : {}) }); continue; }
      const packages = row.category === 'supply-chain';
      if (packages && !lockfileChanged) { toolRuns.push({ tool: row.name, ran: false, reason: 'no lockfile changed' }); continue; }
      // a branch can add a secret and delete the file again, so secrets still run on its commits
      if (!packages && subset?.count === 0 && !(row.category === 'secrets' && scope.from)) { toolRuns.push({ tool: row.name, ran: false, reason: 'no changed files' }); continue; }
      const t0 = Date.now();
      log(`[cg-secscan] ${row.name} ${row.version || ''}`.trim());
      let res;
      const where = packages ? root : scanRoot;
      try { res = row.adapter.scan({ root: where, repoRoot: root, scope, bin: row.bin, config, detect, mode }); }
      catch (e) { res = { findings: [], error: e.message }; }
      const list = (res.findings || []).map((f) => finalize(f, readCode(where, f, codeCache)));
      findings.push(...list);
      toolRuns.push({ tool: row.name, ran: true, version: row.version, ms: Date.now() - t0, count: list.length, error: res.error || null, ...(res.partial?.length ? { partial: res.partial } : {}) });
    }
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
  if (useBaseline) applyBaseline(findings, baseline);
  findings.sort(sortFindings);

  // supply-chain diff since the baseline commit
  const deps = [];
  const wantRegistry = mode === 'ci' ? config.supplyChain?.registryMetadata?.ci : config.supplyChain?.registryMetadata?.local;
  for (const lockAbs of detect.lockfiles.npm) {
    try {
      const d = npmLockDiff(root, lockAbs, baseline.commit, { allowedHosts: config.supplyChain?.allowedRegistryHosts });
      if (wantRegistry) {
        for (const p of [...d.added, ...d.changed].slice(0, 40)) {
          const m = await registryMeta(p.name, p.version);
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
  const blocking = newFindings.filter((f) => meetsThreshold(f.severity, threshold)
    || (mode === 'hook' && config.hookFailOnSecrets && f.category === 'secrets'));

  // Zero findings only means something if every scanner that applies here ran to the end.
  const incomplete = [
    ...toolRuns.filter((t) => t.missing).map((t) => ({ tool: t.tool, why: 'not installed' })),
    ...toolRuns.filter((t) => t.ran && t.error).map((t) => ({ tool: t.tool, why: `failed: ${t.error}` })),
  ];
  if (!changedFiles && !toolRuns.some((t) => t.ran)) incomplete.push({ tool: 'all', why: 'no scanner ran' });
  // a finding can only be called resolved by the scanner that reported it, looking at the whole tree
  const trusted = new Set(toolRuns.filter((t) => t.ran && !t.error).map((t) => t.tool));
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
    resolved: useBaseline && !changedFiles ? resolvedSince(findings, baseline).filter((x) => trusted.has(x.tool)) : [],
    baseline: { exists: !!baseline.updatedAt, commit: baseline.commit, updatedAt: baseline.updatedAt, size: Object.keys(baseline.findings).length },
    deps,
    incomplete,
    config,
    ok: blocking.length === 0 && !(mode === 'ci' && config.failOnToolError !== false && incomplete.length > 0),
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
