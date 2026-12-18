const SEV_ICON = { critical: '🟥', high: '🟧', medium: '🟨', low: '🟦', info: '⬜' };

export function toMarkdown(r, { maxPerSection = 60 } = {}) {
  const L = [];
  const verdict = verdictOf(r);
  L.push(`## cg-secscan ${r.cgSecscanVersion} · ${r.mode} · ${verdict.icon} ${verdict.text}`);
  L.push('');
  L.push(`**${headline(r)}**`);
  L.push('');
  L.push(`Scope: ${scopeText(r)}.`);
  L.push('');
  if (r.incomplete.length) {
    L.push('> ⚠️ **This scan is incomplete, so missing findings prove nothing.**');
    for (const x of r.incomplete) L.push(`> - ${x.tool}: ${oneLine(x.why).slice(0, 300)}`);
    L.push('');
  }
  if (r.gateChanges) { L.push(`> ⚠️ **${gateText(r)}** Check this before approving.`); L.push(''); }
  if (r.warnings.length) {
    L.push('Additional scanners with a problem (does not affect the result):');
    L.push('');
    for (const x of r.warnings) L.push(`- ${x.tool}: ${oneLine(x.why).slice(0, 300)}`);
    L.push('');
  }
  for (const n of r.notes) L.push(`> ℹ️ ${n}`, '');
  if (r.partial.length) {
    L.push(`> ℹ️ ${partialText(r)}: ${r.partial.slice(0, 10).map((x) => x.file).join(', ')}${r.partial.length > 10 ? ', …' : ''}`);
    L.push('');
  }
  if (r.suppressedBy.length) {
    L.push('Hidden by these suppressions (full list in `suppressed.md`):');
    L.push('');
    for (const x of r.suppressedBy.slice(0, 10)) L.push(`- ${x.count} × ${oneLine(x.reason)}`);
    if (r.suppressedBy.length > 10) L.push(`- …and ${r.suppressedBy.length - 10} more`);
    L.push('');
  }
  const ran = r.toolRuns.filter((t) => t.ran);
  const skipped = r.toolRuns.filter((t) => !t.ran);
  L.push(`Scanned ${r.detect.files} files in ${(r.ms / 1000).toFixed(1)}s. Tools: ${ran.map((t) => `${t.tool} ${t.version || ''}`.trim()).join(', ') || 'none'}.` +
    (skipped.length ? ` Skipped: ${skipped.map((t) => `${t.tool} (${t.reason})`).join('; ')}.` : ''));
  const sev = Object.entries(r.counts.bySeverity).sort((a, b) => sevRank(b[0]) - sevRank(a[0])).map(([s, n]) => `${SEV_ICON[s] || ''} ${n} ${s}`).join(' · ');
  if (sev) L.push(`\nNew by severity: ${sev}`);
  if (!r.baseline.exists) L.push('\n_No baseline yet. Run `cg-secscan baseline update` after review to record the current state._');
  else L.push(`\nBaseline: ${r.baseline.size} known finding(s), updated ${r.baseline.updatedAt}${r.baseline.commit ? ` at ${r.baseline.commit.slice(0, 8)}` : ''}.`);
  L.push('');

  if (r.newFindings.length) {
    L.push(`### New findings (${r.newFindings.length})`);
    L.push('');
    const code = individually(r.newFindings);
    for (const f of code.slice(0, maxPerSection)) L.push(fmtFinding(f));
    if (code.length > maxPerSection) L.push(`\n…and ${code.length - maxPerSection} more (see JSON/SARIF).`);
    if (code.length) L.push('');
    const ids = r.newFindings.filter(isPossibleId);
    if (ids.length) {
      L.push(`#### Possible record IDs, need review (${ids.length})`);
      L.push('');
      L.push('UUIDs in a field called `key`. Often an internal id, sometimes a real key. They count like any other finding.');
      L.push('');
      const files = fileCounts(ids);
      for (const [file, n] of files.slice(0, maxPerSection)) L.push(`- ${file}: ${n}`);
      if (files.length > maxPerSection) L.push(`- …and ${files.length - maxPerSection} more files (see JSON/SARIF)`);
      L.push('');
    }
    const pk = r.newPackages;
    if (pk.length) {
      L.push(`#### Vulnerable packages (${pk.length} packages, ${pk.reduce((n, p) => n + p.total, 0)} advisories)`);
      L.push('');
      L.push('| package | advisories | used | fix |');
      L.push('|---|---|---|---|');
      for (const p of pk.slice(0, maxPerSection)) L.push(`| \`${p.package}@${p.version}\`${p.estimated ? ' (version estimated)' : ''} ${p.file} | ${fmtCounts(p, true)} | ${fmtUse(p) || '-'} | ${fmtFix(p)} |`);
      if (pk.length > maxPerSection) L.push(`\n…and ${pk.length - maxPerSection} more packages (see JSON/SARIF).`);
      const est = pk.filter((p) => p.estimated);
      if (est.length) L.push(`\n_Version estimated_ (${est.length} package${est.length === 1 ? '' : 's'}, ${est.reduce((n, p) => n + p.total, 0)} advisories): the file does not pin these, so osv-scanner picked a version that may not be the one installed. They still count. Pin them, or check the installed version (\`pip show <package>\`).`);
      L.push('');
    }
  } else {
    L.push('### New findings\n\nNone.\n');
  }

  const b = r.backlog;
  if (b?.open) {
    L.push(`### Known and still open (${b.open})`);
    L.push('');
    L.push(`Not fixed, and not new. Counted over the whole repository: ${fmtCounts(b, true)}.${backlogDetail(b)}`);
    L.push('');
    if (b.overdue) {
      L.push(`Overdue (${b.overdue}):`, '');
      for (const x of b.overdueList.slice(0, 20)) L.push(`- ${SEV_ICON[x.severity] || ''} **${x.severity}** \`${x.ruleId}\` ${loc(x)} · due ${x.due} · ${x.owner || 'no owner'}`);
      if (b.overdue > 20) L.push(`- …and ${b.overdue - 20} more (\`cg-secscan baseline list --overdue\`)`);
      L.push('');
    }
  }

  const depsWithChange = r.deps.filter((d) => d.added?.length || d.changed?.length || d.removed?.length || d.flags?.length || d.error);
  if (depsWithChange.length) {
    L.push('### Dependency changes since baseline');
    L.push('');
    for (const d of depsWithChange) {
      if (d.error) { L.push(`- ${d.lockfile}: error ${d.error}`); continue; }
      L.push(`**${d.lockfile}** (${d.total} packages${d.since ? `, since ${String(d.since).slice(0, 8)}` : ', no baseline commit'}): +${d.added.length} added, ~${d.changed.length} changed, -${d.removed.length} removed`);
      for (const fl of d.flags) L.push(`- ⚠️ ${fl.kind}: \`${fl.package}@${fl.version}\` — ${fl.detail}`);
      const show = [...d.added.map((p) => `+ ${p.name}@${p.version}${p.dev ? ' (dev)' : ''}${p.meta?.ageDays != null ? `, ${p.meta.ageDays}d old` : ''}`),
        ...d.changed.map((p) => `~ ${p.name} ${p.from} → ${p.version}`)].slice(0, 30);
      if (show.length) { L.push('```'); L.push(...show); L.push('```'); }
    }
    L.push('');
  }

  if (r.resolved.length) {
    L.push(`### Resolved since baseline (${r.resolved.length})`);
    L.push('');
    for (const x of r.resolved.slice(0, 20)) L.push(`- ${x.tool} ${x.ruleId} ${x.file || ''}${x.line ? `:${x.line}` : ''}`);
    if (r.resolved.length > 20) L.push(`- …and ${r.resolved.length - 20} more`);
    L.push('\n_Run `cg-secscan baseline update` to drop them from the baseline._\n');
  }

  return L.join('\n');
}

/** PASS is only for a complete scan with nothing blocking. Without a threshold nothing can fail, so it says DONE. */
function verdictOf(r) {
  const blocking = r.blocking.length ? `FAIL (${r.blocking.length} blocking, threshold ${r.threshold})` : '';
  if (r.incomplete.length) return { icon: r.ok ? '⚠️' : '❌', text: [blocking, 'INCOMPLETE'].filter(Boolean).join(' · ') };
  if (blocking) return { icon: '❌', text: blocking };
  if (r.mode === 'hook') return { icon: '✅', text: 'PASS (staged files only)' };
  if (r.threshold === 'none') return { icon: 'ℹ️', text: 'DONE (no threshold set, so nothing can fail)' };
  if (r.scope.kind !== 'full' && !r.scope.files) return { icon: 'ℹ️', text: 'NOTHING TO SCAN (no files changed)' };
  const from = r.advisory ? ` from the mandatory scanners; ${r.advisory} from the additional ones to review` : '';
  return { icon: '✅', text: `PASS (nothing new at ${r.threshold} or above${from}${r.scope.kind === 'full' ? '' : ', changed files only'})` };
}

function scopeText(r) {
  if (r.scope.kind === 'full') return 'full repository';
  const what = r.scope.kind === 'staged' ? 'staged for commit' : `changed since ${r.scope.base}`;
  return `${r.scope.files} file(s) ${what}; the rest of the repository was not scanned`;
}
function partialText(r) { return `${r.partial.length} file(s) were only partly read by ${[...new Set(r.partial.map((x) => x.tool))].join(', ')}`; }

function headline(r) {
  const c = r.counts, b = r.backlog;
  return [
    `${c.new || 0} to review`,
    b ? `${b.open} known and still open${b.overdue ? ` (${b.overdue} overdue)` : ''}` : 'baseline not used',
    b?.accepted ? `${b.accepted} accepted risks` : '',
    b?.falsePositive ? `${b.falsePositive} marked false positive` : '',
    b?.rotated ? `${b.rotated} rotated secrets` : '',
    `${c.suppressed || 0} hidden by suppressions`,
    `${c.excluded || 0} in excluded paths`,
    c.ownFiles ? `${c.ownFiles} in cg-secscan's own test files (not this repository)` : '',
  ].filter(Boolean).join(' · ');
}

function backlogDetail(b) {
  return [b.secrets ? ` ${b.secrets} secret(s) to rotate or check.` : '', b.unowned ? ` ${b.unowned} without an owner.` : ''].join('');
}

function gateText(r) {
  const g = r.gateChanges;
  const parts = [g.added && `adds ${g.added} baseline entries`, g.edited && `edits ${g.edited}`, g.removed && `removes ${g.removed}`, g.config && 'changes .cg-secscan.json'].filter(Boolean);
  return `This branch changes what the scan lets through: ${parts.join(', ')}.`;
}

/** Every suppressed finding, uncapped: the report itself only shows totals per suppression. */
export function toSuppressedList(r) {
  const L = [`# Suppressed findings (${r.counts.suppressed || 0})`, ''];
  for (const { reason, count } of r.suppressedBy) {
    L.push(`## ${count} × ${oneLine(reason)}`, '');
    for (const f of r.findings) if (f.suppressedBy === reason) L.push(fmtFinding(f));
    L.push('');
  }
  if (!r.suppressedBy.length) L.push('None.');
  return L.join('\n');
}

function isPossibleId(f) { return !!f.extra?.possibleRecordId; }
function individually(list) { return list.filter((f) => !isGrouped(f) && !isPossibleId(f)); }
function fileCounts(list) {
  const by = new Map();
  for (const f of list) by.set(f.file, (by.get(f.file) || 0) + 1);
  return [...by].sort((a, b) => b[1] - a[1]);
}

// Supply-chain findings are shown per package; everything else one by one.
function isGrouped(f) { return f.category === 'supply-chain' && !!f.extra?.package; }
function fmtCounts(p, icons) {
  return Object.entries(p.bySeverity).sort((a, b) => sevRank(b[0]) - sevRank(a[0])).map(([s, n]) => `${icons ? `${SEV_ICON[s] || ''} ` : ''}${n} ${s}`).join(', ');
}
function fmtUse(p) {
  return [p.direct === null ? '' : p.direct ? 'direct' : 'transitive', p.dev ? 'dev only' : ''].filter(Boolean).join(', ');
}
function fmtFix(p) {
  if (!p.upgradeTo) return 'none listed';
  return `>= ${p.upgradeTo}${p.unfixed ? ` (${p.unfixed} without a listed fix)` : ''}`;
}

function fmtFinding(f) {
  const head = `- ${SEV_ICON[f.severity] || ''} **${f.severity}** \`${f.ruleId}\` ${loc(f)}`;
  const body = `  ${oneLine(f.message)}${f.cwe ? ` [${f.cwe}]` : ''}${f.extra?.confidence ? ` (confidence ${f.extra.confidence})` : ''}`;
  const snip = f.snippet && f.category === 'sast' ? `\n  \`${oneLine(f.snippet).slice(0, 140)}\`` : '';
  const known = f.tracked ? `\n  Already in the baseline${f.tracked.owner ? ` (${f.tracked.owner})` : ''}, but a secret counts until it is marked rotated or false-positive.` : '';
  const same = f.extra?.sameCodeAtLines ? `\n  Same code at lines ${f.extra.sameCodeAtLines.join(', ')}: check each.` : '';
  return `${head}\n${body}${snip}${same}${known}`;
}

function loc(f) { return f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : ''; }
function oneLine(s) { return String(s || '').replace(/\s+/g, ' ').trim(); }
function sevRank(s) { return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[s] ?? 0; }

/** Compact text for terminals and hook output. */
export function toText(r) {
  const lines = [];
  lines.push(`cg-secscan ${r.mode}: ${verdictOf(r).text} · ${(r.ms / 1000).toFixed(1)}s`);
  lines.push(`  ${headline(r)}`);
  lines.push(`  scope: ${scopeText(r)}`);
  if (r.partial.length) lines.push(`  note: ${partialText(r)} (listed in report.json)`);
  for (const x of r.suppressedBy.slice(0, 10)) lines.push(`    hidden: ${x.count} × ${oneLine(x.reason).slice(0, 140)}`);
  for (const x of r.incomplete) lines.push(`  INCOMPLETE  ${x.tool}: ${oneLine(x.why).slice(0, 200)}`);
  if (r.gateChanges) lines.push(`  CHECK  ${gateText(r)}`);
  for (const x of r.warnings) lines.push(`  warning  ${x.tool} (additional): ${oneLine(x.why).slice(0, 200)}`);
  for (const n of r.notes) lines.push(`  note: ${n}`);
  for (const t of r.toolRuns) lines.push(`  ${t.ran ? '✓' : '·'} ${t.tool.padEnd(12)} ${t.ran ? `${t.count} finding(s) in ${t.ms}ms${t.error ? ` ⚠ ${t.error}` : ''}` : t.reason}`);
  if (r.newFindings.length) {
    lines.push('');
    const code = individually(r.newFindings);
    for (const f of code.slice(0, 40)) lines.push(`  ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId}  ${loc(f)}\n           ${oneLine(f.message).slice(0, 160)}`);
    if (code.length > 40) lines.push(`  …and ${code.length - 40} more`);
    const ids = r.newFindings.filter(isPossibleId);
    if (ids.length) lines.push(`  REVIEW   ${ids.length} possible record ID(s) in ${fileCounts(ids).length} file(s): UUIDs in a field called "key", any of which may be a real key`);
    for (const p of r.newPackages.slice(0, 40)) lines.push(`  PACKAGE  ${p.package}@${p.version}${p.estimated ? ' (version estimated, not pinned)' : ''}  ${fmtCounts(p)}${fmtUse(p) ? ` (${fmtUse(p)})` : ''}  fix: ${fmtFix(p)}`);
    if (r.newPackages.length > 40) lines.push(`  …and ${r.newPackages.length - 40} more packages`);
  }
  if (r.backlog?.open) {
    lines.push('', `  KNOWN    ${r.backlog.open} still open: ${fmtCounts(r.backlog)}.${backlogDetail(r.backlog)}`);
    for (const x of r.backlog.overdueList.slice(0, 10)) lines.push(`  OVERDUE  ${x.severity.padEnd(8)} ${x.ruleId}  ${loc(x)}  due ${x.due}, ${x.owner || 'no owner'}`);
    if (r.backlog.overdue > 10) lines.push(`  …and ${r.backlog.overdue - 10} more overdue`);
  }
  for (const d of r.deps) for (const fl of d.flags || []) lines.push(`  DEP      ${fl.kind} ${fl.package}@${fl.version}: ${fl.detail}`);
  if (r.blocking.length) lines.push(`\n${r.blocking.length} blocking finding(s) at threshold "${r.threshold}".`);
  return lines.join('\n');
}
