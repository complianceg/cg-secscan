---
name: cg-secscan
description: Run a full security scan of the current repo (SAST via Sighthound and Semgrep, secrets via gitleaks, supply chain via npm audit and osv-scanner), triage every new finding by reading the code, check the diff against the repo's security invariants, and report confirmed issues with fixes. Use when asked to scan for vulnerabilities, run SAST, check dependencies, review security before shipping, or when a commit hook or CI job reported cg-secscan findings. Optional argument: a path (default: repo root) or "--changed" to limit SAST findings to files changed since the default branch.
---

# cg-secscan

cg-secscan is a repo-agnostic CLI that runs whichever scanners apply, merges everything into
one fingerprinted finding list, separates what the committed baseline already knows, and fails
on new findings above a threshold. Semgrep, gitleaks and osv-scanner are mandatory and decide
the result; Sighthound, npm audit and pip-audit are additional and only run on full scans or
with `--additional`. You add the two things no scanner can do: read
the code around each new finding to confirm or dismiss it, and check the diff against
the plain-language invariants in `.cg-secscan/invariants.md`.

## Run it

```bash
# CG_SECSCAN_HOME points at a checkout of cg-secscan if the user has set it; otherwise npx fetches it from GitHub.
# Variables do not survive between commands: repeat these two lines in each one.
CG_SECSCAN="${CG_SECSCAN_HOME:+node $CG_SECSCAN_HOME/bin/cg-secscan.js}"; CG_SECSCAN="${CG_SECSCAN:-npx --yes github:complianceg/cg-secscan}"

OUT="$(git rev-parse --absolute-git-dir)/cg-secscan-report"   # inside .git: never committed, never scanned

$CG_SECSCAN tools status                       # what is installed; `tools install` fetches pinned osv-scanner + gitleaks
$CG_SECSCAN scan --quiet --out "$OUT"           # full scan; then read $OUT/report.json
$CG_SECSCAN scan --quiet --out "$OUT" --scope changed --base origin/main   # only files changed on this branch
$CG_SECSCAN deps                               # lockfile diff since the baseline commit
```

A full scan of a large repo takes minutes, so give the command a long timeout or run it in the background.

Only if the repo has no `.cg-secscan/baseline.json`, run `$CG_SECSCAN init` first, on the main branch (it
detects the stack, writes config, an invariants stub, and a baseline from the current state). Never run it on a
feature branch or when a baseline exists: the new findings would be recorded as known. Tell the user
the baseline recorded N existing findings, that those are known but not fixed, and that secrets
keep failing CI until they are marked `rotated` or `false-positive`.

Exit code 1 means new findings met the threshold. That is information, not an error.

## Triage every new finding by reading code

Open each `newFindings[]` entry's file at its line and decide **confirmed** or
**dismissed**. Write one line of reasoning per finding. Rules of thumb:

- `extra.taintFlow === true` (Sighthound) or a Semgrep rule with `confidence: HIGH`:
  treat as real until the code shows a guard the scanner missed (validation, allow-list,
  parameterised query, path normalisation with a root check).
- `extra.taintFlow === false`: sink-only pattern hit. Real only if the value can come
  from a request, a message, a file upload, or another tenant. Loop indexes, typed
  arrays, `Intl.formatToParts`, and CLI flags in operator scripts are not.
- Secrets: confirmed unless the value is clearly a documented example or a test fixture
  labelled as such. A real secret in history needs rotation, not just deletion.
- Supply chain: confirmed if a fix exists. Mark `extra.dev === true` as lower priority.
  Group rows by package; one upgrade usually clears several advisories.
- Never dismiss for "we trust the caller". Say who the caller is and why it cannot be
  a tenant or an attacker.

## Check the invariants

Read `.cg-secscan/invariants.md`. For each rule, look at the diff (or the files the user
named) for a violation. Report violations as findings with the invariant quoted. This is
the part that catches tenant-scoping bugs and missing signature checks that no scanner sees.

## Report format

1. One line: files scanned, tools that ran, new findings, how many confirmed after triage.
2. **Confirmed** findings, most severe first. Each: `file:line`, the flow in one sentence,
   the impact, and a concrete fix. For dependencies: the package, the upgrade, whether it
   is a major bump.
3. **Invariant violations**, if any, with the rule quoted.
4. **Dependency changes** since baseline that carry a flag (install script, unusual
   registry host, git URL, published under 7 days ago).
5. **Known and still open**: the count in `backlog`, how many are overdue and how many have no
   owner. Never describe these as resolved. If `gateChanges` is set, say what the branch changed.
   If `incomplete` is not empty, say so first: the scan proves nothing about what did not run.
6. **Dismissed** findings as a short list with the reason each, so the user can spot-check.
7. Whether to run `cg-secscan baseline update` (only after the user has seen the confirmed list).

Do not paste raw scanner output. Do not include secret values, redacted or not.

## Fixing

If the user asks you to fix: apply the change, re-run the scan on the changed files, and
show that the finding is gone. Add an inline `// cg-secscan-ignore: <rule> <reason>` only
for a confirmed false positive, with a reason a reviewer can verify.

## Suppressions

- Inline: `cg-secscan-ignore[: <rule-id>] <reason>` in a comment on the line or the line above.
- Config: `suppress: [{ rule, path, reason, expires }]` in `.cg-secscan.json`. Prefer an
  `expires` date for accepted risk so it comes back for review.
- For a finding already in the baseline: `cg-secscan baseline set --id <id> --status accepted|false-positive|rotated
  --reason "..." --approved-by <who>`. The user decides and approves, never you.

## Modes and thresholds

- Local: reports, never fails, unless `--fail-on` is given.
- Commit hook (`cg-secscan hook install`): staged files, gitleaks, and osv-scanner when a
  lockfile is staged. Blocks only on a new secret.
- CI (`--ci`): full history for gitleaks, registry metadata for new packages, fails on
  new high/critical against the committed baseline, or when a mandatory scanner did not finish.
