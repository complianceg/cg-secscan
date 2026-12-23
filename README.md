# cg-secscan

One security scan for any repo. It runs the scanners that apply, merges their output into
a single fingerprinted finding list, separates what is new from what is already known, and fails
only on new findings above a threshold. A Claude Code plugin does the part scanners cannot:
reading the code around each finding and checking your diff against the security rules
you wrote down.

Semgrep, gitleaks and osv-scanner are **mandatory**: they run on every scan and decide the result,
and without them a scan is INCOMPLETE. Sighthound, npm audit and pip-audit are **additional**: they
run on full scans (or with `--additional`), for review only, and never fail a build.

| Layer | Tool | Finds |
|---|---|---|
| SAST | [Sighthound](https://github.com/Corgea/Sighthound) (tree-sitter, taint) | injection, SSRF, path traversal, XSS, eval |
| SAST | [Semgrep CE](https://github.com/semgrep/semgrep) | the same classes with 2,000+ framework-aware rules |
| Secrets | [gitleaks](https://github.com/gitleaks/gitleaks), and Semgrep's secret rules | tokens and keys in the tree or the history (Semgrep: the tree only) |
| Supply chain | `npm audit` + [osv-scanner](https://github.com/google/osv-scanner) | known advisories in npm, Python (uv, poetry, Pipfile, PDM, requirements), Go, Cargo, Ruby, PHP lockfiles, deduped |
| Supply chain | [pip-audit](https://github.com/pypa/pip-audit) (CI, or where pip works) | pinned `requirements*.txt` against the PyPI advisory DB, merged with the osv rows |
| Supply chain | built-in lockfile diff | new packages with install scripts, unusual registry hosts, git URLs, fresh publishes |
| Judgment | Claude Code plugin | confirms or dismisses each finding by reading code; checks `.cg-secscan/invariants.md` |

Zero runtime dependencies for scanning; only the optional triage step installs one, the Anthropic
SDK, pinned in `package-lock.json`. Node 20+. Binaries are pinned by version and SHA-256 in
[`tools.json`](tools.json) and verified before install.

## Quick start

```bash
npx --yes github:complianceg/cg-secscan init --hook      # detect stack, write config + baseline, install pre-commit hook
npx --yes github:complianceg/cg-secscan scan             # what is new since the baseline
npx --yes github:complianceg/cg-secscan scan --ci        # fail on new high/critical, markdown report
```

`init` writes three files you commit:

- `.cg-secscan.json`: adapters, excludes, thresholds, suppressions, Semgrep rulesets.
- `.cg-secscan/baseline.json`: every known finding, with its status, owner and due date.
- `.cg-secscan/invariants.md`: plain-language rules for this repo that the Claude plugin checks.

Scanner binaries land in `~/.cg-secscan/bin`, or `CG_SECSCAN_TOOLS_DIR` if set. `cg-secscan tools status`
shows what is installed; `cg-secscan tools install` fetches osv-scanner and gitleaks. Sighthound
needs a Rust build (`cargo install --git https://github.com/Corgea/Sighthound --tag 1.0 sighthound`)
and Semgrep and pip-audit install with pip. Without Semgrep a local scan still runs, but says
INCOMPLETE. A `pyproject.toml` without a lockfile
is reported as a gap: Python supply chain needs `uv.lock`, `poetry.lock` or pinned requirements.
For a package a `requirements*.txt` does not pin, osv-scanner picks a version itself, which may not
be the one installed: those findings still count, marked "version estimated".

## Where it runs

| Where | Command | Scope | Fails on |
|---|---|---|---|
| Commit hook | installed by `init --hook` | staged files; gitleaks, and osv-scanner if a lockfile is staged | a new secret |
| Local | `cg-secscan scan` | whole tree, every installed tool | nothing, unless `--fail-on` |
| CI, pull request | reusable workflow, `scope: changed` | changed files, mandatory scanners, 10 minutes at most | new high/critical, any unsettled secret, or INCOMPLETE |
| CI, nightly | reusable workflow, `scope: full` | whole tree and history, all tools, 60 minutes at most | the same |
| Claude Code | `/cg-secscan` | all of the above, plus triage and invariants | your judgment |

Thresholds are per mode in `.cg-secscan.json`:

```json
{ "failOn": { "local": "none", "ci": "high", "hook": "none" }, "hookFailOnSecrets": true }
```

### Full or changed files

```
cg-secscan scan --scope full                          # the whole repository (default)
cg-secscan scan --scope changed --base origin/main    # only files changed on this branch
```

On GitHub the same choice is a dropdown: Actions > security > Run workflow (see `docs/security.yml`,
which scans changed files on pull requests and everything at night).

`changed` covers files that differ from where the branch left `--base`, including uncommitted and
new ones, plus secrets in the branch's own commits. Packages are checked when a lockfile changed.
It cannot see a problem in a file the branch did not touch, or a data flow that crosses into one, so
keep a regular full scan. Every report states its scope, and a base that cannot be found is an
error, not an empty scan.

## Baseline and fingerprints

A finding's identity is its tool, rule, file and normalised code snippet, not its line
number. Editing code above a finding does not make it "new"; changing the flagged code
does. The same flagged code appearing again in a file counts as a new finding. Supply-chain findings key on advisory, package, version and lockfile. Secrets key
on a hash of the value, never the value.

`cg-secscan baseline update` runs a full scan and records what it finds. Owners, statuses and due
dates are kept, fixed findings drop out, and entries whose scanner did not finish stay.

## Keeping track of known findings

In the baseline means known, not fixed. Every report, whatever it scanned, counts what is known and
still open in the whole repository, and lists what is overdue.

Each entry has a status, an owner and a due date. The due date is set when a finding is first
recorded: 7 days for critical, 30 for high, 90 for medium (`dueDays` in `.cg-secscan.json`).

| Status | Meaning |
|---|---|
| `open` | still to be fixed |
| `accepted` | a risk taken on purpose until its due date, then open again |
| `false-positive` | checked, not a problem |
| `rotated` | a secret that no longer works |

Everything but `open` needs a reason and the name of who approved it:

```bash
cg-secscan baseline list --overdue
cg-secscan baseline set --path "server/**" --owner payments-team
cg-secscan baseline set --id 3f9a1c20 --status false-positive --reason "input is a constant" --approved-by sam
```

- A secret cannot be accepted. It keeps failing every scan that reads it until it is marked
  `rotated` or `false-positive`. Possible record IDs are the exception: they are tracked like any
  other finding, since most of them are not secrets. This holds for a secret Semgrep finds, too: a
  token one scanner misses, the other may not.
- Overdue findings are reported, they do not fail the scan.
- A finding is only called resolved by a full scan in which its own scanner finished and could read
  the file. Until then it stays open. Moving a file makes its findings new, since the path is part of
  their identity.
- A branch can edit the baseline or the config, so its report says when it does. Put `.cg-secscan.json`
  and `.cg-secscan/` in CODEOWNERS so those changes need a security review.

## Dashboard and release check

[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) shows the findings of every repo in one
place. To try it on your own machine, with Docker running:

```bash
node scripts/dashboard.mjs up                                # http://localhost:8080, this machine only
cg-secscan scan --ci --out out                               # a full scan
cg-secscan upload --product my-app --report out
cg-secscan release-check --report out                        # exit 1 if the release should wait
```

The admin password is in `~/.cg-secscan/dashboard.env`. `down` stops it and keeps the data. This setup
is for a trial: a shared one needs a server with HTTPS, company logins and backups. Point `upload` at it
with `DEFECTDOJO_URL` and `DEFECTDOJO_TOKEN`, and set
`DD_DEDUPLICATION_ALGORITHM_PER_PARSER` there as in `dashboard/docker-compose.yml`.

- Only full scans can be uploaded. After a scan of a few files, everything else would look fixed.
- A finding is closed only when its scanner finished and could have seen it. Otherwise it stays open.
- The baseline decides status, owner and due date. A change made in DefectDojo is set back by the next
  upload, so make it with `cg-secscan baseline set`.
- Every upload compares the open count in DefectDojo with the scan and fails if they differ.
- No part of a secret is sent, not even the masked form.

`release-check` stops on open secrets, on new or overdue findings at `high` or above, and on a scan that
is incomplete, older than 2 days or from before the latest commit (`release` in `.cg-secscan.json`).

`node scripts/demo.mjs` lists a six-step demo of all this on a small throwaway app.

## Suppressions

Inline, on the line or the line above:

```js
const r = await fetch(url); // cg-secscan-ignore: ssrf url passed assertEgressAllowed() above
```

In config, with an expiry so accepted risk comes back for review:

```json
{ "suppress": [{ "rule": "path-traversal", "path": "scripts/**", "reason": "operator CLI, paths come from flags", "expires": "2027-01-01" }] }
```

## CI

```yaml
# .github/workflows/security.yml
on: [push, pull_request]
jobs:
  security:
    uses: complianceg/cg-secscan/.github/workflows/scan.yml@v0.2.3
    permissions:
      contents: read
      pull-requests: write
```

It installs Semgrep, fetches the pinned binaries, builds Sighthound once for full scans and caches it
(even when the scan fails), keeps its own copy outside the scanned folder,
runs `cg-secscan scan --ci`, writes the report to the job summary, updates one PR comment in
place, uploads `report.md`, `report.json` and `results.sarif`, and fails the job on new
findings above the threshold. Pin the tag.

## Triage with Claude

Scanners report many things that are not real problems. Triage sorts them before a developer
spends time on them: Claude reads the code around each new code finding and answers one of

| Verdict | Goes to | Means |
|---|---|---|
| confirmed | the developer, in the PR comment and `fix-tasks.md` | a plausible attack path, with evidence and the smallest fix |
| unsure | the developer, as real | the code shown does not settle it |
| likely false positive | the security reviewer | Claude names the guard that makes it safe, and no risk remains |

A likely false positive is kept as unsure, so it still counts as real, when Claude says any risk
remains, when its reason mentions remaining risk, or when its confidence is low. This is checked
by cg-secscan, not left to the prompt.

It is advisory. Blocking is decided by the scanners alone, and triage closes nothing: a likely
false positive becomes `false-positive` only when a security reviewer merges the triage pull
request (`docs/triage-decisions.yml`, weekly or on demand), which records Claude's reason and the
approver in the baseline. Each finding is reviewed once; a changed line is a new finding and is
reviewed again. Code that tries to talk the reviewer into a dismissal is never dismissed.

Turn it on with `triage: true` and an `anthropic-api-key` secret (see `docs/security.yml`).
What is sent to the Claude API: about 100 lines around each code finding, plus up to 160 lines
from elsewhere in the same file: where the function holding the finding is called, and where names
on the flagged lines are defined. Code in other files is not sent. Not sent: secret
findings, package advisories, files that usually hold credentials (`.env`, keys), lines flagged
as secrets, and key-like strings, which are masked. Settings in `.cg-secscan.json`:

```json
"triage": { "model": "claude-opus-5-5", "effort": "high", "max": 40, "mode": "label", "reviewer": "" }
```

`mode: "label"` lists likely false positives with everything else, for a trial period in which the
reviewer checks Claude's calls; `"route"` folds away the high-confidence ones once that has shown
they can be trusted. Medium-confidence ones stay listed in both modes. The PR comment uses the short
`triage-comment.md`: fix tasks in full, high-confidence false positives grouped by rule; every
reason is in `triage.md` in the run's artifact.
Locally: `ANTHROPIC_API_KEY=... cg-secscan triage --report <the scan's --out folder>`
(after `npm ci` in the cg-secscan folder, which installs the Claude SDK; the scanner itself has no
dependencies).

## Claude Code plugin

```
claude plugin marketplace add complianceg/cg-secscan
claude plugin install cg-secscan@complianceg
```

Then `/cg-secscan` in any repo. The skill runs the scan, reads the code at every new finding,
checks `.cg-secscan/invariants.md` against the diff, and reports confirmed issues with fixes,
invariant violations, flagged dependency changes, and dismissed findings with reasons.
Set `CG_SECSCAN_HOME` to a local checkout to run from source instead of `npx`.

## Commands

```
cg-secscan scan [path] [--ci|--hook] [--scope full|changed] [--base ref] [--additional] [--only a,b] [--skip a,b] [--time-limit min] [--fail-on sev] [--no-baseline] [--format text|md|json|sarif] [--out dir]
cg-secscan init [path] [--hook]
cg-secscan baseline update|show|list|set
cg-secscan upload [path] --report dir [--product name]
cg-secscan release-check [path] --report dir
cg-secscan deps [--since ref]
cg-secscan tools status|install [name…]
cg-secscan hook install|uninstall
cg-secscan detect [path]
```

## Testing the tool itself

`npm run planted` plants known problems and harmless lookalikes in a temp folder, scans them and
prints which were caught. The list is `tests/planted/cases.mjs`, including the gaps we know about.
It never affects the results of another repo. When a real problem slips through somewhere, add it
there first, then fix the tool.

`rules/` holds Semgrep rules of our own, for gaps in the public packs. They always run.

To test on Linux, as CI does:

```bash
docker build -t cg-secscan .
docker run --rm --entrypoint sh cg-secscan -c "cd /opt/cg-secscan && npm test && npm run planted"
```

Do not mount a Windows checkout for a `changed` scan: its line endings differ, so git on Linux sees every
file as changed. The result is right but slow. Clone inside the container, or run it on Windows.

## Adding a tool

One file in `src/adapters/` exporting `name`, `category`, `applies(detect)`, `available()`,
`version(bin)`, `scan({ root, bin, config, detect, mode, exec })` and a pure `parse()` that the
tests can drive from a saved sample in `tests/samples/`. Start the scanner with `await exec(...)`, which
stops it at the time limit. Add `export const mandatory = true` only if it should decide the result. Pin the binary in `tools.json`
with its SHA-256. Register it in `src/adapters/index.js`.

## Design notes

- Sighthound findings without a taint source are sink-only pattern hits and are lowered
  one severity notch with `extra.taintFlow: false`, so a "high" from Sighthound means an
  actual source-to-sink flow.
- gitleaks scans the working tree in every full scan, and CI adds the git history. Secrets found
  only in history are marked `[git history]`: they still need rotating.
- Nothing is hidden automatically. A UUID in a field called `key` is grouped under "possible record
  IDs", but it stays a full finding and can fail the build. Only a suppression, the baseline or an
  exclude takes something out of the list, and the first line of every report counts all three.
- Reports show vulnerable packages one row per installed version, with the version that clears
  its advisories. npm and yarn v1 lockfiles also mark dev-only packages. JSON and SARIF keep
  every advisory.
- npm audit and osv-scanner report the same advisories; rows are merged on advisory id and
  package, the osv row wins (exact version, correct fixed-in), and `extra.alsoReportedBy`
  records the other.
- A mandatory scanner that applies to the repo but is missing, fails, is left out or runs out of time
  makes the scan INCOMPLETE, which fails CI: zero findings from a scanner that did not run means
  nothing. No setting in the repo changes that. The same problem in an additional scanner is a warning;
  switch one off with `"adapters": { "sighthound": false }`.
- Mandatory scanners run side by side. The additional ones start when those are done, so they cannot
  slow them down.
  A Semgrep rule that runs out of time on a file counts as a failure; a file Semgrep could only partly
  parse is listed in the report. Known: Sighthound 1.0 panics on Linux in repos with a nested `.gitignore`
  (`ignore` crate, "path is expected to be under the root"); Windows is unaffected.
- No SARIF upload to GitHub Code Scanning by default: it needs Advanced Security on private
  repos. The SARIF file is produced anyway for anything that reads it.
- The fixture in `fixtures/node-vuln` is synthetic and intentionally vulnerable; its secret
  is randomly generated and its dependencies are pinned to versions with known advisories.

## License

MIT. Scanner licenses: Sighthound MIT, Semgrep CE LGPL-2.1 (rules under the Semgrep Rules
License), gitleaks MIT, osv-scanner Apache-2.0.
