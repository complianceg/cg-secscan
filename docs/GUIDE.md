# cg-secscan — what it is, and how to put it on a new application

One security scan for any repository. It runs whichever scanners apply to the stack it
finds, merges their output into a single finding list, separates what is new from what is
already known, and fails a build only on findings that are **new**. A Claude Code plugin adds
the part no scanner can do: reading the code around each finding to confirm or dismiss it,
and checking your diff against security rules you wrote down in plain language.

Node 20 or later. No runtime dependencies. MIT.

---

## 1. What it actually does

| Layer | Tool | Finds |
|---|---|---|
| SAST | Sighthound (tree-sitter, taint analysis) | injection, SSRF, path traversal, XSS, eval |
| SAST | Semgrep CE | the same classes, with 2,000+ framework-aware rules |
| Secrets | gitleaks | tokens and keys in the working tree or in git history |
| Supply chain | `npm audit` + osv-scanner | known advisories in npm, Python, Go, Cargo, Ruby and PHP lockfiles, deduplicated |
| Supply chain | pip-audit | pinned `requirements*.txt` against the PyPI advisory database |
| Supply chain | built-in lockfile diff | new packages with install scripts, unusual registry hosts, git URLs, very fresh publishes |
| Judgment | Claude Code plugin | confirms or dismisses each finding by reading code; checks your invariants |

Semgrep, gitleaks and osv-scanner are **mandatory**: they run on every scan and decide the
result. Sighthound, npm audit and pip-audit are **additional**: they run on full scans, for
review only, and can neither fail a build nor hold it up.

The downloaded binaries (gitleaks, osv-scanner) are pinned by version **and SHA-256** in `tools.json` and verified before
install. They land in `~/.cg-secscan/bin`, or wherever `CG_SECSCAN_TOOLS_DIR` points.

It runs in four places, and the threshold is different in each:

| Where | Scope | Fails on |
|---|---|---|
| Pre-commit hook | staged files; gitleaks, and osv-scanner if a lockfile is staged | a new secret |
| Local CLI | whole tree, every installed tool | nothing, unless you pass `--fail-on` |
| CI, pull request | changed files, mandatory scanners, 10 minutes at most | new high/critical vs the committed baseline, any unsettled secret, or a scanner that did not finish |
| CI, nightly | whole tree and git history, all tools, 60 minutes at most | the same |
| Claude Code `/cg-secscan` | all of the above, plus triage | your judgment |

---

## 2. What is in this package

```
bin/ src/          the tool: CLI and the six scanner adapters
.github/workflows/ the reusable CI workflow other repos call
plugin/            the Claude Code plugin (/cg-secscan and its triage agent)
tests/             the tests, and tests/planted: known problems the tool must catch
docs/security.yml  the one CI file you add by hand; drop it in .github/workflows/
docs/GUIDE.md      this file
dashboard/         DefectDojo for a trial on one machine (scripts/dashboard.mjs)
rules/             Semgrep rules of our own
Dockerfile         the scanner on Linux, as in CI
```

This repository *is* the tool — `package.json` and `.github/workflows/` sit at the root
because `npx github:complianceg/cg-secscan` and `uses: complianceg/cg-secscan/...` both resolve
from there.

This is a complete, self-contained copy owned and hosted by `complianceg`; it points at no
upstream repository and no one will push changes to it. The test suite (24 tests) passes as
shipped — `npm test`.

Two things in the box to be aware of:

- **`fixtures/`** is deliberately vulnerable: a synthetic app with a randomly
  generated secret and dependencies pinned to versions with known advisories. It exists so
  the tests have something to find. The shipped `.cg-secscan.json` accounts for it. If you ever
  move those fixtures, expect your own scan to light up.
- **`LICENSE`** reads `Copyright (c) 2026 complianceg`, set deliberately at hand-over. It is
  the one line in the package that is a legal statement rather than a configuration value,
  so change it only as a decision, not as cleanup.

---

## 3. How this repo is hosted (already done)

This repository is `complianceg/cg-secscan`, hosted **private**. The hand-over rebrand has
already been applied: the org name is filled in everywhere and the licence line is set. The
`rebrand.sh` script is not in this repo, because it has nothing left to do here.

**Releases are tags, and application repos pin to them.** Every consumer pins the workflow
to a tag, so an unversioned `main` would let one change to the scanner silently change every
pipeline that uses it. To cut a new version: bump `version` in `package.json`, update the
`uses:` line in `docs/security.yml`, then

```bash
npm test                               # 24 tests, no network needed
git tag v0.2.4 && git push --tags
```

Consumers do not move until someone bumps their `@v0.2.3` by hand — which is the point.

**Visibility is private, so access takes two separate things.** They are easy to confuse,
and each fails differently:

1. *Permission to call the workflow.* **Settings → Actions → General → Access** on this
   repo, set to allow access from other repositories in the organisation. Without it a
   consumer pipeline fails at the `uses:` line before any step runs.
2. *Permission to clone this repo.* The workflow checks cg-secscan out as a second
   repository, and a caller's `GITHUB_TOKEN` is scoped to the caller's own repo only — the
   setting above does not extend it. So consumers pass a `cg-secscan-token` secret with
   `Contents: read` on cg-secscan. Set `CG_SECSCAN_TOKEN` once as an **organisation-level Actions
   secret** (fine-grained PAT or, better, a GitHub App installation token) and every repo
   inherits it; `docs/security.yml` already wires it through. Without it the run fails at
   *checkout cg-secscan* with a repository-not-found error that looks like a typo.

If cg-secscan is ever made public, step 1 and the token both stop being necessary and the
`secrets:` block in the caller can be deleted; the workflow falls back to `github.token`
on its own.

Repos in a *different* organisation cannot call a private reusable workflow at all — they
need their own copy.

---

## 4. Put it on an application repo (about fifteen minutes)

From the root of the application:

```bash
npx --yes github:complianceg/cg-secscan init --hook
```

`init` detects the stack and writes three files, all of which you commit:

- **`.cg-secscan.json`** — which adapters to run, what to exclude, the per-mode thresholds,
  suppressions, and the Semgrep rulesets matching the languages it found.
- **`.cg-secscan/baseline.json`** — a fingerprint of every finding that exists right now.
- **`.cg-secscan/invariants.md`** — a stub with example rules, for you to replace.

`--hook` also installs the pre-commit hook, which blocks a commit that adds a secret and
otherwise stays out of the way.

Then read what the baseline recorded:

```bash
npx --yes github:complianceg/cg-secscan scan --no-baseline
```

**Do this once, properly.** The baseline is not a verdict that the existing findings are
fine — it is a line in the sand so the gate can talk about *new* work. Anything genuinely
wrong in there is still wrong: every report keeps counting it as known and still open, with a
due date of 7 days for critical, 30 for high and 90 for medium. Read the list, fix what is
quick, and give the rest an owner:

```bash
cg-secscan baseline list --severity critical
cg-secscan baseline set --path "server/**" --owner payments-team
```

Secrets are different. Each one keeps failing every scan that reads it until you mark it
`rotated` or `false-positive`, with a reason and who approved it. See "Keeping track of known
findings" in the README for all the statuses.

---

## 5. Turn on the CI gate

Copy `docs/security.yml` from this repo to `.github/workflows/security.yml` in the
application repo and change the branch names to yours. The org and the version tag are
already filled in. That is the whole integration.

The workflow needs **no cloud credentials of any kind**. Both permissions it asks for are
GitHub-scoped: `contents: read` to check out the code, and `pull-requests: write` to post
one report comment. If you would rather it did not comment, drop that permission and pass
`comment: false`.

What a run does: installs Semgrep (and for full scans pip-audit and Sighthound, built once
and cached), fetches the pinned binaries and verifies their hashes, scans, writes the report to the job
summary, updates a single PR comment in place rather than adding one per push, uploads
`report.md` / `report.json` / `results.sarif` as an artifact, and fails the job only if
something new landed at or above the threshold.

SARIF is produced but not uploaded to GitHub Code Scanning, because that needs Advanced
Security on a private repository. The file is there for anything else that reads SARIF.

---

## 6. How "new" is decided

A finding's identity is its **tool, rule, file and normalised code snippet** — not its line
number. Editing code above a finding does not make it new; changing the flagged code does.
Supply-chain findings key on advisory, package, version and lockfile. Secrets key on a hash
of the value, never the value itself.

```bash
cg-secscan baseline update     # full scan, then record what it found
```

Commit the baseline with the change that justifies it, and say why in the commit message.
A baseline updated in a commit of its own, with no explanation, is indistinguishable from
someone silencing a real finding.

The report also lists findings that have **disappeared** since the baseline, so you can
prune entries that no longer correspond to anything.

---

## 7. Suppressing a false positive

Inline, on the flagged line or the line above — best, because it sits where the reader is:

```js
const r = await fetch(url); // cg-secscan-ignore: ssrf url passed assertEgressAllowed() above
```

In `.cg-secscan.json`, for a pattern or a whole path:

```json
{ "suppress": [{
    "tool": "semgrep",
    "rule": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
    "path": "migrations/**",
    "reason": "f-strings over module constants; no request input exists at migration time"
}] }
```

The first lines of every report say how many findings are hidden and by which suppression, and
`suppressed.md` lists each one. Nothing is ever hidden without an entry you wrote.

gitleaks reports any UUID in a field called `key` as an API key. If your code uses `key` for
internal record ids, the report groups them as "possible record IDs, need review", but they still
count. Once you have checked a file, suppress it by path and say so:

```json
{ "suppress": [{ "rule": "generic-api-key", "path": "src/seed/roles.ts", "reason": "role record ids, checked; no service accepts them" }] }
```

That also hides a real key added to the same file later, so keep the path narrow.

Two rules of hygiene, both learned the hard way:

1. **A reason that names the control is the only acceptable reason.** "False positive" tells
   the next reader nothing and cannot be re-verified. "Bound parameters via
   `select().where()`; the scanner sees request + execute and no sanitizer" can be.
2. **Accepted risk gets an `expires` date.** A suppression without one is permanent, and
   permanent is not what anybody meant when they wrote it. With a date, the finding comes
   back for review on its own.

---

## 8. The invariants file — the part only you can write

`.cg-secscan/invariants.md` holds the rules a scanner cannot check because they are about
*your* design, not about a code pattern. The Claude plugin reads them and checks each diff
against them. Good ones are specific enough that a reader can verify them by opening a file;
bad ones are aspirations.

The shape that works — one claim, naming the mechanism that enforces it:

> **Tenant scoping comes from the request context, never from the request.** Every query on
> a table with a tenant column filters by the id obtained from the authenticated context
> helper. A tenant id in a path parameter, query string, or body is never used for scoping.

Compare with a rule that cannot be checked: *"the application is multi-tenant safe."*

Five or eight rules is plenty. They should name the actual helpers, middleware and modules
in your codebase, which is exactly why the next section matters.

---

## 9. What not to copy between applications

**Do not copy another repository's `.cg-secscan.json` or `.cg-secscan/invariants.md`.** This is the
single most likely way to end up with a gate that looks green and means nothing.

- Its **suppressions** name paths and rules in *that* codebase. Carried across, they silence
  rules for files you do not have, and they will quietly suppress a rule the day you create
  a file at that path.
- Its **invariants** assert things about *that* application's helpers and middleware. The
  triager will dutifully check your diff against rules describing somebody else's design,
  find nothing to say, and report clean.

Run `init` in the new repository and let it detect the stack. Then write your own invariants
and add suppressions one at a time, each when a real finding proves it is needed. Copying the
*excludes* is fine, and copying the shape of a good invariant is the point of section 8.

---

## 10. Cloud and Azure: there is nothing to configure

The scanner is cloud-agnostic. There is no Azure, AWS or GCP code in it, no credential, no
subscription, no tenant, no service principal — the whole scan runs inside the GitHub
runner against the checked-out source. Moving it to an application on a different cloud
account, subscription or tenant requires **no change to the tool and no change to the
workflow**.

What a cloud estate *does* affect is two configuration decisions in the application repo:

1. **Infrastructure-as-code trips the secret scanners.** Role definition GUIDs, resource ids
   and similar constants look like API keys to gitleaks. Verify a sample against the real
   thing (`az role definition list` for Azure role GUIDs, for instance), then suppress the
   rule for the IaC path with a reason that says what the values actually are. Do not
   suppress the rule globally.
2. **Your secret store belongs in the invariants.** "Secrets are read from the environment or
   the platform secret store, never from source, parameter files, or committed `.env` files"
   is a rule worth having, and it is the kind of rule only a reader can check.

---

## 11. Things that will bite you

Collected from running this gate on an active codebase for three months.

- **The gate fails on new *high and critical* only. New low and medium findings pass.** A
  green check does not mean the report is empty — read the PR comment before merging. More
  than one avoidable follow-up fix has come from merging on the tick alone.
- **Re-lock after any dependency edit.** Changing a manifest without regenerating the
  lockfile leaves the supply-chain scan auditing a stale dependency set, which is worse than
  not scanning at all because it reports clean.
- **Advisories arrive without you touching anything.** A batch of advisories against one
  package can land on your integration branch overnight and block every open PR. The right
  response is a time-boxed suppression per advisory, each naming the version that fixes it
  and what it does, with an `expires` a week or two out — not disabling the gate, and not a
  blanket path suppression. Then upgrade and delete them.
- **A dependency cooldown will hold back the very fix you need.** If your lock tooling is
  configured to ignore releases newer than N days, it cannot reach a fix published
  yesterday. Know which of the two is in force before you spend an hour on a failing
  upgrade command.
- **A mandatory scanner that is missing, fails or runs out of time fails the build**,
  deliberately, and the report says INCOMPLETE. No setting in the repository changes that. An
  additional scanner with the same problem is only a warning. One known case: Sighthound 1.0
  panics on Linux in repositories with a nested `.gitignore`; Windows is unaffected.
- **A `pyproject.toml` with no lockfile is reported as a gap, not a pass.** Python supply
  chain needs `uv.lock`, `poetry.lock`, or pinned requirements.
- **Sighthound severities are already adjusted.** A finding with no taint source is a
  sink-only pattern match and is lowered one notch, marked `extra.taintFlow: false`. So a
  Sighthound "high" means an actual source-to-sink flow, and is worth reading first.

---

## 12. Commands

```
cg-secscan scan [path] [--ci|--hook] [--scope full|changed] [--base ref] [--additional] [--only a,b] [--skip a,b]
             [--time-limit min] [--fail-on sev]
             [--no-baseline] [--format text|md|json|sarif] [--out dir]
cg-secscan init [path] [--hook]
cg-secscan baseline update|show|list|set
cg-secscan upload [path] --report dir [--product name]      # to DefectDojo, full scans only
cg-secscan release-check [path] --report dir
cg-secscan deps [--since ref]
cg-secscan tools status|install [name...]
cg-secscan hook install|uninstall
cg-secscan detect [path]
```

Adapters, for `--only`: `sighthound` `semgrep` `npm-audit` `osv-scanner` `pip-audit`
`gitleaks`.

Locally, Sighthound needs a Rust build and Semgrep needs working pip. A developer machine
without Semgrep still gets secrets, supply chain and the lockfile diff, marked INCOMPLETE. `cg-secscan tools status` says what is installed.

---

## 13. The Claude Code plugin

```
claude plugin marketplace add complianceg/cg-secscan
claude plugin install cg-secscan@complianceg
```

Then `/cg-secscan` in any repository. It runs the scan, reads the code at each new finding,
checks the diff against `.cg-secscan/invariants.md`, and reports confirmed issues with fixes,
invariant violations, flagged dependency changes, and the findings it dismissed with its
reasons. Set `CG_SECSCAN_HOME` to a local checkout to run from source instead of `npx`.

This is the layer that changes the economics. A scan produces findings; most of them are
noise, and sorting them is the expensive part. Reading each one against the surrounding
code is what separates the real finding from the pattern match — and in practice the real
ones have turned up next to, not instead of, the noise.

---

## 14. Adding a scanner

One file in `src/adapters/` exporting `name`, `category`, `applies(detect)`, `available()`,
`version(bin)`, `scan({ root, bin, config, detect, mode, exec })`, and a pure `parse()` the tests
can drive from a saved sample in `tests/samples/`. Pin the binary in `tools.json` with its
SHA-256. Register it in `src/adapters/index.js`. The existing six are the worked examples.

---

MIT. Scanner licences: Sighthound MIT, Semgrep CE LGPL-2.1 (rules under the Semgrep Rules
License), gitleaks MIT, osv-scanner Apache-2.0.
