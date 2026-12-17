import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { run, matchesAny } from './util.js';

/**
 * What a scan covers.
 *   full     the whole repo
 *   changed  files that differ from where this branch left `base`, including uncommitted and new ones
 *   staged   files staged for commit, as staged
 * Throws when the changed files cannot be worked out: an empty list would look like a clean scan.
 */
export function resolveScope(root, { scope = 'full', base = null, exclude = [] } = {}) {
  if (!['full', 'changed', 'staged'].includes(scope)) throw new Error(`unknown scope: ${scope} (use full or changed)`);
  if (scope === 'full') {
    if (base) throw new Error('--base only applies to --scope changed');
    return { kind: 'full' };
  }
  const git = (args, hint) => {
    const r = run('git', args, { cwd: root });
    if (r.error || r.status !== 0) throw new Error(`cannot work out which files changed: ${hint || r.stderr.trim().slice(0, 200) || r.error?.message}`);
    return r.stdout;
  };
  const list = (text) => text.split('\0').filter(Boolean);
  const diff = ['diff', '--name-only', '-z', '--relative', '--diff-filter=ACMRT'];
  let names, from = null, ref = null;
  if (scope === 'staged') {
    names = list(git([...diff, '--cached']));
  } else {
    ref = base || defaultBase(root);
    if (ref.startsWith('-')) throw new Error(`not a git ref: ${ref}`);
    git(['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], `"${ref}" is not a known branch or commit here (in CI, check out the full history)`);
    from = git(['merge-base', ref, 'HEAD'], `this branch and "${ref}" share no history (in CI, check out with fetch-depth: 0)`).trim();
    names = [...list(git([...diff, from])), ...list(git(['ls-files', '--others', '--exclude-standard', '-z']))];
  }
  const files = new Set(names.filter((f) => !matchesAny(f, exclude)));
  return { kind: scope, base: ref, from, files };
}

function defaultBase(root) {
  if (process.env.GITHUB_BASE_REF) return `origin/${process.env.GITHUB_BASE_REF}`;
  const r = run('git', ['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD'], { cwd: root });
  if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  throw new Error('cannot work out which files changed: say what to compare with, e.g. --base origin/main');
}

/**
 * Copy just the files in scope to a temp folder, at the same relative paths, so scanners that only
 * take a folder read nothing else. Returns { dir, count, remove }.
 */
export function copyScope(root, scope) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-secscan-scope-'));
  const remove = () => fs.rmSync(dir, { recursive: true, force: true });
  try {
    let count = 0;
    if (scope.kind === 'staged') {
      // the staged version, which can differ from the file on disk
      const r = run('git', ['checkout-index', '-z', '--stdin', `--prefix=${dir.split(path.sep).join('/')}/`], { cwd: root, input: [...scope.files].map((f) => `${f}\0`).join('') });
      if (r.status !== 0) throw new Error(`cannot read the staged files: ${r.stderr.trim().slice(0, 200)}`);
      count = scope.files.size;
    } else {
      for (const f of scope.files) if (copy(root, dir, f)) count++;
    }
    // scanner settings that live in the repo still apply
    for (const f of ['.semgrepignore', '.gitleaks.toml', '.gitleaksignore']) if (!fs.existsSync(path.join(dir, f))) copy(root, dir, f);
    return { dir, count, remove };
  } catch (e) { remove(); throw e; }
}

function copy(root, dir, file) {
  const from = path.join(root, file);
  let st;
  try { st = fs.lstatSync(from); } catch { return false; } // deleted in the working tree
  if (!st.isFile()) return false; // links and submodules are not followed out of the repo
  const to = path.join(dir, file);
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
  return true;
}
