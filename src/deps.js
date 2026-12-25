import fs from 'node:fs';
import path from 'node:path';
import { gitShow, relPosix } from './util.js';

/**
 * Lockfile diff for npm (lockfileVersion 2/3): what changed since a git ref.
 * Returns { lockfile, since, added: [...], removed: [...], changed: [...], flags: [...] } per lockfile.
 * Each package row: { name, version, resolved, hasInstallScript, dev, host }.
 */
export function npmLockDiff(root, lockAbs, sinceRef, { allowedHosts = ['registry.npmjs.org'] } = {}) {
  const rel = relPosix(root, lockAbs);
  const nowText = fs.readFileSync(lockAbs, 'utf8');
  const oldText = sinceRef ? gitShow(root, sinceRef, rel) : null;
  const now = parseLock(nowText);
  const old = oldText ? parseLock(oldText) : new Map();

  const added = [], removed = [], changed = [];
  for (const [name, p] of now) {
    const o = old.get(name);
    if (!o) added.push(p);
    else if (o.version !== p.version || o.resolved !== p.resolved) changed.push({ ...p, from: o.version });
  }
  for (const [name, p] of old) if (!now.has(name)) removed.push(p);

  const flags = [];
  for (const p of [...added, ...changed]) {
    if (p.hasInstallScript) flags.push({ kind: 'install-script', package: p.name, version: p.version, detail: 'runs a preinstall/install/postinstall script' });
    if (p.host && !allowedHosts.includes(p.host)) flags.push({ kind: 'registry-host', package: p.name, version: p.version, detail: `resolved from ${p.host}` });
    if (p.resolved && /^git\+|^git:|github:|^https?:\/\/github\.com\//.test(p.resolved)) flags.push({ kind: 'git-dependency', package: p.name, version: p.version, detail: p.resolved });
    if (p.resolved && /^http:\/\//.test(p.resolved)) flags.push({ kind: 'insecure-url', package: p.name, version: p.version, detail: p.resolved });
  }
  return { lockfile: rel, since: sinceRef, added, removed, changed, flags, total: now.size };
}

function parseLock(text) {
  const out = new Map();
  let json;
  try { json = JSON.parse(text); } catch { return out; }
  if (json.packages) {
    for (const [key, p] of Object.entries(json.packages)) {
      if (!key) continue; // root
      const name = p.name || key.replace(/^.*node_modules\//, '');
      // one entry per name@version to keep the diff readable; nested duplicates collapse
      const id = `${name}@${p.version}`;
      if (out.has(id)) continue;
      out.set(id, row(name, p));
    }
  } else if (json.dependencies) {
    walkV1(json.dependencies, out);
  }
  return out;
}

function walkV1(deps, out) {
  for (const [name, p] of Object.entries(deps || {})) {
    const id = `${name}@${p.version}`;
    if (!out.has(id)) out.set(id, row(name, p));
    if (p.dependencies) walkV1(p.dependencies, out);
  }
}

function row(name, p) {
  let host = null;
  try { if (p.resolved && /^https?:/.test(p.resolved)) host = new URL(p.resolved).host; } catch { /* ignore */ }
  return {
    name, version: p.version || null, resolved: p.resolved || null,
    hasInstallScript: !!p.hasInstallScript, dev: !!p.dev, host,
  };
}

/** Optional registry lookup: publish date and maintainer count for a version. Network. */
export async function registryMeta(name, version, { timeoutMs = 4000 } = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name).replace('%40', '@')}`, { signal: ctl.signal, headers: { accept: 'application/json' } });
    if (!r.ok) return null;
    const j = await r.json();
    const publishedAt = j.time?.[version] || null;
    const ageDays = publishedAt ? Math.floor((Date.now() - new Date(publishedAt).getTime()) / 86400000) : null;
    return { publishedAt, ageDays, maintainers: (j.maintainers || []).length, deprecated: !!j.versions?.[version]?.deprecated };
  } catch { return null; } finally { clearTimeout(t); }
}

export function lockfilesUnder(root, detect) {
  return detect.lockfiles.npm.map((abs) => ({ abs, rel: relPosix(root, abs) }));
}

export { path };

/**
 * Yarn lockfiles, both formats. Classic (v1) is a bespoke text format; Berry (v2+) is YAML
 * with a __metadata block. Neither records whether a package runs an install script -- npm
 * puts hasInstallScript in the lockfile and yarn does not -- so that flag cannot be produced
 * here. It is reported as a stated limitation rather than silently absent, because a reader
 * who sees no install-script flags would otherwise conclude there are none.
 */
export function parseYarnLock(text) {
  const out = new Map();
  const berry = /^__metadata:/m.test(text);
  const lines = text.split(/\r?\n/);
  let specs = null, version = null, resolved = null;

  const flush = () => {
    if (specs && version) {
      const name = yarnName(specs[0]);
      if (name && !isLocalProtocol(resolved, specs[0])) {
        const id = `${name}@${version}`;
        if (!out.has(id)) {
          let host = null;
          try { if (resolved && /^https?:/.test(resolved)) host = new URL(resolved).host; } catch { /* ignore */ }
          // hasInstallScript is null, not false: unknown, and the difference matters.
          out.set(id, { name, version, resolved: resolved || null, hasInstallScript: null, dev: false, host });
        }
      }
    }
    specs = null; version = null; resolved = null;
  };

  for (const raw of lines) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    if (!/^\s/.test(raw)) {                       // a block header starts at column 0
      flush();
      const header = raw.replace(/:\s*$/, '');
      if (header === '__metadata') continue;
      specs = header.split(',').map((s) => s.trim().replace(/^"|"$/g, '')).filter(Boolean);
      continue;
    }
    const line = raw.trim();
    let m;
    if ((m = /^version:?\s+"?([^"]+)"?$/.exec(line))) version = m[1].trim();
    else if ((m = /^resolved:?\s+"?([^"]+)"?$/.exec(line))) resolved = m[1].trim().split('#')[0];
    else if ((m = /^resolution:?\s+"?([^"]+)"?$/.exec(line))) {
      // Berry: "pkg@npm:1.2.3" -- a protocol, not a URL, unless it carries one.
      const r = m[1].trim();
      if (/^[a-z+]+:\/\//.test(r.replace(/^.*?@/, ''))) resolved = r.replace(/^.*?@/, '');
    }
  }
  flush();
  return out;
}

function yarnName(spec) {
  if (!spec) return null;
  const at = spec.lastIndexOf('@');
  if (at <= 0) return spec || null;              // <= 0 keeps a leading @scope intact
  return spec.slice(0, at);
}

function isLocalProtocol(resolved, spec) {
  const s = `${spec || ''}`;
  return /@(workspace|link|portal|file|patch):/.test(s) || /^(link|portal|file):/.test(`${resolved || ''}`);
}

/** Same contract as npmLockDiff, for yarn.lock. */
export function yarnLockDiff(root, lockAbs, sinceRef, { allowedHosts = ['registry.npmjs.org', 'registry.yarnpkg.com'] } = {}) {
  const rel = relPosix(root, lockAbs);
  const nowText = fs.readFileSync(lockAbs, 'utf8');
  const oldText = sinceRef ? gitShow(root, sinceRef, rel) : null;
  const now = parseYarnLock(nowText);
  const old = oldText ? parseYarnLock(oldText) : new Map();
  const berry = /^__metadata:/m.test(nowText);

  const added = [], removed = [], changed = [];
  for (const [id, p] of now) {
    const o = old.get(id);
    if (!o) {
      const prior = [...old.values()].find((x) => x.name === p.name);
      if (prior) changed.push({ ...p, from: prior.version }); else added.push(p);
    }
  }
  for (const [id, p] of old) if (!now.has(id) && ![...now.values()].some((x) => x.name === p.name)) removed.push(p);

  const flags = [];
  for (const p of [...added, ...changed]) {
    if (p.host && !allowedHosts.includes(p.host)) flags.push({ kind: 'registry-host', package: p.name, version: p.version, detail: `resolved from ${p.host}` });
    if (p.resolved && /^git\+|^git:|github:|^https?:\/\/github\.com\//.test(p.resolved)) flags.push({ kind: 'git-dependency', package: p.name, version: p.version, detail: p.resolved });
    if (p.resolved && /^http:\/\//.test(p.resolved)) flags.push({ kind: 'insecure-url', package: p.name, version: p.version, detail: p.resolved });
  }

  const limitations = ['install-script detection unavailable: yarn.lock does not record it'];
  if (berry) limitations.push('registry host not recorded in Yarn Berry lockfiles, so registry-host cannot fire');

  return { lockfile: rel, since: sinceRef, added, removed, changed, flags, total: now.size, limitations };
}

/** Dispatch on lockfile name. npm lockfiles keep full flag coverage; yarn states its gaps. */
export function lockDiff(root, lockAbs, sinceRef, opts = {}) {
  return path.basename(lockAbs) === 'yarn.lock'
    ? yarnLockDiff(root, lockAbs, sinceRef, opts)
    : npmLockDiff(root, lockAbs, sinceRef, opts);
}

/** Every lockfile the diff can read, npm and yarn. */
export function diffableLockfiles(root, detect) {
  return [...detect.lockfiles.npm, ...detect.lockfiles.yarn].map((abs) => ({ abs, rel: relPosix(root, abs) }));
}
