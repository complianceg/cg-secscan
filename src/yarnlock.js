import fs from 'node:fs';
import path from 'node:path';
import { walk } from './util.js';

/** Parse a yarn v1 lockfile into Map("name@range" -> { name, version, deps: ["name@range"] }). */
export function parseYarnLock(text) {
  const out = new Map();
  if (!/^# yarn lockfile v1/m.test(text)) return out; // berry lockfiles have another format
  let entry = null, inDeps = false;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    if (!line.startsWith(' ')) {
      const keys = line.replace(/:$/, '').split(/,\s*/).map(unquote);
      entry = { name: null, version: null, deps: [] };
      // an alias (`a@npm:b@1`) or a git range can hold further @ signs; the name ends at the first one after position 0
      entry.name = keys[0].slice(0, keys[0].indexOf('@', 1));
      for (const k of keys) out.set(k, entry);
      inDeps = false;
    } else if (/^ {2}\S/.test(line)) {
      inDeps = /^ {2}(optionalD|d)ependencies:/.test(line);
      const v = line.match(/^ {2}version "?([^"]+)"?/);
      if (v) entry.version = v[1];
    } else if (inDeps) {
      const m = line.trim().match(/^("[^"]+"|\S+)\s+(.+)$/);
      if (m) entry.deps.push(`${unquote(m[1])}@${unquote(m[2])}`);
    }
  }
  return out;
}

const unquote = (s) => s.trim().replace(/^"|"$/g, '');

/**
 * How each locked package is reached from the package.json files at or below the lockfile.
 * Returns Map("name@version" -> { direct, dev }): dev means no production dependency leads to it.
 * Packages that cannot be reached (e.g. through `resolutions`) are left out, i.e. unknown.
 */
export function yarnUsage(lockAbs) {
  const lock = parseYarnLock(fs.readFileSync(lockAbs, 'utf8'));
  const prod = new Set(), dev = new Set();
  for (const file of walk(path.dirname(lockAbs))) {
    if (path.basename(file) !== 'package.json') continue;
    let pkg;
    try { pkg = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { continue; }
    const add = (set, deps) => { for (const [n, r] of Object.entries(deps || {})) set.add(`${n}@${r}`); };
    add(prod, pkg.dependencies); add(prod, pkg.optionalDependencies); add(dev, pkg.devDependencies);
  }
  const reach = (roots) => {
    const seen = new Set(), queue = [...roots].map((k) => lock.get(k)).filter(Boolean);
    while (queue.length) {
      const e = queue.pop();
      if (seen.has(e)) continue;
      seen.add(e);
      for (const d of e.deps) if (lock.has(d)) queue.push(lock.get(d));
    }
    return seen;
  };
  const directly = new Set([...prod, ...dev].map((k) => lock.get(k)).filter(Boolean));
  const inProd = reach(prod), inDev = reach(dev);
  const out = new Map();
  for (const e of new Set([...inProd, ...inDev])) {
    const id = `${e.name}@${e.version}`, prev = out.get(id);
    out.set(id, { direct: directly.has(e) || !!prev?.direct, dev: !inProd.has(e) && (prev?.dev ?? true) });
  }
  return out;
}
