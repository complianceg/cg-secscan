import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { IS_WIN } from './util.js';

// Scanners run side by side, so Ctrl-C or a cancelled CI job has to stop them and clear the temp
// folders here; some of those hold raw secrets.
const children = new Set();
const tempDirs = new Set();
let watching = false;

function watch() {
  if (watching) return;
  watching = true;
  process.on('exit', () => {
    for (const c of children) killTree(c);
    for (const d of tempDirs) try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* still open */ }
  });
  for (const [sig, code] of [['SIGINT', 130], ['SIGTERM', 143]]) process.once(sig, () => process.exit(code));
}

/** A private temp folder, removed by remove() or at the latest when the process ends. */
export function tempDir(prefix) {
  watch();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.add(dir);
  return { dir, remove: () => { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); tempDirs.delete(dir); } };
}

/** Scanners start helpers of their own (semgrep-core, node); stopping only the parent leaves those running. */
function killTree(child) {
  if (child.pid === undefined) return;
  if (IS_WIN) spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
  else try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ }
}

/**
 * Returns an async `run` that shares one deadline: every command it starts is stopped at that moment,
 * and one started later does not run at all. Same result shape as util.run; never throws.
 */
export function runner(minutes, startedAt = Date.now()) {
  const deadline = startedAt + minutes * 60000;
  const late = () => new Error(`stopped at the ${minutes}-minute time limit`);
  return (cmd, args = [], opts = {}) => new Promise((resolve) => {
    const left = deadline - Date.now();
    if (left <= 0) { resolve({ status: null, stdout: '', stderr: '', error: late() }); return; }
    watch();
    const out = [], err = [];
    let error = null, done = false;
    const child = spawn(cmd, args, { windowsHide: true, detached: !IS_WIN, stdio: ['ignore', 'pipe', 'pipe'], ...opts });
    children.add(child);
    const finish = (status) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      children.delete(child);
      resolve({ status, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8'), error });
    };
    const timer = setTimeout(() => { error = late(); killTree(child); finish(null); }, Math.min(left, 2 ** 31 - 1));
    child.stdout.on('data', (b) => out.push(b));
    child.stderr.on('data', (b) => err.push(b));
    child.on('error', (e) => { error = error || e; finish(null); });
    child.on('close', (status, signal) => {
      if (signal && !error) error = new Error(`stopped by ${signal}`);
      finish(status);
    });
  });
}
