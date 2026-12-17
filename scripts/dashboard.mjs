// DefectDojo on this machine: node scripts/dashboard.mjs up|down|status
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const COMPOSE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dashboard', 'docker-compose.yml');
const DIR = path.join(os.homedir(), '.cg-secscan');
const ENV = path.join(DIR, 'dashboard.env'); // passwords: outside every repo
const SETTINGS = path.join(DIR, 'dashboard.json'); // { url, token }, read by `cg-secscan upload`

const compose = (...args) => spawnSync('docker', ['compose', '-f', COMPOSE, '--env-file', ENV, ...args], { stdio: 'inherit' }).status;
const readEnv = () => Object.fromEntries(fs.readFileSync(ENV, 'utf8').split('\n').filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

async function up() {
  if (spawnSync('docker', ['info'], { stdio: 'ignore' }).status !== 0) throw new Error('Docker is not running: start Docker Desktop first');
  fs.mkdirSync(DIR, { recursive: true });
  if (!fs.existsSync(ENV)) {
    const secret = (n) => randomBytes(n).toString('hex');
    fs.writeFileSync(ENV, `PORT=8080\nADMIN_PASSWORD=${secret(10)}\nDB_PASSWORD=${secret(16)}\nSECRET_KEY=${secret(32)}\nAES_KEY=${secret(16)}\n`, { mode: 0o600 });
  }
  if (compose('up', '-d') !== 0) throw new Error('docker compose failed, see above');
  const env = readEnv();
  const url = `http://localhost:${env.PORT}`;
  console.log(`waiting for ${url} (the first start sets up the database and takes a few minutes)`);
  for (const end = Date.now() + 15 * 60000; ; await new Promise((r) => setTimeout(r, 5000))) {
    try {
      const r = await fetch(`${url}/api/v2/api-token-auth/`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: env.ADMIN_PASSWORD }) });
      if (r.ok) { fs.writeFileSync(SETTINGS, JSON.stringify({ url, token: (await r.json()).token }, null, 2), { mode: 0o600 }); break; }
      if (r.status === 400) throw Object.assign(new Error(`DefectDojo refused the admin password in ${ENV}. If it was changed in DefectDojo, update it there.`), { final: true });
    } catch (e) { if (e.final) throw e; }
    if (Date.now() > end) throw new Error('DefectDojo did not start in 15 minutes: docker compose -p cg-secscan-dashboard logs');
  }
  console.log(`ready: ${url}  user: admin  password: ADMIN_PASSWORD in ${ENV}`);
}

const cmd = process.argv[2];
try {
  if (cmd === 'up') await up();
  else if (cmd === 'down') process.exitCode = compose('down'); // the data stays, in docker volumes
  else if (cmd === 'status') process.exitCode = compose('ps');
  else { console.log('usage: node scripts/dashboard.mjs up|down|status   (down keeps the data)'); process.exitCode = 2; }
} catch (e) { console.error(`dashboard: ${e.message}`); process.exitCode = 1; }
