// Syntax-check every source file. Plain Node so it behaves the same in cmd.exe,
// PowerShell and POSIX shells -- npm picks the shell, not us.
import { readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const js = (dir) => readdirSync(dir).filter((f) => f.endsWith('.js')).map((f) => `${dir}/${f}`);
const files = ['bin/cg-secscan.js', ...js('src'), ...js('src/adapters')];

for (const file of files) {
  execFileSync(process.execPath, ['--check', file], { stdio: 'inherit' });
}
console.log(`lint ok: ${files.length} files`);
