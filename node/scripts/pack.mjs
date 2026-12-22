// Packs the root package and this host's add-on into artifacts/. Run it with
// `npm run pack:ci`.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { archive, binaryName, contents, name, platform } from './packages.mjs';
import { verifyArchive } from './verify.mjs';

const source = fileURLToPath(new URL('..', import.meta.url));
const artifacts = join(source, 'artifacts');
const npm = (...args) => execFileSync(process.execPath, [process.env.npm_execpath, ...args], { cwd: source, stdio: 'inherit' });

if (!platform) throw new Error('this platform is not supported');
rmSync(artifacts, { recursive: true, force: true });
// Always asks Cargo, which only rebuilds what changed. A debug or outdated add-on is never packed.
npm('run', 'build', '--', '--release');

const packages = [
  [binaryName(platform), join(source, 'dist/node_modules', binaryName(platform))],
  [name, source],
];
mkdirSync(artifacts);
const staging = mkdtempSync(join(tmpdir(), 'tailcat-pack-'));
try {
  for (const [packageName, output] of packages) {
    // Not named after the archive: npm takes any path that ends in .tgz for a tarball.
    const stage = join(staging, packageName);
    const { texts, built } = contents(packageName);
    for (const path of [...Object.keys(texts), ...built]) mkdirSync(dirname(join(stage, path)), { recursive: true });
    for (const [path, text] of Object.entries(texts)) writeFileSync(join(stage, path), text);
    for (const path of built) copyFileSync(join(output, path), join(stage, path));
    npm('pack', stage, '--pack-destination', artifacts, '--ignore-scripts', '--offline');
    console.log(`${archive(packageName)} ${verifyArchive(artifacts, packageName)}`);
  }
} finally {
  rmSync(staging, { recursive: true, force: true });
}
