// Builds the add-on for this host. Extra arguments go to Cargo, such as --release.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { binaryName, platform } from './packages.mjs';

if (!platform) throw new Error('this platform is not supported');
const cwd = fileURLToPath(new URL('..', import.meta.url));
// The loader finds this package as it would an installed one. It keeps the source
// version, so it cannot stand in for a released add-on.
const output = join(cwd, 'dist/node_modules', binaryName(platform));

// A failed build must not leave an older add-on behind.
rmSync(output, { recursive: true, force: true });

const messages = execFileSync(
  'cargo',
  ['build', '--locked', '--message-format=json-render-diagnostics', ...process.argv.slice(2)],
  { cwd, encoding: 'utf8', maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'inherit'] },
);
const library = messages
  .split('\n')
  .filter((line) => line.startsWith('{'))
  .map((line) => JSON.parse(line))
  .find(({ reason, target }) => reason === 'compiler-artifact' && target.name === 'tailcat_node')
  ?.filenames.find((file) => /\.(dylib|so|dll)$/.test(file));
if (!library) throw new Error('Cargo did not report a tailcat_node library');

const { version } = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8'));
mkdirSync(output, { recursive: true });
writeFileSync(join(output, 'package.json'), JSON.stringify({ name: binaryName(platform), version }));
copyFileSync(library, join(output, 'tailcat_node.node'));
