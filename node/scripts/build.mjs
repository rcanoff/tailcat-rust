// Builds the add-on for this host. Extra arguments go to Cargo, such as --release.
import { execFileSync } from 'node:child_process';
import { copyFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
const addon = fileURLToPath(new URL('../dist/tailcat_node.node', import.meta.url));

// A failed build must not leave an older add-on behind.
rmSync(addon, { force: true });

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
copyFileSync(library, addon);
