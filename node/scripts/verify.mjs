// Verifies the complete set of packages that CI built:
//   node scripts/verify.mjs DIRECTORY
// DIRECTORY holds one npm-PLATFORM directory for each platform. Nothing is
// extracted, installed or run.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { archive, binaryName, contents, name, platforms, version } from './packages.mjs';

/** Matches the format, CPU and shared library type in a native file's header. */
const macho = (cpu) => (file) => file.toString('hex', 0, 8) === `cffaedfe${cpu}` && file.readUInt32LE(12) === 6;
const elf = (cpu) => (file) => file.toString('hex', 0, 6) === '7f454c460201' && file.toString('hex', 16, 20) === `0300${cpu}`;
const pe = (cpu) => (file) => {
  const start = file.readUInt32LE(0x3c);
  return file.toString('latin1', 0, 2) === 'MZ' && file.toString('hex', start, start + 6) === `50450000${cpu}`;
};
const formats = {
  'darwin-arm64': macho('0c000001'),
  'darwin-x64': macho('07000001'),
  'linux-arm64-gnu': elf('b700'),
  'linux-x64-gnu': elf('3e00'),
  'win32-x64-msvc': pe('6486'),
};

/** Checks one archive in `directory` against this checkout and returns its registry integrity. */
export function verifyArchive(directory, packageName) {
  const file = archive(packageName);
  // A relative name, because GNU tar takes the colon in a Windows path for a remote host.
  const tar = (...args) =>
    execFileSync('tar', args, { cwd: directory, maxBuffer: 256 << 20, stdio: ['ignore', 'pipe', 'inherit'] });
  const extract = (path) => tar('-xzOf', file, `package/${path}`);

  const { texts, built } = contents(packageName);
  const entries = tar('-tzf', file).toString().trim().split(/\r?\n/);
  const expected = [...Object.keys(texts), ...built].map((path) => `package/${path}`);
  assert.deepEqual(entries.sort(), expected.sort(), `${file}: unexpected files`);
  for (const [path, text] of Object.entries(texts)) {
    assert(extract(path).equals(Buffer.from(text)), `${file}: ${path} does not match this checkout`);
  }
  // Links have no contents, so they fail here and above.
  const suffix = platforms.find((candidate) => binaryName(candidate) === packageName);
  if (suffix) {
    const addon = extract('tailcat_node.node');
    assert(addon.length > 4096 && formats[suffix](addon), `${file}: the add-on is not built for ${suffix}`);
    assert(addon.includes('napi_register_module_v1'), `${file}: the library is not a Node-API add-on`);
  } else {
    for (const path of built) assert(extract(path).length > 0, `${file}: ${path} is empty`);
  }
  return `sha512-${createHash('sha512').update(readFileSync(join(directory, file))).digest('base64')}`;
}

/** Verifies all packages and returns them in publishing order, with the root last. */
export function verify(directory) {
  const artifact = (suffix) => `npm-${suffix}`;
  const rootSuffix = 'linux-x64-gnu';
  const packages = [
    ...platforms.map((suffix) => [binaryName(suffix), artifact(suffix)]),
    [name, artifact(rootSuffix)],
  ];
  assert.deepEqual(readdirSync(directory).sort(), platforms.map(artifact).sort(), 'unexpected artifact directories');
  for (const suffix of platforms) {
    const expected = [archive(binaryName(suffix)), ...(suffix === rootSuffix ? [archive(name)] : [])];
    const files = readdirSync(join(directory, artifact(suffix)));
    assert.deepEqual(files.sort(), expected.sort(), `${artifact(suffix)}: unexpected files`);
  }
  return packages.map(([packageName, subdirectory]) => {
    const parent = resolve(directory, subdirectory);
    const integrity = verifyArchive(parent, packageName);
    return { name: packageName, version, path: join(parent, archive(packageName)), integrity };
  });
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [directory, ...extra] = process.argv.slice(2);
  if (!directory || extra.length) throw new Error('usage: verify.mjs DIRECTORY');
  for (const { name, version, integrity } of verify(directory)) console.log(`${name}@${version} ${integrity}`);
}
