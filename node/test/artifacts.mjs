// Checks that scripts/verify.mjs accepts the complete set of packages that CI
// built and rejects damaged sets:
//   node test/artifacts.mjs DIRECTORY
// Each set links to the originals. A damaged file replaces its link.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { archive, binaryName, name, platforms, version } from '../scripts/packages.mjs';
import { verify } from '../scripts/verify.mjs';

const [directory, ...extra] = process.argv.slice(2);
if (!directory || extra.length) throw new Error('usage: artifacts.mjs DIRECTORY');
const originals = resolve(directory);
const verifier = fileURLToPath(new URL('../scripts/verify.mjs', import.meta.url));
const addon = 'tailcat_node.node';
const staleVersion = '0.0.0';

const outside = realpathSync.native(mkdtempSync(join(tmpdir(), 'tailcat-artifacts-')));
process.on('exit', () => rmSync(outside, { recursive: true, force: true }));
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(1));

const integrity = (file) => `sha512-${createHash('sha512').update(readFileSync(file)).digest('base64')}`;

function listFiles(root) {
  return readdirSync(root, { recursive: true, withFileTypes: true })
    .filter((entry) => !entry.isDirectory())
    .map((entry) => relative(root, join(entry.parentPath, entry.name)).replaceAll(sep, '/'))
    .sort();
}
const snapshot = () => listFiles(originals).map((file) => [file, integrity(join(originals, file))]);

const before = snapshot();
const verified = verify(originals);
const natives = platforms.map((suffix) => binaryName(suffix));
assert.deepEqual(verified.map((entry) => entry.name), [...natives, name], 'wrong packages or publishing order');
for (const entry of verified) {
  assert.equal(entry.version, version);
  assert(isAbsolute(entry.path), `${entry.name}: the path is not absolute`);
  assert.equal(basename(entry.path), archive(entry.name));
  assert.equal(entry.integrity, integrity(entry.path), `${entry.name}: wrong integrity`);
}

/** Where each package's archive is, relative to a set. */
const places = new Map(verified.map((entry) => [entry.name, relative(originals, entry.path)]));
const locate = (set, packageName) => join(set, places.get(packageName));
/** The artifact directory of a package, which a rejection must name if its files are wrong. */
const home = (packageName) => dirname(places.get(packageName));

/** Puts a link to an original archive at `file`. */
function link(file, packageName) {
  rmSync(file, { force: true });
  symlinkSync(locate(originals, packageName), file);
}

/** Replaces a link with a new file. The exclusive flag never follows a link to an original. */
function replace(file, contents) {
  rmSync(file, { force: true });
  writeFileSync(file, contents, { flag: 'wx' });
}

function createSet() {
  const set = join(outside, 'set');
  rmSync(set, { recursive: true, force: true });
  for (const packageName of places.keys()) {
    mkdirSync(join(set, home(packageName)), { recursive: true });
    link(locate(set, packageName), packageName);
  }
  return set;
}

const tar = (cwd, ...args) => execFileSync('tar', args, { cwd, timeout: 60_000, stdio: ['ignore', 'ignore', 'inherit'] });

/** Unpacks an original archive and returns the directory with its contents. */
function unpack(packageName) {
  const work = mkdtempSync(join(outside, 'unpacked-'));
  tar(work, '-xzf', locate(originals, packageName));
  return join(work, 'package');
}

/** Replaces an archive in the set with one whose contents were changed. */
function repack(set, packageName, change) {
  const contents = unpack(packageName);
  const work = dirname(contents);
  change(contents);
  tar(work, '-czf', 'changed.tgz', ...listFiles(contents).map((file) => `package/${file}`));
  replace(locate(set, packageName), readFileSync(join(work, 'changed.tgz')));
  rmSync(work, { recursive: true });
}

function editManifest(contents, change) {
  const file = join(contents, 'package.json');
  const manifest = JSON.parse(readFileSync(file, 'utf8'));
  change(manifest);
  writeFileSync(file, `${JSON.stringify(manifest, null, 2)}\n`);
}

/** Expects a rejection that names the damaged part, so that another failure cannot pass for it. */
function rejects(label, culprit, damage) {
  const set = createSet();
  damage(set);
  let rejection;
  try {
    verify(set);
  } catch (error) {
    rejection = error;
  }
  assert(rejection instanceof Error, `${label}: accepted`);
  assert(rejection.message.includes(culprit), `${label}: rejected for another reason: ${rejection.message}`);
  console.log(`${label}: rejected`);
}

// Linking and repacking alone must not cause the rejections below.
const unchanged = createSet();
for (const packageName of [name, natives[0]]) repack(unchanged, packageName, () => {});
verify(unchanged);

const [first, second] = natives;

for (const packageName of [...natives, name]) {
  rejects(`missing ${packageName}`, home(packageName), (set) => rmSync(locate(set, packageName)));
}
rejects('missing directory', 'artifact directories', (set) => rmSync(join(set, home(first)), { recursive: true }));
rejects('additional directory', 'artifact directories', (set) => mkdirSync(join(set, 'npm-other')));
rejects('merged directories', 'artifact directories', (set) => {
  for (const place of places.values()) renameSync(join(set, place), join(set, basename(place)));
  for (const packageName of natives) rmSync(join(set, home(packageName)), { recursive: true });
});

rejects('duplicate root', home(first), (set) => {
  link(join(set, home(first), archive(name)), name);
});
rejects('duplicate add-on package', home(second), (set) => {
  link(join(set, home(second), archive(first)), first);
});
rejects('duplicate under another name', home(first), (set) => {
  link(join(set, home(first), `copy-${archive(first)}`), first);
});

rejects('archives in swapped directories', home(first), (set) => {
  renameSync(locate(set, first), join(set, home(second), archive(first)));
  renameSync(locate(set, second), join(set, home(first), archive(second)));
});
rejects('swapped archives', archive(first), (set) => {
  link(locate(set, first), second);
  link(locate(set, second), first);
});
rejects('root in place of an add-on package', archive(first), (set) => {
  link(locate(set, first), name);
});
rejects('add-on package in place of the root', archive(name), (set) => {
  link(locate(set, name), first);
});

rejects('stale file name', home(first), (set) => {
  renameSync(locate(set, first), join(set, home(first), archive(first).replace(version, staleVersion)));
});
for (const packageName of [first, name]) {
  rejects(`stale version of ${packageName}`, archive(packageName), (set) => {
    repack(set, packageName, (contents) => editManifest(contents, (manifest) => (manifest.version = staleVersion)));
  });
  rejects(`install script in ${packageName}`, archive(packageName), (set) => {
    repack(set, packageName, (contents) =>
      editManifest(contents, (manifest) => (manifest.scripts = { install: 'node install.js' })));
  });
  rejects(`missing notices in ${packageName}`, archive(packageName), (set) => {
    repack(set, packageName, (contents) => rmSync(join(contents, 'THIRD_PARTY_NOTICES.md')));
  });
  rejects(`truncated ${packageName}`, archive(packageName), (set) => {
    const bytes = readFileSync(locate(originals, packageName));
    replace(locate(set, packageName), bytes.subarray(0, bytes.length >> 1));
  });
  rejects(`malformed ${packageName}`, archive(packageName), (set) => {
    replace(locate(set, packageName), 'not an archive');
  });
}

rejects('version range in the root', archive(name), (set) => {
  repack(set, name, (contents) =>
    editManifest(contents, ({ optionalDependencies }) => (optionalDependencies[first] = `^${version}`)));
});
rejects('platform missing from the root', archive(name), (set) => {
  repack(set, name, (contents) =>
    editManifest(contents, ({ optionalDependencies }) => delete optionalDependencies[first]));
});
rejects('add-on in the root', archive(name), (set) => {
  const built = unpack(first);
  repack(set, name, (contents) => copyFileSync(join(built, addon), join(contents, 'dist', addon)));
});
rejects('root without declarations', archive(name), (set) => {
  repack(set, name, (contents) => rmSync(join(contents, 'dist/index.d.ts')));
});

rejects('add-on package without restrictions', archive(first), (set) => {
  repack(set, first, (contents) => editManifest(contents, (manifest) => delete manifest.cpu));
});
rejects('add-on package without an add-on', archive(first), (set) => {
  repack(set, first, (contents) => rmSync(join(contents, addon)));
});
rejects('malformed add-on', archive(first), (set) => {
  repack(set, first, (contents) => writeFileSync(join(contents, addon), 'not a library'));
});
for (const [index, packageName] of natives.entries()) {
  const other = natives[(index + 1) % natives.length];
  rejects(`${packageName} with the add-on of ${other}`, archive(packageName), (set) => {
    const built = unpack(other);
    repack(set, packageName, (contents) => copyFileSync(join(built, addon), join(contents, addon)));
  });
}

// CI depends on the exit status of the command, not on the function.
const command = (set) => spawnSync(process.execPath, [verifier, set], { stdio: 'ignore', timeout: 120_000 }).status;
assert.equal(command(originals), 0, 'the command rejects the original packages');
const incomplete = createSet();
rmSync(locate(incomplete, first));
assert.equal(command(incomplete), 1, 'the command accepts an incomplete set');

assert.deepEqual(snapshot(), before, 'the original packages changed');
console.log(`package verification: passed for ${verified.length} packages of ${version}`);
