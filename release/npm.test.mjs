// Reads the npm package definitions from a temporary checkout with another releaseVersion than the crate's.
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

function load(t, releaseVersion) {
  const root = mkdtempSync(join(tmpdir(), 'tailcat-npm-version-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const path of [
    'Cargo.toml', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'DEPENDENCY_LICENSES.txt', 'release/version.mjs',
    'node/package.json', 'node/BINDING_LICENSES.txt', 'node/scripts/packages.mjs',
  ]) cpSync(fileURLToPath(new URL(`../${path}`, import.meta.url)), join(root, path));
  const file = join(root, 'node/package.json');
  writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), releaseVersion }));
  return import(pathToFileURL(join(root, 'node/scripts/packages.mjs')));
}

test('npm packages use their own release version', async (t) => {
  const { archive, contents } = await load(t, '4.5.6');
  const root = JSON.parse(contents('tailcat-napi').texts['package.json']);
  const native = JSON.parse(contents('@rcanoff/tailcat-napi-linux-x64-gnu').texts['package.json']);
  assert.equal(archive(root.name), 'tailcat-napi-4.5.6.tgz');
  assert.equal(archive(native.name), 'rcanoff-tailcat-napi-linux-x64-gnu-4.5.6.tgz');
  assert.deepEqual([root.version, native.version], ['4.5.6', '4.5.6']);
  assert.deepEqual(root.optionalDependencies, {
    '@rcanoff/tailcat-napi-darwin-arm64': '4.5.6',
    '@rcanoff/tailcat-napi-darwin-x64': '4.5.6',
    '@rcanoff/tailcat-napi-linux-arm64-gnu': '4.5.6',
    '@rcanoff/tailcat-napi-linux-x64-gnu': '4.5.6',
    '@rcanoff/tailcat-napi-win32-x64-msvc': '4.5.6',
  });
  for (const field of ['private', 'releaseVersion']) assert(!(field in root) && !(field in native), field);
});

test('npm packages need a stable release version', async (t) => {
  // With 0.0.0, a released root would accept the add-on of a source build.
  for (const invalid of [undefined, 1, ['1.2.3'], '0.0.0', '1.2.3-rc.1', '9007199254740992.0.0']) {
    await assert.rejects(load(t, invalid), /releaseVersion/, `accepted ${JSON.stringify(invalid)}`);
  }
});
