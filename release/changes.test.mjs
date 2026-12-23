import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, beforeEach, test } from 'node:test';
import { changedFiles } from './changes.mjs';

// Neither the caller's repository nor its Git settings may reach the fixture.
for (const key of Object.keys(process.env)) if (key.startsWith('GIT_')) delete process.env[key];
Object.assign(process.env, {
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'test',
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
});

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const write = (files) => {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
};
const commit = (files = {}) => {
  write(files);
  git('add', '--all');
  git('commit', '--quiet', '--message', 'change');
};
const changes = (since = base) =>
  Object.fromEntries(['rust', 'swift', 'npm'].map((product) => [product, changedFiles(product, since).sort()]));
const none = { rust: [], swift: [], npm: [] };
const all = (...files) => ({ rust: files, swift: files, npm: files });

const manifest = (name, version, dependencies = 'tokio = "1"') => `[workspace]

[package]
name = "${name}"
version = "${version}"
rust-version = "1.100.1"

[dependencies]
${dependencies}

[dependencies.hex]
version = "0.4"
`;
const lock = (packages) => `version = 4
${packages.map(([name, version, source]) => `
[[package]]
name = "${name}"
version = "${version}"
${source ? `source = "${source}"\n` : ''}dependencies = [
 "bytes",
]
`).join('')}`;
const registry = 'registry+https://github.com/rust-lang/crates.io-index';
const swift = (version, checksum, platform = '.v16') => `let version = "${version}"
let checksum = "${checksum}"
let download = "https://example.com/v\\(version)"
let package = Package(name: "Tailcat", platforms: [.iOS(${platform})])
`;
const npm = (fields) => `${JSON.stringify({ name: 'tailcat-napi', version: '0.0.0', ...fields }, null, 2)}\n`;

const versioned = {
  'Cargo.toml': manifest('tailcat-rust', '0.2.1'),
  'Cargo.lock': lock([['tailcat-rust', '0.2.1'], ['tokio', '1.0.0', registry]]),
  'ffi/Cargo.toml': manifest('tailcat-ffi', '0.2.1'),
  'ffi/Cargo.lock': lock([['tailcat-ffi', '0.2.1'], ['tailcat-rust', '0.2.1'], ['tokio', '1.0.0', registry]]),
  'node/Cargo.toml': manifest('tailcat-node', '0.0.0'),
  'node/Cargo.lock': lock([['tailcat-node', '0.0.0'], ['tailcat-rust', '0.2.1'], ['tokio', '1.0.0', registry]]),
  'Package.swift': swift('0.2.1', 'aaaa'),
  'node/package.json': npm({ releaseVersion: '0.2.1', scripts: { build: 'tsc' } }),
};

const root = mkdtempSync(join(tmpdir(), 'tailcat-changes-'));
const previous = process.cwd();
process.chdir(root);
git('init', '--quiet');
commit({ ...versioned, 'src/lib.rs': 'one\n', 'src/wire.rs': 'one\n', 'apple/build.sh': 'one\n' });
const base = git('rev-parse', 'HEAD');
git('tag', '--annotate', '--message', 'release', 'v0.2.1');

beforeEach(() => {
  git('reset', '--quiet', '--hard', base);
  git('clean', '--quiet', '--force', '-d');
});
after(() => {
  process.chdir(previous);
  rmSync(root, { recursive: true, force: true });
});

test('shared inputs change every product', () => {
  const files = [
    '.cargo/config.toml', 'Cargo.toml', 'DEPENDENCY_LICENSES.txt', 'LICENSE',
    'THIRD_PARTY_NOTICES.md', 'build.rs', 'rust-toolchain.toml', 'src/derp.rs', 'src/stream/limits.rs',
  ];
  commit(Object.fromEntries(files.map((path) => [path, 'changed\n'])));
  assert.deepEqual(changes(), all(...files));
});

test('each distribution has its own inputs', () => {
  const own = {
    rust: ['Cargo.lock', 'examples/client.rs', 'examples/common/mod.rs'],
    swift: [
      'Package.swift', 'apple/Sources/Tailcat/TailcatClient.swift', 'apple/build.sh', 'apple/inputs.sh',
      'ffi/BINDING_LICENSES.txt', 'ffi/Cargo.lock', 'ffi/Cargo.toml', 'ffi/build.rs', 'ffi/include/CTailcat.h',
      'ffi/include/module.modulemap', 'ffi/src/session.rs',
    ],
    npm: [
      'node/.cargo/config.toml', 'node/BINDING_LICENSES.txt', 'node/Cargo.lock', 'node/Cargo.toml',
      'node/README.md', 'node/build.rs', 'node/index.ts', 'node/native.d.ts', 'node/package-lock.json',
      'node/package.json', 'node/scripts/build.mjs', 'node/scripts/pack.mjs', 'node/scripts/packages.mjs',
      'node/src/stream.rs', 'node/tsconfig.json',
    ],
  };
  // Valid JSON, because this file is also read for its release version.
  commit(Object.fromEntries(Object.values(own).flat().map((path) => [path, '{ "changed": true }\n'])));
  assert.deepEqual(changes(), own);
});

test('tests, tools, docs and release bookkeeping change nothing', () => {
  const files = [
    '.github/workflows/ci.yml', '.gitignore', 'AGENTS.md', 'CHANGELOG.md', 'CONTRIBUTING.md', 'README.md',
    'SECURITY.md', 'VISION.md', 'apple/AGENTS.md', 'apple/Interop/AppleProbe.swift',
    'apple/Tests/TailcatTests/TailcatClientTests.swift', 'apple/licenses.sh', 'apple/release.sh',
    'apple/test.sh', 'benches/transport.rs', 'deny.toml', 'docs/ios.md', 'ffi/AGENTS.md', 'ffi/tests/abi.rs',
    'interop/go/node_test.go', 'interop/peer/src/main.rs', 'justfile', 'node/.gitignore',
    'node/scripts/interop.mjs', 'node/scripts/licenses.sh', 'node/scripts/release.mjs',
    'node/scripts/verify.mjs', 'node/test/peer.mjs', 'node/test/types.ts', 'release/changes.mjs',
    'src/runtime/tests/hardening.rs', 'tests/support/mod.rs', 'tests/tcp.rs',
  ];
  commit(Object.fromEntries(files.map((path) => [path, 'changed\n'])));
  assert.deepEqual(changes(), none);
});

test('names that only start like an input are not inputs', () => {
  commit({ 'Cargo.toml.orig': 'x', 'LICENSE-notes': 'x', 'srcs/a.rs': 'x', 'apple/build.sh.md': 'x', 'docs/src/a.rs': 'x' });
  assert.deepEqual(changes(), none);
});

test('a new file beside a binding counts until it is known not to ship', () => {
  commit({ 'ffi/layout.ld': 'x', 'node/.npmrc': 'x' });
  assert.deepEqual(changes(), { rust: [], swift: ['ffi/layout.ld'], npm: ['node/.npmrc'] });
});

test('every commit since the base counts, not only the last', () => {
  commit({ 'src/lib.rs': 'two\n' });
  commit({ 'tests/tcp.rs': 'two\n' });
  assert.deepEqual(changes(), all('src/lib.rs'));
});

test('a change reverted since the base does not count', () => {
  commit({ 'src/lib.rs': 'two\n', 'examples/client.rs': 'two\n' });
  commit({ 'src/lib.rs': 'one\n' });
  assert.deepEqual(changes(), { rust: ['examples/client.rs'], swift: [], npm: [] });
});

test('only committed work counts', () => {
  write({ 'src/lib.rs': 'two\n', 'src/new.rs': 'two\n' });
  git('add', 'src/lib.rs');
  assert.deepEqual(changes(), none);
});

test('deleted files count, including versioned ones', () => {
  rmSync('src/wire.rs');
  rmSync('node/package.json');
  commit();
  assert.deepEqual(changes(), { ...all('src/wire.rs'), npm: ['node/package.json', 'src/wire.rs'] });
});

test('a rename reports both paths, also when one of them is not shipped', () => {
  git('config', 'diff.renames', 'copies');
  renameSync('src/wire.rs', 'src/frame.rs');
  mkdirSync('tests');
  renameSync('src/lib.rs', 'tests/lib.rs');
  commit();
  assert.deepEqual(changes(), all('src/frame.rs', 'src/lib.rs', 'src/wire.rs'));
});

test('file names are exact', () => {
  const files = ['src/new\nline.rs', 'src/quote".rs', 'src/tab\t.rs', 'src/é space.rs'];
  commit(Object.fromEntries(files.map((path) => [path, 'x'])));
  assert.deepEqual(changes(), all(...files));
});

test('a mode change counts', () => {
  git('config', 'core.fileMode', 'true');
  chmodSync('apple/build.sh', 0o755);
  commit();
  assert.deepEqual(changes(), { rust: [], swift: ['apple/build.sh'], npm: [] });
});

test('version bumps and release pins alone change nothing', () => {
  commit({
    'Cargo.toml': manifest('tailcat-rust', '0.3.0'),
    'Cargo.lock': lock([['tailcat-rust', '0.3.0'], ['tokio', '1.0.0', registry]]),
    'ffi/Cargo.toml': manifest('tailcat-ffi', '0.4.0'),
    'ffi/Cargo.lock': lock([['tailcat-ffi', '0.4.0'], ['tailcat-rust', '0.3.0'], ['tokio', '1.0.0', registry]]),
    'node/Cargo.toml': manifest('tailcat-node', '0.0.1'),
    'node/Cargo.lock': lock([['tailcat-node', '0.0.1'], ['tailcat-rust', '0.3.0'], ['tokio', '1.0.0', registry]]),
    'Package.swift': swift('0.4.0', 'bbbb'),
    'node/package.json': npm({ releaseVersion: '0.5.0', scripts: { build: 'tsc' } }),
  });
  assert.deepEqual(changes(), none);
});

test('adding the npm release version changes nothing', () => {
  commit({ 'node/package.json': npm({ scripts: { build: 'tsc' } }) });
  const before = git('rev-parse', 'HEAD');
  commit({ 'node/package.json': npm({ scripts: { build: 'tsc' }, releaseVersion: '0.2.1' }) });
  assert.deepEqual(changes(before), none);
});

const shared = (path) => all(path);
const only = (product) => (path) => ({ ...none, [product]: [path] });
for (const [label, path, text, expected] of [
  ['a dependency requirement', 'Cargo.toml', manifest('tailcat-rust', '0.3.0', 'tokio = "2"'), shared],
  ['a dependency table version', 'Cargo.toml', versioned['Cargo.toml'].replace('"0.4"', '"0.5"'), shared],
  ['the minimum Rust version', 'ffi/Cargo.toml', versioned['ffi/Cargo.toml'].replace('1.100.1', '1.101.0'), only('swift')],
  ['a binding dependency', 'node/Cargo.toml', manifest('tailcat-node', '0.0.1', 'napi = "3"'), only('npm')],
  ['a locked crate dependency', 'Cargo.lock', lock([['tailcat-rust', '0.3.0'], ['tokio', '1.0.1', registry]]), only('rust')],
  [
    'a locked binding dependency', 'ffi/Cargo.lock',
    lock([['tailcat-ffi', '0.4.0'], ['tailcat-rust', '0.3.0'], ['tokio', '1.0.1', registry]]), only('swift'),
  ],
  [
    'the library coming from a registry', 'node/Cargo.lock',
    lock([['tailcat-node', '0.0.0'], ['tailcat-rust', '0.2.1', registry], ['tokio', '1.0.0', registry]]), only('npm'),
  ],
  ['a Swift platform', 'Package.swift', swift('0.4.0', 'bbbb', '.v17'), only('swift')],
  ['an npm build script', 'node/package.json', npm({ releaseVersion: '0.5.0', scripts: { build: 'tsc -b' } }), only('npm')],
  ['the private npm version', 'node/package.json', npm({ version: '0.0.1', releaseVersion: '0.2.1', scripts: { build: 'tsc' } }), only('npm')],
]) {
  test(`a real edit counts: ${label}`, () => {
    commit({ [path]: text });
    assert.deepEqual(changes(), expected(path));
  });
}

test('a new version of a registry library counts', () => {
  const locked = (version) => lock([['tailcat-node', '0.0.0'], ['tailcat-rust', version, registry]]);
  commit({ 'node/Cargo.lock': locked('0.2.1') });
  const before = git('rev-parse', 'HEAD');
  commit({ 'node/Cargo.lock': locked('0.3.0') });
  assert.deepEqual(changes(before), only('npm')('node/Cargo.lock'));
});

test('the base can be an annotated tag', () => {
  commit({ 'src/lib.rs': 'two\n' });
  assert.deepEqual(changes('refs/tags/v0.2.1'), all('src/lib.rs'));
});

test('an unusable base is an error', () => {
  const tree = git('rev-parse', 'HEAD^{tree}');
  for (const bad of ['refs/tags/v9.9.9', 'f'.repeat(40), tree, '', undefined, '--all', '--quiet', 'HEAD..HEAD']) {
    assert.throws(() => changedFiles('rust', bad), undefined, `accepted ${bad}`);
  }
});

test('an unknown product is an error', () => {
  for (const bad of ['go', '', undefined, 'constructor']) {
    assert.throws(() => changedFiles(bad, base), /unknown product/, `accepted ${bad}`);
  }
});

test('a Git failure is an error', () => {
  const outside = mkdtempSync(join(tmpdir(), 'tailcat-no-git-'));
  try {
    process.chdir(outside);
    assert.throws(() => changedFiles('rust', base), /git/);
  } finally {
    process.chdir(root);
    rmSync(outside, { recursive: true, force: true });
  }
});
