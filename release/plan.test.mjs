// Runs the real command in temporary repositories. Only the two registries are replaced.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const plan = fileURLToPath(new URL('plan.mjs', import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), 'tailcat-plan-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

// Like the real services: crates.io refuses anonymous clients, and an unlisted URL is unreachable.
const registries = join(scratch, 'registries.mjs');
writeFileSync(registries, `
const replies = JSON.parse(process.env.REPLIES);
globalThis.fetch = async (url, { headers } = {}) => {
  if (!Object.hasOwn(replies, url)) throw new TypeError('fetch failed');
  if (url.includes('crates.io') && !new Headers(headers).has('user-agent')) return new Response('', { status: 403 });
  const [status, body] = replies[url];
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
};
`);

const cratesUrl = 'https://crates.io/api/v1/crates/tailcat-rust';
const npmUrl = 'https://registry.npmjs.org/tailcat-napi/latest';
const crates = (version) => ({
  [cratesUrl]: [200, { crate: { id: 'tailcat-rust', name: 'tailcat-rust', max_stable_version: version, max_version: version } }],
});
const npm = (version) => ({ [npmUrl]: [200, { name: 'tailcat-napi', version }] });
const npmMissing = { [npmUrl]: [404, '"Not Found"'] };
const today = { ...crates('0.2.1'), ...npmMissing };

// Neither the caller's repository nor its Git settings may reach a fixture.
const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GIT_'))),
  GIT_CONFIG_GLOBAL: join(scratch, 'none'),
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
};

/** A repository with one commit: the joint v0.2.1 release. */
function repository() {
  const cwd = mkdtempSync(join(scratch, 'repository-'));
  const git = (...args) => {
    const { status, stdout, stderr } = spawnSync('git', args, { cwd, env, encoding: 'utf8' });
    assert.equal(status, 0, stderr);
    return stdout.trim();
  };
  const write = (path, content) => {
    mkdirSync(dirname(join(cwd, path)), { recursive: true });
    writeFileSync(join(cwd, path), content);
  };
  const setVersion = {
    rust: (version) => write('Cargo.toml', `[package]\nname = "tailcat-rust"\nversion = "${version}"\nedition = "2024"\n`),
    swift: (version) =>
      write('ffi/Cargo.toml', `[workspace]\n\n[package]\nname = "tailcat-ffi"\nversion = "${version}"\nedition = "2024"\n`),
    npm: (version) =>
      write('node/package.json', `${JSON.stringify({ name: 'tailcat-napi', version: '0.0.0', releaseVersion: version }, null, 2)}\n`),
  };
  let revision = 0;
  const repo = {
    cwd,
    git,
    setVersion,
    /** Commits a new revision of `paths` and the given product versions. */
    commit(paths, versions = {}) {
      revision += 1;
      for (const path of paths) write(path, `// revision ${revision}\n`);
      for (const [product, version] of Object.entries(versions)) setVersion[product](version);
      git('add', '--all');
      git('commit', '--quiet', '--allow-empty', '--message', `Revision ${revision}`);
    },
    run(replies, ...args) {
      const { status, stdout, stderr } = spawnSync(
        process.execPath, ['--import', pathToFileURL(registries).href, plan, ...args],
        { cwd, env: { ...env, REPLIES: JSON.stringify(replies) }, encoding: 'utf8' },
      );
      return { status, stdout, stderr };
    },
    accepts(replies, args, output) {
      assert.deepEqual(repo.run(replies, ...args), { status: 0, stdout: `${output}\n`, stderr: '' });
    },
    rejects(replies, args, reason) {
      const { status, stdout, stderr } = repo.run(replies, ...args);
      assert.match(stderr, reason);
      assert.deepEqual({ status, stdout }, { status: 1, stdout: '' });
    },
  };
  git('init', '--quiet', '--initial-branch=main');
  repo.commit(
    ['src/lib.rs', 'examples/client.rs', 'ffi/src/lib.rs', 'apple/Sources/Tailcat/Tailcat.swift', 'node/index.ts'],
    { rust: '0.2.1', swift: '0.2.1', npm: '0.2.1' },
  );
  git('tag', 'v0.2.1');
  return repo;
}

const only = {
  rust: 'examples/client.rs',
  swift: 'apple/Sources/Tailcat/Tailcat.swift',
  npm: 'node/index.ts',
};

for (const [product, tag] of [['rust', 'rust-v0.3.0'], ['swift', 'v0.3.0'], ['npm', 'npm-v0.3.0']]) {
  test(`a change to ${product} alone releases only ${product}`, () => {
    const repo = repository();
    repo.commit([only[product]], { rust: '0.3.0', swift: '0.3.0', npm: '0.3.0' });
    repo.accepts(today, ['tag', product], tag);
    for (const other of Object.keys(only).filter((name) => name !== product)) {
      repo.rejects(today, ['tag', other], /no changes since v0\.2\.1/);
    }
  });
}

test('a transport change releases every product from one commit at independent versions', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.2.2', swift: '1.0.0', npm: '0.3.0' });
  const tags = { rust: 'rust-v0.2.2', swift: 'v1.0.0', npm: 'npm-v0.3.0' };
  for (const [product, tag] of Object.entries(tags)) {
    repo.accepts(today, ['tag', product], tag);
    repo.git('tag', tag);
  }
  for (const [product, tag] of Object.entries(tags)) repo.accepts(today, ['check', tag], product);
});

test('the preview reports each product and publishes nothing', () => {
  const repo = repository();
  repo.commit([only.swift, only.npm], { swift: '0.2.2' });
  const { status, stdout, stderr } = repo.run(today);
  assert.deepEqual({ status, stderr }, { status: 0, stderr: '' });
  const [rust, swift, npm, ...rest] = stdout.trimEnd().split('\n');
  assert.match(rust, /^rust .*no changes since v0\.2\.1/);
  assert.match(swift, /^swift .*ready.* v0\.2\.2/);
  assert.match(npm, /^npm .*0\.3\.0/);
  assert.doesNotMatch(npm, /ready/);
  assert.deepEqual(rest, []);
  assert.equal(repo.git('tag', '--list'), 'v0.2.1');
});

test('one unavailable registry fails the preview without hiding the other products', () => {
  const repo = repository();
  repo.commit([only.swift], { swift: '0.2.2' });
  const { status, stdout } = repo.run(npmMissing);
  assert.equal(status, 1);
  assert.match(stdout, /^rust .*fetch failed/m);
  assert.match(stdout, /^swift .*ready.* v0\.2\.2/m);
  assert.match(stdout, /^npm .*no changes/m);
});

test('a release depends only on its own registry and version', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.3.0', swift: 'broken', npm: 'broken' });
  repo.accepts(crates('0.2.1'), ['tag', 'rust'], 'rust-v0.3.0');

  repo.commit([], { rust: 'broken', swift: '0.3.0' });
  repo.accepts({}, ['tag', 'swift'], 'v0.3.0');
  repo.git('tag', 'v0.3.0');
  repo.accepts({}, ['check', 'v0.3.0'], 'swift');

  repo.commit([], { swift: 'broken', npm: '0.3.0' });
  repo.accepts(npmMissing, ['tag', 'npm'], 'npm-v0.3.0');
});

test('a Swift release compares with its own previous tag, not with other tracks', () => {
  const repo = repository();
  repo.commit([only.swift], { swift: '0.3.0' });
  repo.git('tag', 'v0.3.0');
  repo.commit([only.rust], { rust: '0.9.0', swift: '0.3.1' });
  repo.git('tag', 'rust-v0.9.0');
  repo.git('tag', 'npm-v0.9.0');
  repo.rejects({}, ['tag', 'swift'], /no changes since v0\.3\.0/);

  repo.commit([only.swift]);
  repo.accepts({}, ['tag', 'swift'], 'v0.3.1');
  repo.git('tag', 'v0.3.1');
  repo.accepts({}, ['check', 'v0.3.1'], 'swift');
  repo.rejects({}, ['tag', 'swift'], /no changes since v0\.3\.1/);
});

test('version order is numeric', () => {
  const repo = repository();
  repo.commit([only.swift], { swift: '0.9.0' });
  repo.git('tag', 'v0.9.0');
  repo.commit([only.swift], { swift: '0.10.0' });
  repo.git('tag', 'v0.10.0');
  repo.accepts({}, ['check', 'v0.10.0'], 'swift');
  repo.commit([only.swift], { swift: '0.9.1' });
  repo.rejects({}, ['tag', 'swift'], /0\.10\.0/);
});

test('an event check ignores no published tag but its own', () => {
  const repo = repository();
  repo.commit([only.swift], { swift: '0.4.0' });
  repo.git('tag', 'v0.4.0');
  repo.commit([only.swift], { swift: '0.3.0' });
  repo.git('tag', 'v0.3.0');
  repo.rejects({}, ['check', 'v0.3.0'], /0\.4\.0/);
});

test('an event tag must match the version and the commit being released', () => {
  const repo = repository();
  repo.commit([only.swift], { swift: '0.3.0' });
  repo.rejects({}, ['check', 'v0.3.0'], /tag/i);
  repo.git('tag', 'v0.3.0');
  repo.git('tag', 'v0.3.1');
  repo.rejects({}, ['check', 'v0.3.1'], /0\.3\.0/);
  // The Swift release does not authorize a crate at the same version.
  repo.git('tag', 'rust-v0.3.0');
  repo.rejects(today, ['check', 'rust-v0.3.0'], /0\.2\.1/);
  repo.commit([only.swift]);
  repo.rejects({}, ['check', 'v0.3.0'], /commit/);
});

test('changed products need a higher version', () => {
  const repo = repository();
  repo.commit(['src/lib.rs']);
  repo.rejects(today, ['tag', 'rust'], /0\.2\.1/);
  repo.rejects(today, ['tag', 'swift'], /0\.2\.1/);
  repo.commit([], { rust: '0.2.0', swift: '0.2.0' });
  repo.rejects(today, ['tag', 'rust'], /0\.2\.1/);
  repo.rejects(today, ['tag', 'swift'], /0\.2\.1/);
});

test('npm starts at 0.3.0', () => {
  const repo = repository();
  repo.commit([only.npm], { npm: '0.2.9' });
  repo.git('tag', 'npm-v0.2.9');
  repo.rejects(today, ['check', 'npm-v0.2.9'], /0\.3\.0/);
});

test('later crate and npm releases compare with the version in their registry', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.3.0', npm: '0.3.0' });
  repo.git('tag', 'rust-v0.3.0');
  repo.git('tag', 'npm-v0.3.0');
  repo.commit([], { rust: '0.3.1', npm: '0.3.1' });
  const published = { ...crates('0.3.0'), ...npm('0.3.0') };
  repo.rejects(published, ['tag', 'rust'], /no changes since rust-v0\.3\.0/);
  repo.rejects(published, ['tag', 'npm'], /no changes since npm-v0\.3\.0/);
  repo.commit(['src/lib.rs']);
  repo.accepts(published, ['tag', 'rust'], 'rust-v0.3.1');
  repo.accepts(published, ['tag', 'npm'], 'npm-v0.3.1');
});

test('a tag whose upload failed keeps its changes pending and its version used', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.3.0', npm: '0.3.0' });
  repo.git('tag', 'rust-v0.3.0');
  repo.git('tag', 'npm-v0.3.0');
  repo.accepts(today, ['check', 'rust-v0.3.0'], 'rust');
  repo.accepts(today, ['check', 'npm-v0.3.0'], 'npm');
  repo.rejects(today, ['tag', 'rust'], /0\.3\.0/);
  repo.rejects(today, ['tag', 'npm'], /0\.3\.0/);
  repo.commit([], { rust: '0.3.1', npm: '0.3.1' });
  repo.accepts(today, ['tag', 'rust'], 'rust-v0.3.1');
  repo.accepts(today, ['tag', 'npm'], 'npm-v0.3.1');
});

test('a version already in the registry cannot be released again', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.3.0' });
  repo.git('tag', 'rust-v0.3.0');
  repo.rejects(crates('0.3.0'), ['check', 'rust-v0.3.0'], /no changes since rust-v0\.3\.0/);
});

test('unusable registry answers fail', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.3.0', npm: '0.3.0' });
  const bad = [
    ['rust', {}, /fetch failed/],
    ['rust', { [cratesUrl]: [404, '{}'] }, /404/],
    ['rust', { [cratesUrl]: [500, 'oops'] }, /500/],
    ['rust', { [cratesUrl]: [200, '<html>'] }, /JSON/],
    ['rust', { [cratesUrl]: [200, { crate: { name: 'other', max_stable_version: '0.2.1' } }] }, /another package/],
    ['rust', crates(null), /null/],
    ['rust', crates('0.2.1-rc.1'), /0\.2\.1-rc\.1/],
    ['rust', crates('0.2.0'), /0\.2\.1/],
    ['npm', {}, /fetch failed/],
    ['npm', { [npmUrl]: [503, ''] }, /503/],
    ['npm', { [npmUrl]: [200, 'null'] }, /another package/],
    ['npm', { [npmUrl]: [200, { name: 'other', version: '0.3.0' }] }, /another package/],
    ['npm', npm('latest'), /latest/],
  ];
  for (const [product, replies, reason] of bad) repo.rejects(replies, ['tag', product], reason);
});

test('the previous release must be tagged in this history', () => {
  const repo = repository();
  repo.commit(['src/lib.rs'], { rust: '0.3.1', swift: '0.3.1' });
  repo.rejects(crates('0.3.0'), ['tag', 'rust'], /rust-v0\.3\.0/);

  repo.git('checkout', '--quiet', '-b', 'side', 'v0.2.1');
  repo.commit([]);
  repo.git('tag', 'rust-v0.3.0');
  repo.git('tag', 'v0.3.0');
  repo.git('checkout', '--quiet', 'main');
  repo.rejects(crates('0.3.0'), ['tag', 'rust'], /rust-v0\.3\.0/);
  repo.rejects({}, ['tag', 'swift'], /v0\.3\.0/);

  repo.git('tag', '--delete', 'v0.3.0', 'v0.2.1');
  repo.rejects({}, ['tag', 'swift'], /fetch all tags/);
  repo.git('tag', 'v0.2.0', 'HEAD~1');
  repo.rejects({}, ['tag', 'swift'], /0\.2\.1/);
});

test('a shallow clone fails', () => {
  const repo = repository();
  repo.commit([only.swift], { swift: '0.3.0' });
  repo.git('fetch', '--quiet', '--depth=1', pathToFileURL(repo.cwd).href, 'main');
  repo.rejects({}, ['tag', 'swift'], /shallow/);
});

test('unrelated and malformed tags are not releases', () => {
  const repo = repository();
  for (const tag of ['nightly', '9.0.0', 'v9', 'vnext', 'v9.0.0-rc.1', 'v9.0.0+build', 'v09.0.0', 'v9.0.0.0', 'ffi-v9.0.0', 'v8/0.0']) {
    repo.git('tag', tag);
  }
  repo.git('tag', `v${2 ** 53}.0.0`);
  repo.git('tag', '--annotate', '--message=Swift', 'v0.2.2');
  repo.commit([only.swift], { swift: '0.2.3' });
  repo.accepts({}, ['tag', 'swift'], 'v0.2.3');
  repo.commit([], { swift: '0.2.2' });
  repo.rejects({}, ['tag', 'swift'], /0\.2\.2/);
});

test('only stable versions are released', () => {
  const repo = repository();
  for (const version of ['0.3.0-rc.1', '0.3.0+build', '9007199254740992.0.0']) {
    repo.commit(['src/lib.rs'], { rust: version, npm: version });
    repo.rejects(today, ['tag', 'rust'], /not a stable version/);
    repo.rejects(today, ['tag', 'npm'], /not a stable version/);
  }
  repo.commit([], { npm: undefined });
  repo.rejects(today, ['tag', 'npm'], /not a stable version/);
});

test('an uncommitted version is not released', () => {
  const repo = repository();
  repo.commit([only.npm]);
  repo.setVersion.npm('0.3.0');
  repo.rejects(today, ['tag', 'npm'], /node\/package\.json/);
});

test('unknown commands, products and tags are usage errors', () => {
  const repo = repository();
  for (const args of [
    ['release'], ['tag'], ['tag', 'ffi'], ['tag', 'toString'], ['tag', 'rust', 'swift'], ['check'],
    ['check', 'nightly'], ['check', '0.3.0'], ['check', 'v0.3'], ['check', 'v0.3.0-rc.1'], ['check', 'v00.3.0'],
    ['check', 'swift-v0.3.0'], ['check', 'refs/tags/v0.3.0'], ['check', '--output=owned'], ['check', 'v0.3.0\n'],
  ]) {
    const { status, stdout, stderr } = repo.run(today, ...args);
    assert.deepEqual({ status, stdout }, { status: 2, stdout: '' }, JSON.stringify(args));
    assert.match(stderr, /usage/);
  }
});
