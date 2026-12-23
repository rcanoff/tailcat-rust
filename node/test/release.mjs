// Checks the npm release rules offline. GitHub, the registry and npm are
// replaced, so nothing here can publish:
//   node test/release.mjs [DIRECTORY]
// DIRECTORY holds the complete set of packages that CI built. Without it,
// placeholder files stand in for the archives.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { archive, binaryName, name, platforms, version } from '../scripts/packages.mjs';
import { checkRelease, digest, findBuild, publish } from '../scripts/release.mjs';
import { verify } from '../scripts/verify.mjs';

const [directory, ...extra] = process.argv.slice(2);
if (extra.length) throw new Error('usage: release.mjs [DIRECTORY]');

const scratch = mkdtempSync(join(tmpdir(), 'tailcat-release-'));
process.on('exit', () => rmSync(scratch, { recursive: true, force: true }));

const integrity = (file) => `sha512-${createHash('sha512').update(readFileSync(file)).digest('base64')}`;
function placeholder(packageName) {
  const path = join(scratch, archive(packageName));
  writeFileSync(path, packageName);
  return { name: packageName, version, path, integrity: integrity(path) };
}
const packages = directory ? verify(directory) : [...platforms.map(binaryName), name].map(placeholder);
const root = packages.at(-1);
const approved = digest(packages);

async function rejects(label, reason, action) {
  await assert.rejects(async () => action(), (error) => {
    assert.match(error.message, reason, `${label}: rejected for another reason`);
    return true;
  }, `${label}: accepted`);
  console.log(`${label}: rejected`);
}

// The release event.

const sha = 'a'.repeat(40);
function release() {
  return {
    version: '1.2.3',
    env: {
      TAILCAT_NPM_PACKAGE: 'tailcat-napi',
      GITHUB_REPOSITORY: 'rcanoff/tailcat-rust',
      GITHUB_EVENT_NAME: 'release',
      GITHUB_REF: 'refs/tags/npm-v1.2.3',
      GITHUB_SHA: sha,
    },
    event: {
      action: 'published',
      release: { tag_name: 'npm-v1.2.3', draft: false, prerelease: false },
      repository: { full_name: 'rcanoff/tailcat-rust' },
    },
  };
}
function releaseOf(version) {
  const input = release();
  input.version = version;
  input.env.GITHUB_REF = `refs/tags/npm-v${version}`;
  input.event.release.tag_name = `npm-v${version}`;
  return input;
}
function retag({ env, event }, tag) {
  env.GITHUB_REF = `refs/tags/${tag}`;
  event.release.tag_name = tag;
}
const check = ({ env, event, version }) => checkRelease(env, event, version);

for (const accepted of ['0.3.0', '0.10.0', '1.0.0', '1.2.3']) check(releaseOf(accepted));
for (const excluded of ['0.0.9', '0.1.0', '0.1.1', '0.2.0', '0.2.17']) {
  await rejects(`release ${excluded}`, /before 0\.3\.0/, () => check(releaseOf(excluded)));
}
for (const malformed of ['1.2.3-rc.1', '1.2.3+build', '1.2', '01.2.3', '1.2.3\n', '']) {
  await rejects(`version ${JSON.stringify(malformed)}`, /stable version/, () => check(releaseOf(malformed)));
}
for (const [label, reason, change] of [
  ['no opt-in', /not enabled/, ({ env }) => delete env.TAILCAT_NPM_PACKAGE],
  ['empty opt-in', /not enabled/, ({ env }) => (env.TAILCAT_NPM_PACKAGE = '')],
  ['opt-in for another package', /not enabled/, ({ env }) => (env.TAILCAT_NPM_PACKAGE = 'tailcat')],
  ['fork', /repository/, ({ env }) => (env.GITHUB_REPOSITORY = 'someone/tailcat-rust')],
  ['event of a fork', /repository/, ({ event }) => (event.repository.full_name = 'someone/tailcat-rust')],
  ['push event', /published release/, ({ env }) => (env.GITHUB_EVENT_NAME = 'push')],
  ['manual run', /published release/, ({ env }) => (env.GITHUB_EVENT_NAME = 'workflow_dispatch')],
  ['edited release', /published release/, ({ event }) => (event.action = 'edited')],
  ['draft', /draft/, ({ event }) => (event.release.draft = true)],
  ['unknown draft state', /draft/, ({ event }) => delete event.release.draft],
  ['prerelease', /prerelease/, ({ event }) => (event.release.prerelease = true)],
  ['unknown prerelease state', /prerelease/, ({ event }) => delete event.release.prerelease],
  ['Swift release', /tag .* npm version/, (input) => retag(input, 'v1.2.3')],
  ['Rust release', /tag .* npm version/, (input) => retag(input, 'rust-v1.2.3')],
  ['tag of another version', /tag .* npm version/, (input) => retag(input, 'npm-v1.2.4')],
  ['tag without a prefix', /tag .* npm version/, (input) => retag(input, '1.2.3')],
  ['branch ref', /ref .* npm version/, ({ env }) => (env.GITHUB_REF = 'refs/heads/npm-v1.2.3')],
  ['abbreviated ref', /ref .* npm version/, ({ env }) => (env.GITHUB_REF = 'npm-v1.2.3')],
  ['ref of another tag', /ref .* npm version/, ({ env }) => (env.GITHUB_REF = 'refs/tags/npm-v1.2.4')],
  ['ref of a Swift tag', /ref .* npm version/, ({ env }) => (env.GITHUB_REF = 'refs/tags/v1.2.3')],
  ['ref of a Rust tag', /ref .* npm version/, ({ env }) => (env.GITHUB_REF = 'refs/tags/rust-v1.2.3')],
  ['packages of another version', /tag .* npm version/, (input) => (input.version = '1.2.4')],
  ['no commit', /commit/, ({ env }) => delete env.GITHUB_SHA],
  ['abbreviated commit', /commit/, ({ env }) => (env.GITHUB_SHA = 'aaaaaaa')],
]) {
  const input = release();
  change(input);
  await rejects(label, reason, () => check(input));
}

// The CI run and its artifacts.

const api = 'https://api.github.com/repos/rcanoff/tailcat-rust/actions';
const runsUrl = `${api}/workflows/ci.yml/runs?branch=main&event=push&status=success&head_sha=${sha}`;
const artifactsUrl = `${api}/runs/7/artifacts?per_page=100`;
const reply = (status, body) => ({ status, json: async () => structuredClone(body) });

function build() {
  const run = {
    id: 7,
    path: '.github/workflows/ci.yml',
    event: 'push',
    head_branch: 'main',
    head_sha: sha,
    status: 'completed',
    conclusion: 'success',
    repository: { full_name: 'rcanoff/tailcat-rust' },
    head_repository: { full_name: 'rcanoff/tailcat-rust' },
  };
  const artifacts = platforms.map((suffix, index) => ({
    id: 100 + index,
    name: `npm-${suffix}`,
    expired: false,
    digest: `sha256:${String(index).repeat(64)}`,
    workflow_run: { id: 7, head_sha: sha },
  }));
  return { runs: [run], run, artifacts, status: 200 };
}
function find({ runs, artifacts, total = artifacts.length, status }) {
  return findBuild(sha, 'token', async (url, { headers, redirect }) => {
    assert.equal(headers.authorization, 'Bearer token');
    assert.equal(redirect, 'error');
    if (url === runsUrl) return reply(status, { total_count: runs.length, workflow_runs: runs });
    assert.equal(url, artifactsUrl);
    return reply(200, { total_count: total, artifacts });
  });
}

assert.deepEqual(await find(build()), { run: 7, artifacts: platforms.map((_, index) => 100 + index) });
{
  // Artifacts that are not packages do not matter.
  const input = build();
  input.artifacts.push({ ...input.artifacts[0], id: 200, name: 'coverage' });
  assert.equal((await find(input)).artifacts.length, platforms.length);
}
for (const [label, reason, change] of [
  ['no successful CI', /exactly one/, (input) => (input.runs = [])],
  ['two CI runs', /exactly one/, ({ runs, run }) => runs.push({ ...run, id: 8 })],
  ['CI of another commit', /CI run/, ({ run }) => (run.head_sha = 'b'.repeat(40))],
  ['CI of a branch', /CI run/, ({ run }) => (run.head_branch = 'feature')],
  ['CI of a pull request', /CI run/, ({ run }) => (run.event = 'pull_request')],
  ['another workflow', /CI run/, ({ run }) => (run.path = '.github/workflows/node.yml')],
  ['unfinished CI', /CI run/, ({ run }) => (run.status = 'in_progress')],
  ['failed CI', /CI run/, ({ run }) => (run.conclusion = 'failure')],
  ['CI of another repository', /CI run/, ({ run }) => (run.repository.full_name = 'someone/tailcat-rust')],
  ['CI of a fork', /CI run/, ({ run }) => (run.head_repository.full_name = 'someone/tailcat-rust')],
  ['GitHub error', /GitHub.* 503/, (input) => (input.status = 503)],
  ['missing artifact', /one artifact for each platform/, ({ artifacts }) => artifacts.pop()],
  ['duplicate artifact', /one artifact for each platform/, ({ artifacts }) => artifacts.push({ ...artifacts[0], id: 200 })],
  ['unknown platform', /one artifact for each platform/, ({ artifacts }) => (artifacts[0].name = 'npm-other')],
  ['truncated artifact list', /incomplete/, (input) => (input.total = 101)],
  ['expired artifact', /npm-.* expired/, ({ artifacts }) => (artifacts[0].expired = true)],
  ['artifact of another run', /npm-.* another run/, ({ artifacts }) => (artifacts[0].workflow_run.id = 8)],
  ['artifact of another commit', /npm-.* another run/, ({ artifacts }) => (artifacts[0].workflow_run.head_sha = 'b'.repeat(40))],
  ['no run ID', /run ID/, ({ run }) => delete run.id],
  ['invalid run ID', /run ID/, ({ run }) => (run.id = '7/../8')],
  ['no artifact ID', /npm-.* ID/, ({ artifacts }) => delete artifacts[0].id],
  ['zero artifact ID', /npm-.* ID/, ({ artifacts }) => (artifacts[0].id = 0)],
  ['text artifact ID', /npm-.* ID/, ({ artifacts }) => (artifacts[0].id = '100')],
  ['unsafe artifact ID', /npm-.* ID/, ({ artifacts }) => (artifacts[0].id = 2 ** 53)],
  ['repeated artifact ID', /share an ID/, ({ artifacts }) => (artifacts[0].id = artifacts[1].id)],
  ['no artifact digest', /npm-.* digest/, ({ artifacts }) => delete artifacts[0].digest],
  ['empty artifact digest', /npm-.* digest/, ({ artifacts }) => (artifacts[0].digest = null)],
  ['other digest algorithm', /npm-.* digest/, ({ artifacts }) => (artifacts[0].digest = `sha512:${'0'.repeat(64)}`)],
  ['short artifact digest', /npm-.* digest/, ({ artifacts }) => (artifacts[0].digest = `sha256:${'0'.repeat(63)}`)],
  ['uppercase artifact digest', /npm-.* digest/, ({ artifacts }) => (artifacts[0].digest = `sha256:${'A'.repeat(64)}`)],
]) {
  const input = build();
  change(input);
  await rejects(label, reason, () => find(input));
}

// Publishing.

const escaped = (packageName) => packageName.replace('/', '%2f');
const latestUrl = (entry) => `https://registry.npmjs.org/${escaped(entry.name)}/latest`;
const metadataUrl = (entry) => `https://registry.npmjs.org/${escaped(entry.name)}/${entry.version}`;
const published = (entry) => ({
  name: entry.name,
  version: entry.version,
  dist: {
    integrity: entry.integrity,
    attestations: {
      url: `https://registry.npmjs.org/-/npm/v1/attestations/${escaped(entry.name)}@${entry.version}`,
      provenance: { predicateType: 'https://slsa.dev/provenance/v1' },
    },
  },
});

/** A registry that holds `existing`. `upload` may change or refuse what npm sends, `delay` hides it for some requests. */
function registry(existing = [], { upload = (metadata) => metadata, delay = 0 } = {}) {
  const versions = new Map(existing.map((entry) => [metadataUrl(entry), published(entry)]));
  const hidden = new Map();
  const uploads = [];
  const state = {
    versions,
    uploads,
    requests: 0,
    waits: 0,
    answer: undefined,
    // An older version, which the owner published by hand.
    latest: (entry) => reply(200, { name: entry.name, version: '0.0.1' }),
    run: (set = packages, digest = approved) =>
      publish(set, digest, {
        request: async (url, { redirect }) => {
          state.requests += 1;
          assert.equal(redirect, 'error');
          if (state.answer) return state.answer();
          const tagged = set.find((entry) => latestUrl(entry) === url);
          if (tagged) return state.latest(tagged);
          assert(set.some((entry) => metadataUrl(entry) === url), `unexpected request to ${url}`);
          const remaining = hidden.get(url) ?? 0;
          if (remaining) hidden.set(url, remaining - 1);
          return versions.has(url) && !remaining ? reply(200, versions.get(url)) : reply(404, 'not found');
        },
        npm: (args) => {
          const [command, path, ...options] = args;
          assert.equal(command, 'publish');
          assert.deepEqual(options, [
            '--access=public', '--provenance', '--ignore-scripts',
            '--registry=https://registry.npmjs.org/', '--@rcanoff:registry=https://registry.npmjs.org/',
          ]);
          const entry = set.find((candidate) => candidate.path === path);
          assert(entry, `unexpected archive ${path}`);
          assert(!versions.has(metadataUrl(entry)), `${entry.name} was published twice`);
          // The registry computes this from the bytes that it receives.
          const metadata = upload(published({ ...entry, integrity: integrity(path) }), entry);
          uploads.push(entry.name);
          versions.set(metadataUrl(entry), metadata);
          hidden.set(metadataUrl(entry), delay);
        },
        wait: async () => {
          state.waits += 1;
        },
      }),
  };
  return state;
}
const names = packages.map((entry) => entry.name);

{
  const fresh = registry();
  await fresh.run();
  assert.deepEqual(fresh.uploads, names, 'wrong publishing order');
  assert.equal(fresh.uploads.at(-1), 'tailcat-napi');
  fresh.requests = 0;
  await fresh.run();
  assert.deepEqual(fresh.uploads, names, 'a retry of a complete release published again');
  assert.equal(fresh.requests, names.length, 'a complete release needs only one request for each package');
  console.log('complete release and retry: passed');
}
{
  const slow = registry([], { delay: 3 });
  await slow.run();
  assert.deepEqual(slow.uploads, names);
  assert.equal(slow.waits, 3 * names.length);
  console.log('slow registry: passed');
}

// Stops at each package in turn. The root must never come before a failed package.
for (const [index, failing] of packages.entries()) {
  let broken = true;
  const interrupted = registry([], {
    upload(metadata, entry) {
      if (broken && entry === failing) throw new Error('upload failed');
      return metadata;
    },
  });
  await rejects(`upload failure of ${failing.name}`, /upload failed/, () => interrupted.run());
  assert.deepEqual(interrupted.uploads, names.slice(0, index));
  broken = false;
  await interrupted.run();
  assert.deepEqual(interrupted.uploads, names, 'the retry did not publish exactly the missing packages');
}
{
  // npm can fail after the registry accepted the upload.
  let lost = true;
  const accepted = registry();
  const { set } = accepted.versions;
  accepted.versions.set = function (...args) {
    set.apply(this, args);
    if (lost) throw new Error('connection lost');
  };
  await rejects('lost reply', /connection lost/, () => accepted.run());
  lost = false;
  await accepted.run();
  assert.deepEqual(accepted.uploads, names);
}

const damages = [
  ['other contents', /integrity/, (metadata) => (metadata.dist.integrity = `sha512-${'A'.repeat(86)}==`)],
  ['no integrity', /integrity/, (metadata) => delete metadata.dist.integrity],
  ['no provenance', /provenance/, (metadata) => delete metadata.dist.attestations],
  ['other predicate', /provenance/, (metadata) => (metadata.dist.attestations.provenance.predicateType = 'https://slsa.dev/provenance/v0.2')],
  ['attestations elsewhere', /provenance/, (metadata) => (metadata.dist.attestations.url = 'https://example.com/')],
  ['another package', /another package/, (metadata) => (metadata.name = 'tailcat')],
  ['another version', /another package/, (metadata) => (metadata.version = '9.9.9')],
];
for (const [label, reason, damage] of damages) {
  // Even a bad root, which comes last, must stop the release before the first upload.
  const existing = registry([root]);
  damage(existing.versions.get(metadataUrl(root)));
  await rejects(`existing root with ${label}`, reason, () => existing.run());
  assert.deepEqual(existing.uploads, []);

  const replaced = registry([], {
    upload(metadata) {
      damage(metadata);
      return metadata;
    },
  });
  await rejects(`upload that became ${label}`, reason, () => replaced.run());
  assert.deepEqual(replaced.uploads, names.slice(0, 1), 'publishing continued after a bad upload');
}
{
  const invisible = registry([], { delay: Infinity });
  await rejects('upload that never appears', /did not appear/, () => invisible.run());
  assert.deepEqual(invisible.uploads, names.slice(0, 1));
}
for (const [label, reason, answer] of [
  ['registry error', /registry.* 500/, () => reply(500, {})],
  ['registry denial', /registry.* 403/, () => reply(403, {})],
  ['network error', /unreachable/, () => { throw new Error('unreachable'); }],
]) {
  const failing = registry();
  failing.answer = answer;
  await rejects(label, reason, () => failing.run());
  assert.deepEqual(failing.uploads, []);
}

// npm moves `latest` to whatever it publishes, so an older release must not continue after a newer one.
const latest = (version) => (entry) => reply(200, { name: entry.name, version });
for (const [label, reason, answer] of [
  ['no bootstrap', /never been published/, () => reply(404, 'not found')],
  ['newer latest', /not older/, latest('99.0.0')],
  ['equal latest', /not older/, latest(version)],
  ['prerelease as latest', /stable version/, latest('0.0.1-rc.1')],
  ['latest without a version', /stable version/, latest(undefined)],
  ['latest of another package', /another package/, () => reply(200, { name: 'tailcat', version: '0.0.1' })],
  ['error for latest', /registry.* 500/, () => reply(500, {})],
  ['network error for latest', /unreachable/, () => { throw new Error('unreachable'); }],
]) {
  // Only the root, which comes last, is affected. No other package may go first.
  const existing = registry();
  const { latest: older } = existing;
  existing.latest = (entry) => (entry.name === root.name ? answer(entry) : older(entry));
  await rejects(label, reason, () => existing.run());
  assert.deepEqual(existing.uploads, []);
}
{
  const partial = registry(packages.slice(0, 2));
  partial.latest = latest('99.0.0');
  await rejects('retry after a newer release', /not older/, () => partial.run());
  assert.deepEqual(partial.uploads, []);
}
// Versions compare as numbers, not as text.
const later = packages.map((entry) => ({ ...entry, version: '1.10.2' }));
for (const previous of ['0.11.3', '1.9.3', '1.10.1']) {
  const upgraded = registry();
  upgraded.latest = latest(previous);
  await upgraded.run(later, digest(later));
  assert.deepEqual(upgraded.uploads, names);
}
for (const newer of ['1.10.10', '1.11.0', '2.0.0']) {
  const downgraded = registry();
  downgraded.latest = latest(newer);
  await rejects(`1.10.2 after ${newer}`, /not older/, () => downgraded.run(later, digest(later)));
  assert.deepEqual(downgraded.uploads, []);
}

for (const [label, set] of [
  ['absent archive', packages.slice(1)],
  ['absent root', packages.slice(0, -1)],
  ['duplicate archive', [packages[0], ...packages]],
  ['root first', [root, ...packages.slice(0, -1)]],
  ['swapped archives', packages.with(0, { ...packages[0], integrity: packages[1].integrity })],
]) {
  const unused = registry();
  await rejects(label, /not the approved/, () => unused.run(set));
  assert.equal(unused.requests, 0);
}
await rejects('missing approval', /not the approved/, () => registry().run(packages, ''));

// The commands must check the release themselves. Without the opt-in they stop before doing anything else.
const script = fileURLToPath(new URL('../scripts/release.mjs', import.meta.url));
const eventPath = join(scratch, 'event.json');
writeFileSync(eventPath, JSON.stringify(releaseOf(version).event));
const { TAILCAT_NPM_PACKAGE: _, ...disabled } = releaseOf(version).env;
for (const args of [['find'], ['verify', scratch], ['publish', scratch, approved]]) {
  const { status, stderr } = spawnSync(process.execPath, [script, ...args], {
    env: { ...disabled, GITHUB_EVENT_PATH: eventPath, PATH: '' },
    encoding: 'utf8',
    timeout: 30_000,
  });
  assert.equal(status, 1);
  assert.match(stderr, /not enabled/);
  console.log(`${args[0]} without the opt-in: rejected`);
}

console.log(`npm release rules: passed with ${directory ? 'the packages from CI' : 'placeholder archives'}`);
