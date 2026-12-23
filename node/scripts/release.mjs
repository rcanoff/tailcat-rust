// Publishes the packages that main CI built. Only release.yml runs these:
//   node scripts/release.mjs find
//   node scripts/release.mjs verify DIRECTORY
//   node scripts/release.mjs publish DIRECTORY DIGEST
// Each command checks the release event itself. Nothing is built, extracted
// or installed.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, readFileSync, realpathSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { name, platforms, version } from './packages.mjs';
import { verify } from './verify.mjs';

const repository = 'rcanoff/tailcat-rust';
const registry = 'https://registry.npmjs.org/';

/** Splits a stable X.Y.Z version into numbers and rejects anything else. */
function parse(version) {
  const parts = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(version)?.slice(1).map(Number);
  assert(parts?.every(Number.isSafeInteger), `${version} is not a stable version`);
  return parts;
}

function isOlder(version, other) {
  const [left, right] = [parse(version), parse(other)];
  const index = left.findIndex((part, position) => part !== right[position]);
  return index >= 0 && left[index] < right[index];
}

/** Requires the opt-in and a published stable release of `version`. */
export function checkRelease(env, event, version) {
  assert.equal(env.TAILCAT_NPM_PACKAGE, name, 'npm publishing is not enabled for this package');
  assert.equal(env.GITHUB_REPOSITORY, repository, 'wrong repository');
  assert.equal(event.repository.full_name, repository, 'the event is from another repository');
  assert(env.GITHUB_EVENT_NAME === 'release' && event.action === 'published', 'not a published release');
  assert.equal(event.release.draft, false, 'the release is a draft');
  assert.equal(event.release.prerelease, false, 'the release is a prerelease');

  assert(!isOlder(version, '0.3.0'), 'versions before 0.3.0 are not published to npm');
  assert.equal(event.release.tag_name, `v${version}`, 'the release tag does not match the crate');
  assert.equal(env.GITHUB_REF, `refs/tags/v${version}`, 'the ref does not match the crate');
  assert.match(env.GITHUB_SHA ?? '', /^[0-9a-f]{40}$/, 'no release commit');
}

const get = (request, url, headers) =>
  request(url, { headers, redirect: 'error', signal: AbortSignal.timeout(30_000) });

/** Finds the successful main CI run of a commit and the IDs of its package artifacts. */
export async function findBuild(sha, token, request = fetch) {
  const github = async (path) => {
    const response = await get(request, `https://api.github.com/repos/${repository}/actions/${path}`, {
      accept: 'application/vnd.github+json',
      authorization: `Bearer ${token}`,
    });
    assert.equal(response.status, 200, `GitHub answered with ${response.status}`);
    return response.json();
  };

  const query = `branch=main&event=push&status=success&head_sha=${sha}`;
  const { workflow_runs: runs } = await github(`workflows/ci.yml/runs?${query}`);
  assert.equal(runs.length, 1, 'expected exactly one successful main CI run for the release commit');
  const [run] = runs;
  assert(
    run.path === '.github/workflows/ci.yml' && run.event === 'push' && run.head_branch === 'main' &&
      run.head_sha === sha && run.status === 'completed' && run.conclusion === 'success' &&
      run.repository.full_name === repository && run.head_repository.full_name === repository,
    'the CI run is not a successful main CI run for the release commit',
  );
  const isId = (id) => Number.isSafeInteger(id) && id > 0;
  assert(isId(run.id), 'the CI run has no valid run ID');

  const { total_count: total, artifacts } = await github(`runs/${run.id}/artifacts?per_page=100`);
  assert.equal(artifacts.length, total, 'the artifact list is incomplete');
  const built = artifacts.filter((artifact) => artifact.name.startsWith('npm-'));
  assert.deepEqual(
    built.map((artifact) => artifact.name).sort(),
    platforms.map((suffix) => `npm-${suffix}`).sort(),
    'expected one artifact for each platform',
  );
  for (const { id, name, digest, expired, workflow_run: origin } of built) {
    assert(isId(id), `${name} has no valid ID`);
    // download-artifact checks the contents only if GitHub reports a digest.
    assert(/^sha256:[0-9a-f]{64}$/.test(digest), `${name} has no valid digest`);
    assert.equal(expired, false, `${name} has expired`);
    assert(origin.id === run.id && origin.head_sha === sha, `${name} is from another run`);
  }
  const ids = built.map((artifact) => artifact.id);
  assert.equal(new Set(ids).size, ids.length, 'two artifacts share an ID');
  return { run: run.id, artifacts: ids };
}

/** Identifies a verified set of packages, including its order. */
export function digest(packages) {
  const lines = packages.map(({ name, version, integrity }) => `${name}@${version} ${integrity}\n`);
  return createHash('sha256').update(lines.join('')).digest('hex');
}

const encode = (name) => name.replace('/', '%2f');

/** Returns the registry's metadata for a version or tag, or undefined if it does not exist. */
async function lookUp(name, version, request) {
  const response = await get(request, `${registry}${encode(name)}/${version}`);
  if (response.status === 404) return undefined;
  assert.equal(response.status, 200, `${name}: the registry answered with ${response.status}`);
  const metadata = await response.json();
  assert.equal(metadata.name, name, `${name}: the registry returned another package`);
  return metadata;
}

/** Returns whether the registry has this exact package with provenance. Any other version is an error. */
async function isPublished({ name, version, integrity }, request) {
  const metadata = await lookUp(name, version, request);
  if (!metadata) return false;
  assert.equal(metadata.version, version, `${name}: the registry returned another package version`);
  assert.equal(metadata.dist.integrity, integrity, `${name}: the published integrity is different`);
  const { url, provenance } = metadata.dist.attestations ?? {};
  assert(
    url === `${registry}-/npm/v1/attestations/${encode(name)}@${version}` &&
      provenance?.predicateType === 'https://slsa.dev/provenance/v1',
    `${name}: the published version has no provenance`,
  );
  return true;
}

const runNpm = (args) => execFileSync('npm', args, { stdio: 'inherit' });

/** Publishes what is missing from an approved set, in order, and confirms each package before the next. */
export async function publish(packages, approved, { request = fetch, npm = runNpm, wait = sleep } = {}) {
  assert.equal(digest(packages), approved, 'these are not the approved packages');
  const missing = [];
  // Checks every package first, so that a conflict stops the release before any upload.
  for (const entry of packages) {
    if (await isPublished(entry, request)) continue;
    // Publishing moves `latest`. npm's own check passes if its registry request fails.
    const latest = await lookUp(entry.name, 'latest', request);
    assert(latest, `${entry.name} has never been published`);
    assert(isOlder(latest.version, entry.version), `${entry.name}: latest is not older than ${entry.version}`);
    missing.push(entry);
  }

  for (const entry of missing) {
    npm([
      'publish', entry.path, '--access=public', '--provenance', '--ignore-scripts',
      `--registry=${registry}`, `--@rcanoff:registry=${registry}`,
    ]);
    // The registry can take a few minutes to show a new version.
    for (let attempt = 0; !(await isPublished(entry, request)); attempt += 1) {
      assert(attempt < 30, `${entry.name} did not appear in the registry`);
      await wait(10_000);
    }
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { env } = process;
  const [command, directory, approved, ...extra] = process.argv.slice(2);
  checkRelease(env, JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8')), version);
  if (command === 'find' && !directory) {
    const { run, artifacts } = await findBuild(env.GITHUB_SHA, env.GH_TOKEN);
    appendFileSync(env.GITHUB_OUTPUT, `run=${run}\nartifacts=${artifacts.join(',')}\n`);
  } else if (command === 'verify' && directory && !approved) {
    appendFileSync(env.GITHUB_OUTPUT, `digest=${digest(verify(directory))}\n`);
  } else if (command === 'publish' && approved && !extra.length) {
    await publish(verify(directory), approved);
  } else {
    throw new Error('usage: release.mjs find | verify DIRECTORY | publish DIRECTORY DIGEST');
  }
}
