// Decides which products can be released from HEAD. Never tags, uploads or fetches Git history.
//   node release/plan.mjs                         show every product
//   node release/plan.mjs tag rust|swift|npm      print the tag to create
//   node release/plan.mjs check TAG               print the product that a pushed tag releases
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { changedFiles } from './changes.mjs';
import { compare, isStable } from './version.mjs';

// The last release that shared one tag, and the comparison point for a first npm release.
const joint = '0.2.1';

const products = {
  rust: {
    prefix: 'rust-v',
    manifest: 'Cargo.toml',
    version: () => cargoVersion('Cargo.toml', 'tailcat-rust'),
    async published() {
      const body = await lookUp('https://crates.io/api/v1/crates/tailcat-rust');
      assert.equal(body?.crate?.name, 'tailcat-rust', 'crates.io returned another package');
      return body.crate.max_stable_version;
    },
  },
  swift: {
    prefix: 'v',
    manifest: 'ffi/Cargo.toml',
    version: () => cargoVersion('ffi/Cargo.toml', 'tailcat-ffi'),
    // SwiftPM resolves these tags directly, so they are the registry.
    published(tagged) {
      assert(tagged, 'found no previous Swift release; fetch all tags');
      return tagged;
    },
  },
  npm: {
    prefix: 'npm-v',
    manifest: 'node/package.json',
    minimum: '0.3.0',
    version: () => JSON.parse(readFileSync('node/package.json', 'utf8')).releaseVersion,
    async published() {
      const body = await lookUp('https://registry.npmjs.org/tailcat-napi/latest', { missing: true });
      if (body === undefined) return joint;
      assert.equal(body?.name, 'tailcat-napi', 'npm returned another package');
      return body.version;
    },
  },
};

function cargoVersion(manifest, name) {
  const metadata = execFileSync(
    'cargo', ['metadata', '--locked', '--no-deps', '--format-version', '1', '--manifest-path', manifest],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
  return JSON.parse(metadata).packages.find((entry) => entry.name === name)?.version;
}

/** Fetches JSON. Returns undefined for a 404 only if `missing` allows it. */
async function lookUp(url, { missing = false } = {}) {
  const response = await fetch(url, {
    headers: { accept: 'application/json', 'user-agent': 'tailcat-release-plan (https://github.com/rcanoff/tailcat-rust)' },
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
  });
  if (missing && response.status === 404) return undefined;
  assert.equal(response.status, 200, `${url} answered with ${response.status}`);
  return response.json();
}

/** Runs a read-only Git command. Returns undefined if it answers "no" with exit code 1. */
function git(...args) {
  const { error, status, stdout, stderr } = spawnSync('git', args, { encoding: 'utf8' });
  if (error) throw error;
  assert(status === 0 || status === 1, `git ${args[0]} failed: ${stderr.trim()}`);
  return status === 0 ? stdout.trim() : undefined;
}

const commitOf = (tag) => git('rev-parse', '--verify', '--quiet', `refs/tags/${tag}^{commit}`);

/**
 * Compares HEAD with the product's own previous release. `released` is the tag
 * of the release being checked, the only one that does not count as published.
 */
async function evaluate(product, released) {
  const { prefix, manifest, minimum, version: read, published } = products[product];
  assert.equal(git('rev-parse', '--is-shallow-repository'), 'false', 'a shallow clone hides releases; fetch the full history');
  assert(git('diff', '--quiet', 'HEAD', '--', manifest) !== undefined, `commit ${manifest} first`);

  const version = read();
  assert(isStable(version), `${version} in ${manifest} is not a stable version`);
  const tag = `${prefix}${version}`;
  if (released) {
    assert.equal(released, tag, `${released} does not match version ${version} in ${manifest}`);
    assert.equal(commitOf(released), git('rev-parse', 'HEAD'), `tag ${released} is not on the checked-out commit`);
  }

  const tagged = git('for-each-ref', '--format=%(refname:strip=2)', `refs/tags/${prefix}*`)
    .split('\n')
    .filter((name) => name !== released)
    .map((name) => name.slice(prefix.length))
    .filter(isStable)
    .sort(compare)
    .at(-1);
  const previous = await published(tagged);
  assert(isStable(previous) && compare(previous, joint) >= 0, `expected a stable release from ${joint}, found ${previous}`);

  const base = `${previous === joint ? 'v' : prefix}${previous}`;
  const commit = commitOf(base);
  assert(commit, `tag ${base} is missing; fetch all tags`);
  assert(git('merge-base', '--is-ancestor', commit, 'HEAD') !== undefined, `${base} is not in the history of HEAD`);

  // A tag whose upload failed still uses up its version, but not its changes.
  const highest = tagged && compare(tagged, previous) > 0 ? tagged : previous;
  let blocker;
  if (changedFiles(product, commit).length === 0) blocker = `no changes since ${base}`;
  else if (minimum && compare(version, minimum) < 0) blocker = `changed since ${base}; needs version ${minimum} or later`;
  else if (compare(version, highest) <= 0) blocker = `changed since ${base}; needs a version above ${highest}`;
  return { tag, base, blocker };
}

async function preview(product) {
  try {
    const { tag, base, blocker } = await evaluate(product);
    return blocker ?? `changed since ${base}; ready to release as ${tag}`;
  } catch (error) {
    process.exitCode = 1;
    return `error: ${error.message}`;
  }
}

const [command, argument, ...extra] = process.argv.slice(2);
const names = Object.keys(products);
const product = command === 'tag'
  ? names.find((name) => name === argument)
  : names.find((name) => argument?.startsWith(products[name].prefix) && isStable(argument.slice(products[name].prefix.length)));

if (command === undefined) {
  const lines = await Promise.all(names.map(preview));
  names.forEach((name, index) => console.log(`${name.padEnd(5)}  ${lines[index]}`));
} else if (!['tag', 'check'].includes(command) || !product || extra.length) {
  console.error('usage: plan.mjs [tag rust|swift|npm | check TAG]');
  process.exitCode = 2;
} else {
  try {
    const { tag, blocker } = await evaluate(product, command === 'check' ? argument : undefined);
    assert(!blocker, `${product}: ${blocker}`);
    console.log(command === 'tag' ? tag : product);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
