// Runs the real release scripts against a local copy of the GitHub repository. Never signs, uploads or uses a network.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const source = fileURLToPath(new URL('..', import.meta.url));
const scratch = realpathSync(mkdtempSync(join(tmpdir(), 'tailcat-create-')));
after(() => rmSync(scratch, { recursive: true, force: true }));

const github = 'https://github.com/rcanoff/tailcat-rust.git';
const archive = 'dist/v0.4.0/CTailcat.xcframework.zip';

// Both registries still have the joint release.
const registries = join(scratch, 'registries.mjs');
writeFileSync(registries, `
globalThis.fetch = async (url) => url.includes('crates.io')
  ? Response.json({ crate: { name: 'tailcat-rust', max_stable_version: '0.2.1' } })
  : new Response('', { status: 404 });
`);

// Replaces the commands that need an account, a certificate or a Mac. Archives are tar files here.
const bin = join(scratch, 'bin');
mkdirSync(bin);
writeFileSync(join(bin, 'tool.mjs'), `#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs } from 'node:util';

const args = process.argv.slice(2);
const read = (path) => readFileSync(path, 'utf8');
const command = [basename(process.argv[1]), ...args.slice(0, 2)].join(' ');
const github = (options) => {
  assert.equal(process.env.GH_REPO, undefined);
  assert.equal(process.env.GH_HOST, 'github.com');
  const { values, positionals } = parseArgs({ args: args.slice(2), options, allowPositionals: true });
  assert.equal(values.repo, 'rcanoff/tailcat-rust');
  return { values, positionals };
};
const string = { type: 'string' };
const repo = { type: 'string', short: 'R' };

if (command === 'gh run list') {
  const { values } = github({ repo, workflow: string, branch: string, event: string, commit: string, status: string, limit: string, json: string, jq: string });
  const { workflow, branch, event, status } = values;
  assert.deepEqual({ workflow, branch, event, status }, { workflow: 'ci.yml', branch: 'main', event: 'push', status: 'success' });
  if (process.env.DURING_CI) execFileSync('bash', ['-c', process.env.DURING_CI]);
  console.log(process.env.CI === 'failed' ? '' : values.commit);
} else if (command === 'gh release create') {
  const { values, positionals: [tag, ...assets] } = github({ repo, target: string, title: string, 'notes-file': string, latest: string });
  const { target, title, latest } = values;
  const notes = read(values['notes-file']).trim();
  writeFileSync(process.env.CREATED, JSON.stringify({
    tag, target, title, latest, notes, assets: Object.fromEntries(assets.map((path) => [basename(path), read(path)])),
  }), { flag: 'wx' });
} else if (command === 'gh release download') {
  const { values, positionals: [tag] } = github({ repo, dir: string, pattern: { type: 'string', short: 'p', multiple: true } });
  for (const name of values.pattern) cpSync(join('dist', tag, name), join(values.dir, name));
} else if (command === 'swift package compute-checksum') {
  console.log(createHash('sha256').update(readFileSync(args[2])).digest('hex'));
} else if (command === 'swift package dump-package') {
  const [version, checksum] = ['version', 'checksum'].map((name) => read('Package.swift').match(new RegExp('^let ' + name + ' = "(.*)"$', 'm'))[1]);
  const url = 'https://github.com/rcanoff/tailcat-rust/releases/download/v' + version + '/CTailcat.xcframework.zip';
  console.log(JSON.stringify({ targets: [{ name: 'CTailcat', url, checksum }] }));
} else if (command === 'ditto -x -k') {
  execFileSync('tar', ['-xf', args[2], '-C', args[3]]);
} else {
  assert.equal(command, 'codesign --verify --strict');
  assert.match(args[2], /^-R=.*"ZGY97R7UU2"$/);
  assert.notEqual(process.env.SIGNATURE, 'invalid', 'invalid signature');
}
`, { mode: 0o755 });
for (const name of ['gh', 'swift', 'ditto', 'codesign']) symlinkSync('tool.mjs', join(bin, name));

// Nothing else from the caller, such as credentials or Git settings, reaches the scripts.
// The system tools come first: on macOS that is Bash 3.2.
const inherited = ['HOME', 'CARGO_HOME', 'RUSTUP_HOME', 'RUSTUP_TOOLCHAIN', 'TMPDIR'];
const env = {
  ...Object.fromEntries(inherited.filter((name) => process.env[name]).map((name) => [name, process.env[name]])),
  PATH: [bin, dirname(process.execPath), '/usr/bin', '/bin', process.env.PATH].join(delimiter),
  NODE_OPTIONS: `--import=${pathToFileURL(registries).href}`,
  GH_REPO: 'someone/else',
  GH_HOST: 'github.example.com',
  GIT_ALLOW_PROTOCOL: 'file',
  GIT_CONFIG_GLOBAL: join(scratch, 'none'),
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
};

function open(root) {
  const cwd = join(root, 'checkout');
  const created = join(root, 'created.json');
  const settings = {
    ...env,
    CREATED: created,
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: `url.${pathToFileURL(join(root, 'github')).href}.insteadOf`,
    GIT_CONFIG_VALUE_0: github,
  };
  const run = (command, args, extra) => {
    const { status, stdout, stderr } = spawnSync(command, args, { cwd, env: { ...settings, ...extra }, encoding: 'utf8' });
    return { status, stdout, stderr };
  };
  const git = (...args) => {
    const { status, stdout, stderr } = run('git', args);
    assert.equal(status, 0, stderr);
    return stdout.trim();
  };
  const write = (path, content) => {
    mkdirSync(dirname(join(cwd, path)), { recursive: true });
    writeFileSync(join(cwd, path), content);
  };
  return {
    cwd,
    git,
    write,
    run,
    release: (args, extra) => run('bash', ['release/create.sh', ...args], extra),
    created: () => (existsSync(created) ? JSON.parse(readFileSync(created, 'utf8')) : undefined),
    push() {
      git('add', '--all');
      git('commit', '--quiet', '--message', 'Change');
      git('push', '--quiet', github, 'main');
    },
  };
}

// Current main: a shared change, three versions, and a prepared Swift archive.
const template = join(scratch, 'template');
{
  mkdirSync(join(template, 'checkout'), { recursive: true });
  const { cwd, git, write, run, push } = open(template);
  const versions = (rust, swift, npm) => {
    write('Cargo.toml', `[package]\nname = "tailcat-rust"\nversion = "${rust}"\nedition = "2024"\n`);
    write('ffi/Cargo.toml', `[workspace]\n\n[package]\nname = "tailcat-ffi"\nversion = "${swift}"\nedition = "2024"\n`);
    write('node/package.json', JSON.stringify({ name: 'tailcat-napi', version: '0.0.0', releaseVersion: npm }));
  };
  git('init', '--quiet', '--bare', '--initial-branch=main', join(template, 'github'));
  git('init', '--quiet', '--initial-branch=main');
  for (const path of ['create.sh', 'plan.mjs', 'changes.mjs', 'version.mjs'].map((name) => `release/${name}`)
    .concat('apple/release.sh', 'apple/inputs.sh', 'Package.swift')) {
    if (existsSync(join(source, path))) write(path, readFileSync(join(source, path)));
  }
  // Stands in for the long Swift tests of the extracted archive.
  write('apple/test.sh', `set -eu
test -f "$1/Inputs.sha256"
eval "\${DURING_TESTS:-}"
if [[ -n \${2:-} ]]; then printf 'Swift reference' > "$2"; fi
`);
  write('.gitignore', '/dist/\n');
  write('src/lib.rs', '');
  write('ffi/src/lib.rs', '');
  versions('0.2.1', '0.2.1', '0.2.1');
  push();
  git('tag', 'v0.2.1');
  git('push', '--quiet', github, 'v0.2.1');

  write('src/lib.rs', '// Shared change\n');
  versions('0.3.0', '0.4.0', '0.5.0');
  write('CHANGELOG.md', `# Changelog

## Rust 0.3.0

- Rust notes.

## Swift 0.4.0

### Fixed

- Swift notes.

## npm 0.5.0

npm notes.

## 0.2.1

- Joint notes.
`);
  const inputs = run('bash', ['apple/inputs.sh']);
  assert.equal(inputs.status, 0, inputs.stderr);
  write('dist/v0.4.0/CTailcat.xcframework/Inputs.sha256', inputs.stdout);
  assert.equal(run('tar', ['-cf', archive, '-C', 'dist/v0.4.0', 'CTailcat.xcframework']).status, 0);
  const checksum = run('swift', ['package', 'compute-checksum', archive]).stdout.trim();
  write(`${archive}.sha256`, `${checksum}  CTailcat.xcframework.zip\n`);
  write('Package.swift', readFileSync(join(cwd, 'Package.swift'), 'utf8')
    .replace(/^let version = .*/m, 'let version = "0.4.0"')
    .replace(/^let checksum = .*/m, `let checksum = "${checksum}"`));
  push();
}

function checkout() {
  const root = mkdtempSync(join(scratch, 'case-'));
  cpSync(template, root, { recursive: true });
  return open(root);
}

for (const [product, tag, title, notes] of [
  ['rust', 'rust-v0.3.0', 'Rust 0.3.0', '- Rust notes.'],
  ['npm', 'npm-v0.5.0', 'npm 0.5.0', 'npm notes.'],
]) {
  test(`${product} creates only its own release, without files or the latest mark`, () => {
    const repo = checkout();
    const { status, stderr } = repo.release([product]);
    assert.equal(status, 0, stderr);
    assert.deepEqual(repo.created(), { tag, target: repo.git('rev-parse', 'HEAD'), title, latest: 'false', notes, assets: {} });
  });
}

test('swift releases the archive that was tested, even if another one replaces it', () => {
  const repo = checkout();
  const [zip, sum] = [archive, `${archive}.sha256`].map((path) => readFileSync(join(repo.cwd, path), 'utf8'));
  const { status, stderr } = repo.release(['swift'], { DURING_TESTS: `echo replaced > ${archive}` });
  assert.equal(status, 0, stderr);
  assert.deepEqual(repo.created(), {
    tag: 'v0.4.0',
    target: repo.git('rev-parse', 'HEAD'),
    title: 'Swift 0.4.0',
    latest: 'true',
    notes: '### Fixed\n\n- Swift notes.',
    assets: {
      'CTailcat.xcframework.zip': zip,
      'CTailcat.xcframework.zip.sha256': sum,
      'Tailcat.doccarchive.tar.gz': 'Swift reference',
    },
  });
});

test('the command takes exactly one known product', () => {
  const repo = checkout();
  for (const args of [[], [''], ['Rust'], ['all'], ['--help'], ['rust\n'], ['rust; id'], ['rust', 'swift'], ['rust', '']]) {
    const { status, stderr } = repo.release(args);
    assert.equal(status, 2, JSON.stringify(args));
    assert.match(stderr, /usage/i);
  }
  assert.equal(repo.created(), undefined);
});

const refuses = (name, product, reason, prepare, extra) =>
  test(`refuses ${name}`, () => {
    const repo = checkout();
    prepare?.(repo);
    const { status, stderr } = repo.release([product], extra);
    assert.match(stderr, reason);
    assert.equal(status, 1);
    assert.equal(repo.created(), undefined);
  });

refuses('another branch', 'rust', /clean main/, ({ git }) => git('checkout', '--quiet', '-b', 'topic'));
refuses('an uncommitted change', 'npm', /clean main/, ({ write }) => write('src/lib.rs', '// Not reviewed\n'));
refuses('an untracked file', 'rust', /clean main/, ({ git, write }) => {
  git('config', 'status.showUntrackedFiles', 'no');
  write('src/new.rs', '');
});
refuses('an unpushed commit', 'rust', /not current/, ({ git }) => git('commit', '--quiet', '--allow-empty', '--message', 'Local'));
refuses('an outdated main', 'npm', /not current/, ({ git, write, push }) => {
  write('README.md', 'Newer\n');
  push();
  git('reset', '--quiet', '--hard', 'HEAD~1');
});
refuses('a commit without successful CI', 'rust', /CI/, undefined, { CI: 'failed' });
refuses('a tag that exists only on GitHub', 'rust', /above 0\.3\.0/, ({ git }) =>
  git('push', '--quiet', github, 'HEAD:refs/tags/rust-v0.3.0'));
refuses('a local tag that differs from GitHub', 'npm', /v0\.2\.1/, ({ git }) => git('tag', '--force', 'v0.2.1', 'HEAD'));
refuses('a product without changes', 'swift', /no changes since v0\.3\.0/, ({ git }) => git('tag', 'v0.3.0'));
for (const [name, section] of [
  ['notes for another version', '## Rust 0.3.1\n\n- Notes.\n'],
  ['notes for another product', '## npm 0.3.0\n\n- Notes.\n\n## 0.3.0\n\n- Notes.\n'],
  ['empty notes', '## Rust 0.3.0\n\n### Fixed\n\n## Swift 0.4.0\n\n- Notes.\n'],
]) {
  refuses(name, 'rust', /changelog/i, ({ write, push }) => {
    write('CHANGELOG.md', `# Changelog\n\n${section}`);
    push();
  });
}

for (const missing of ['dist', `${archive}.sha256`]) {
  test(`Swift without ${missing} recovers with the files from the checkout that prepared them`, () => {
    const repo = checkout();
    rmSync(join(repo.cwd, missing), { recursive: true });
    const { status, stderr } = repo.release(['swift']);
    assert.equal(status, 1);
    // Preparing again changes the pinned checksum, so that advice must come last.
    assert.match(stderr, /copy.*\.zip\b.*\.sha256.*dist\/v0\.4\.0\/[^]*prepare/i);
    assert.equal(repo.created(), undefined);

    cpSync(join(template, 'checkout/dist'), join(repo.cwd, 'dist'), { recursive: true });
    const retry = repo.release(['swift']);
    assert.equal(retry.status, 0, retry.stderr);
    assert.equal(repo.created().tag, 'v0.4.0');
  });
}
refuses('an archive that the manifest does not pin', 'swift', /pin/, ({ write }) => write(archive, 'other'));
refuses('an archive with another signature', 'swift', /invalid signature/, undefined, { SIGNATURE: 'invalid' });
refuses('an archive built from other sources', 'swift', /apple-prepare/, ({ write, push }) => {
  write('ffi/src/lib.rs', '// Changed after signing\n');
  push();
});
refuses('Swift when its tests fail', 'swift', /tests failed/, undefined, { DURING_TESTS: 'echo tests failed >&2; exit 1' });
refuses('Swift without a DocC archive', 'swift', /DocC/, undefined, { DURING_TESTS: 'exit 0' });
refuses('a file changed during the Swift tests', 'swift', /clean main/, undefined, { DURING_TESTS: 'echo >> Package.swift' });
const commit = 'git commit --quiet --allow-empty --message Later';
refuses('notes changed during the CI lookup', 'rust', /clean main/, undefined, {
  DURING_CI: 'sed s/Rust.notes/Unreviewed/ CHANGELOG.md > dist/new; cp dist/new CHANGELOG.md',
});
refuses('a commit made during the CI lookup', 'npm', /changed during/, undefined, {
  DURING_CI: `${commit}; git push --quiet ${github} main`,
});
refuses('a commit made during the Swift tests', 'swift', /changed during/, undefined, {
  DURING_TESTS: `${commit}; git push --quiet ${github} main`,
});
refuses('a newer main after the Swift tests', 'swift', /not current/, undefined, {
  DURING_TESTS: `${commit}; git push --quiet ${github} main; git reset --quiet --hard HEAD~1`,
});
refuses('a tag created during the Swift tests', 'swift', /no changes since v0\.4\.0/, undefined, {
  DURING_TESTS: `git push --quiet ${github} HEAD:refs/tags/v0.4.0`,
});

test('the Apple script checks a public Swift release and cannot create one', () => {
  const repo = checkout();
  const apple = (command, tag) =>
    repo.run('bash', ['apple/release.sh', command], { GH_REPO: undefined, GH_HOST: 'github.com', GITHUB_REF_NAME: tag });
  const verified = apple('verify', 'v0.4.0');
  assert.equal(verified.status, 0, verified.stderr);
  // The crate's version does not name a Swift release.
  for (const tag of ['v0.3.0', 'rust-v0.4.0']) assert.match(apple('verify', tag).stderr, /differ/);
  assert.equal(apple('publish').status, 2);
  assert.equal(repo.created(), undefined);
});
