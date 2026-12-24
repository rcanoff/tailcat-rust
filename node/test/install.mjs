// Installs the packages in artifacts/ into consumers outside this checkout and
// checks what those consumers load. Run `npm run pack:ci` first, then
// `npm run test:install`. TAILCAT_TEST_GO=1 also runs the installed package
// against Go peers, and the example from its README over a private relay. Both
// package managers can only reach a loopback registry.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import {
  copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { archive, binaryName, name, platform, platforms, version } from '../scripts/packages.mjs';

const windows = process.platform === 'win32';
const checkout = realpathSync.native(fileURLToPath(new URL('../..', import.meta.url)));
const source = join(checkout, 'node');
const npmCli = process.env.npm_execpath;
const withGo = process.env.TAILCAT_TEST_GO;
assert(platform, 'this platform is not supported');
assert(npmCli && basename(npmCli) === 'npm-cli.js', 'start this test with `npm run test:install`');
assert(!withGo || withGo === '1', 'TAILCAT_TEST_GO must be 1, empty or unset');

const native = binaryName(platform);
const otherPlatform = platforms.find((suffix) => suffix !== platform);
const addon = 'tailcat_node.node';
/** The version of a source build, which no packed root may accept. */
const staleVersion = '0.0.0';
const notices = {
  LICENSE: 'LICENSE',
  'THIRD_PARTY_NOTICES.md': 'THIRD_PARTY_NOTICES.md',
  'DEPENDENCY_LICENSES.txt': 'DEPENDENCY_LICENSES.txt',
  'BINDING_LICENSES.txt': 'node/BINDING_LICENSES.txt',
};
const runtimes = {
  Node: { file: process.execPath, args: [] },
  // Bun otherwise downloads a missing package while it runs a script.
  Bun: { file: 'bun', args: ['--no-install'] },
};

// Only this user can open the directory that mkdtemp creates.
const outside = realpathSync.native(mkdtempSync(join(tmpdir(), 'tailcat-install-')));
const running = new Set();
process.on('exit', () => {
  for (const child of running) stop(child);
  // Windows keeps a library locked for a moment after its process ends.
  rmSync(outside, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(1));

/** Ends a child and everything that it started. */
function stop({ pid }) {
  if (pid === undefined) return;
  if (windows) {
    spawnSync('taskkill', ['/pid', String(pid), '/t', '/f'], { stdio: 'ignore', timeout: 10_000 });
    return;
  }
  try {
    process.kill(-pid, 'SIGKILL');
  } catch (error) {
    if (error.code !== 'ESRCH') throw error;
  }
}

/** Runs a command in its own process group. Fails if it cannot start or misses its deadline. */
async function run(file, args, { cwd, env, seconds = 60 }) {
  const child = spawn(file, args, { cwd, env, detached: !windows, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  running.add(child);
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8').on('data', (text) => (stdout += text));
  child.stderr.setEncoding('utf8').on('data', (text) => (stderr += text));
  let late = false;
  const deadline = setTimeout(() => {
    late = true;
    stop(child);
    // A process that survives must not hold these open.
    child.stdout.destroy();
    child.stderr.destroy();
  }, seconds * 1_000);
  try {
    const [status, signal] = await once(child, 'close');
    const output = `${stdout}${stderr}`.slice(-16_384);
    assert(!late, `${basename(file)} did not finish within ${seconds} seconds\n${output}`);
    return { status, ended: signal ?? `status ${status}`, stdout, output };
  } finally {
    clearTimeout(deadline);
    running.delete(child);
  }
}

async function succeed(label, file, args, options) {
  const result = await run(file, args, options);
  assert(result.status === 0, `${label} failed with ${result.ended}\n${result.output}`);
  return result.stdout;
}

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));

function isInside(directory, file) {
  const path = relative(directory, file);
  return path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path);
}

/** Every path in a package that is not a directory, so that a link also counts. */
function listFiles(directory) {
  return readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter((entry) => !entry.isDirectory())
    .map((entry) => relative(directory, join(entry.parentPath, entry.name)).replaceAll(sep, '/'))
    .sort();
}

/** Unpacks one archive with the platform's tar, as the reference for each installed copy. */
async function unpack(packageName) {
  const packed = join(source, 'artifacts', archive(packageName));
  assert(existsSync(packed), `${archive(packageName)} is missing; run \`npm run pack:ci\` first`);
  const cwd = join(outside, `packed-${archive(packageName)}`);
  mkdirSync(cwd);
  copyFileSync(packed, join(cwd, 'package.tgz'));
  // A relative name, because GNU tar takes the colon in a Windows path for a remote host.
  await succeed(`unpacking ${archive(packageName)}`, 'tar', ['-xzf', 'package.tgz'], { cwd, env: process.env });
  const directory = join(cwd, 'package');
  return { directory, manifest: readJson(join(directory, 'package.json')), bytes: readFileSync(packed) };
}

/** The install restrictions that belong to a platform suffix. */
function restrictions(suffix) {
  const [os, cpu, abi] = suffix.split('-');
  return { os: [os], cpu: [cpu], libc: abi === 'gnu' ? ['glibc'] : undefined };
}

function checkPackage(packageName, { directory, manifest }) {
  assert.equal(manifest.name, packageName);
  assert.equal(manifest.version, version, `${packageName}: wrong version`);
  assert(!manifest.private, `${packageName}: is private`);
  assert.equal(manifest.scripts, undefined, `${packageName}: has scripts`);
  assert.equal(manifest.dependencies, undefined, `${packageName}: has other dependencies`);
  const text = (file) => readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
  for (const [file, original] of Object.entries(notices)) {
    assert(text(join(directory, file)) === text(join(checkout, original)), `${packageName}: ${file} is not current`);
  }
  const files = listFiles(directory);
  const built = packageName === name ? ['dist/index.d.ts', 'dist/index.js'] : [addon];
  assert.deepEqual(files, ['README.md', 'package.json', ...Object.keys(notices), ...built].sort(), `${packageName}: wrong files`);
}

/** Serves packages on loopback. Requests for anything else are recorded, including attempts to leave it. */
async function startRegistry(packages) {
  const offered = new Map(packages.map((entry) => [entry.manifest.name, entry]));
  const archives = new Map(packages.filter(({ bytes }) => bytes).map((entry) => [archive(entry.manifest.name), entry]));
  const names = [name, ...platforms.map((suffix) => binaryName(suffix))];
  const downloads = new Set();
  const unexpected = [];
  const server = createServer((request, response) => {
    const path = decodeURIComponent(request.url.slice(1));
    const requested = archives.get(path.replace(/^archives\//, ''));
    if (request.method === 'GET' && path.startsWith('archives/') && requested) {
      downloads.add(requested.manifest.name);
      response.end(requested.bytes);
      return;
    }
    const entry = offered.get(path);
    if (request.method !== 'GET' || !entry) {
      if (request.method !== 'GET' || !names.includes(path)) unexpected.push(`${request.method} ${path}`);
      response.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"not found"}');
      return;
    }
    const { manifest, bytes = '' } = entry;
    const dist = {
      tarball: `${url}archives/${archive(manifest.name)}`,
      integrity: `sha512-${createHash('sha512').update(bytes).digest('base64')}`,
    };
    response.setHeader('content-type', 'application/json');
    response.end(JSON.stringify({
      name: manifest.name,
      'dist-tags': { latest: manifest.version },
      versions: { [manifest.version]: { ...manifest, dist } },
    }));
  });
  // Consumers use this server as their HTTPS proxy, so a public registry request arrives here.
  server.on('connect', (request, socket) => {
    unexpected.push(`CONNECT ${request.url}`);
    socket.on('error', () => {});
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = `http://127.0.0.1:${server.address().port}/`;
  const close = async () => {
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
  };
  return { url, downloads, unexpected, close };
}

/** Creates an empty consumer that shares no cache, configuration or credentials with this user. */
function createConsumer(label, proxy) {
  const base = join(outside, label.replaceAll(/\W+/g, '-'));
  const [project, home, temporary] = ['project', 'home', 'tmp'].map((directory) => join(base, directory));
  // With no node_modules at all, Bun may install packages on its own.
  for (const directory of [join(project, 'node_modules'), home, temporary]) mkdirSync(directory, { recursive: true });
  writeFileSync(
    join(project, 'package.json'),
    JSON.stringify({ name: 'consumer', version: '1.0.0', private: true, dependencies: { [name]: version } }),
  );
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    USERPROFILE: home,
    APPDATA: home,
    LOCALAPPDATA: home,
    XDG_CONFIG_HOME: home,
    XDG_CACHE_HOME: home,
    TMPDIR: temporary,
    TEMP: temporary,
    TMP: temporary,
    HTTPS_PROXY: proxy,
    NO_PROXY: '127.0.0.1',
    DO_NOT_TRACK: '1',
    npm_config_cache: join(home, 'npm-cache'),
    npm_config_prefix: home,
    npm_config_userconfig: join(home, 'user.npmrc'),
    npm_config_globalconfig: join(home, 'global.npmrc'),
    npm_config_update_notifier: 'false',
    BUN_INSTALL: home,
    BUN_INSTALL_CACHE_DIR: join(home, 'bun-cache'),
  };
  for (const key of ['SystemRoot', 'SystemDrive', 'windir', 'ComSpec', 'PATHEXT']) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return { project, env };
}

const managers = {
  npm: (url) => [
    process.execPath,
    [npmCli, 'install', '--ignore-scripts', '--no-audit', '--no-fund', '--fetch-retries=0', `--registry=${url}`],
  ],
  Bun: (url) => ['bun', ['install', '--ignore-scripts', '--linker=hoisted', '--no-progress', `--registry=${url}`]],
};

/** Installs into a new consumer from a registry that offers exactly these packages. */
async function install(manager, label, packages) {
  const registry = await startRegistry(packages);
  try {
    const consumer = createConsumer(`${manager} ${label}`, registry.url);
    const [file, args] = managers[manager](registry.url);
    const result = await run(file, args, { cwd: consumer.project, env: consumer.env });
    assert.deepEqual(registry.unexpected, [], `${manager}, ${label}: unexpected requests`);
    return { ...consumer, ...result, downloads: registry.downloads };
  } finally {
    await registry.close();
  }
}

const loadScript = `import { createRequire } from 'node:module';
const [name, form] = process.argv.slice(2);
const load = form === 'import' ? (specifier) => import(specifier) : createRequire(import.meta.url);
let result = { loaded: true };
try {
  await load(name);
} catch ({ code, message }) {
  result = { loaded: false, code, message };
}
console.log(JSON.stringify(result));
`;

/** Checks that each runtime refuses to import and to require the package, for the right reason. */
async function refusesToLoad(label, { project, env }, isExpected) {
  writeFileSync(join(project, 'load.mjs'), loadScript);
  await Promise.all(Object.entries(runtimes).flatMap(([runtime, { file, args }]) =>
    ['import', 'require'].map(async (form) => {
      const attempt = `${label}: ${runtime} ${form}`;
      const output = await succeed(attempt, file, [...args, 'load.mjs', name, form], { cwd: project, env });
      const { loaded, code, message } = JSON.parse(output);
      assert(!loaded, `${attempt} loaded the package`);
      assert(isExpected(code, message), `${attempt} failed for another reason: ${code} ${message}`);
    })));
}

const isNotInstalled = (code) => /MODULE_NOT_FOUND$/.test(code);
const isNativeFailure = (code, message) =>
  code === 'ERR_TAILCAT_NATIVE_PACKAGE' && message.includes(`${native}@${version}`);

const requireScript = `const assert = require('node:assert/strict');
const { Identity } = require(process.argv[2]);
const identity = Identity.generate();
const restored = Identity.fromSecret(identity.exportSecret());
assert(restored.publicKey.equals(identity.publicKey), 'the identity was not restored');
console.log(JSON.stringify(Object.keys(require.cache).filter((file) => file.endsWith('.node'))));
`;

/** Compares an installed package with its archive, then uses it through ESM and CommonJS. */
async function checkInstalled(manager, { project, env, status, ended, output, downloads }, packages) {
  assert(status === 0, `${manager} install failed with ${ended}\n${output}`);
  assert.deepEqual([...downloads].sort(), Object.keys(packages).sort(), `${manager}: wrong downloads`);
  for (const [packageName, { directory }] of Object.entries(packages)) {
    const installed = join(project, 'node_modules', packageName);
    assert.deepEqual(listFiles(installed), listFiles(directory), `${manager}: ${packageName} has other files`);
    for (const file of listFiles(directory)) {
      const same = readFileSync(join(installed, file)).equals(readFileSync(join(directory, file)));
      assert(same, `${manager}: ${packageName}/${file} differs from its archive`);
    }
  }
  const scope = dirname(native);
  assert.deepEqual(readdirSync(join(project, 'node_modules', scope)), [basename(native)], `${manager}: other add-ons`);

  // Keeps the relative path to its fixtures.
  const [test, fixtures] = ['node/test/identity.mjs', 'interop/fixtures/addresses.json'];
  for (const file of [test, fixtures]) {
    mkdirSync(dirname(join(project, file)), { recursive: true });
    copyFileSync(join(checkout, file), join(project, file));
  }
  writeFileSync(join(project, 'require.cjs'), requireScript);
  const expected = realpathSync.native(join(project, 'node_modules', native, addon));
  for (const [runtime, { file, args }] of Object.entries(runtimes)) {
    const label = `${manager} install on ${runtime}`;
    const passed = await succeed(`${label}: ESM`, file, [...args, test], { cwd: project, env });
    const loaded = await succeed(`${label}: CommonJS`, file, [...args, 'require.cjs', name], { cwd: project, env });
    assert.deepEqual(JSON.parse(loaded).map((path) => realpathSync.native(path)), [expected], `${label}: wrong add-on`);
    console.log(`${label}: ${passed.trim()}`);
  }
}

/** Returns the TypeScript example from the README of the installed package. */
function readExample(project) {
  const readme = readFileSync(join(project, 'node_modules', name, 'README.md'), 'utf8');
  const examples = [...readme.matchAll(/^```ts\n(.*?)^```$/gms)];
  assert(examples.length === 1, `the installed README has ${examples.length} TypeScript examples instead of one`);
  return examples[0][1];
}

/** Compiles strict consumers against the installed declarations only: one as ESM and as CommonJS, and the README's example. */
async function checkTypes({ project, env }) {
  // Development tools come from this checkout's lockfile. The registry offers only our packages.
  const tools = join(source, 'node_modules');
  for (const dependency of ['@types/node', 'undici-types']) {
    cpSync(join(tools, dependency), join(project, 'node_modules', dependency), { recursive: true });
  }
  const types = ['types.mts', 'types.cts'];
  for (const file of types) copyFileSync(join(source, 'test/types.ts'), join(project, file));
  writeFileSync(join(project, 'readme.mts'), readExample(project));
  const files = [...types, 'readme.mts'];
  const listed = await succeed(
    'compiling a TypeScript consumer',
    process.execPath,
    [
      join(tools, 'typescript/bin/tsc'),
      '--ignoreConfig', '--strict', '--module', 'nodenext', '--listFiles', ...files,
    ],
    { cwd: project, env },
  );
  const inputs = listed.trim().split(/\r?\n/).map((file) => resolve(project, file));
  const required = [...files, `node_modules/${name}/dist/index.d.ts`].map((file) => resolve(project, file));
  const isCompiler = (file) => ['typescript', '@typescript'].some((tool) => isInside(join(tools, tool), file));
  for (const file of required) assert(inputs.includes(file), `the compiler did not read ${relative(project, file)}`);
  const foreign = inputs.filter((file) => !isInside(project, file) && !isCompiler(file));
  assert.deepEqual(foreign, [], 'the compiler read files outside the consumer');
  console.log('strict TypeScript: passed as ESM and CommonJS, and for the README example');
}

/**
 * Runs the four mixed cases in interop/go, and the example that `checkTypes`
 * compiled. The scripts run in the consumer, so they can only import the installed package.
 */
async function checkGo({ project }) {
  for (const script of ['peer.mjs', 'example.mjs']) copyFileSync(join(source, 'test', script), join(project, script));
  // Go needs this user's own build cache. The settings that npm adds do not apply.
  const inherited = Object.entries(process.env).filter(([key]) => !/^(npm_|node_|bun_|path$)/i.test(key));
  const env = {
    ...Object.fromEntries(inherited),
    PATH: [dirname(process.execPath), process.env.PATH].join(delimiter),
    TAILCAT_JS_SCRIPTS: project,
  };
  const output = await succeed(
    'the installed package with Go',
    'go',
    ['test', '-tags', 'node', '-count=1', '-timeout', '5m', '-v', '-run', '^(TestNodeInterop|TestInstalledExample)$', '.'],
    { cwd: join(checkout, 'interop/go'), env, seconds: 600 },
  );
  // Go also succeeds when a filter or build tag matches nothing, so require each result.
  const lines = output.split('\n').map((line) => line.trimStart());
  const cases = ['NodeToGo', 'GoToNode', 'BunToGo', 'GoToBun'].map((test) => `TestNodeInterop/${test}`);
  for (const test of [...cases, 'TestInstalledExample/Node', 'TestInstalledExample/Bun']) {
    const result = `--- PASS: ${test} (`;
    assert(lines.some((line) => line.startsWith(result)), `no result for the installed ${test}\n${output}`);
    console.log(`installed package: ${test} passed`);
  }
}

/** Damage to an installed copy. No other add-on may take its place. */
const damage = {
  'missing add-on': (_root, binary) => rmSync(join(binary, addon)),
  'malformed add-on': (_root, binary) => writeFileSync(join(binary, addon), 'not a library'),
  'stale package': (_root, binary) => setVersion(binary, staleVersion),
  // Node continues in parent directories when a nested package lacks a file.
  'incomplete package below a complete one': (root, binary) => {
    const nested = join(root, 'node_modules', native);
    cpSync(binary, nested, { recursive: true });
    rmSync(join(nested, addon));
  },
  'package for another platform': (_root, binary) => renameSync(binary, join(dirname(binary), basename(binaryName(otherPlatform)))),
  // These are the places where the add-on of a source build is or was.
  'source build': (root, binary) => {
    for (const directory of [root, join(root, 'dist')]) copyFileSync(join(binary, addon), join(directory, addon));
    const built = join(root, 'dist/node_modules', native);
    mkdirSync(dirname(built), { recursive: true });
    renameSync(binary, built);
    setVersion(built, staleVersion);
  },
};

function setVersion(directory, changed) {
  const file = join(directory, 'package.json');
  writeFileSync(file, JSON.stringify({ ...readJson(file), version: changed }));
}

const packages = { [name]: await unpack(name), [native]: await unpack(native) };
const { [name]: root, [native]: binary } = packages;
for (const [packageName, contents] of Object.entries(packages)) checkPackage(packageName, contents);
assert(root.manifest.keywords?.includes('tailcat'), 'the main package is missing its Tailcat search keyword');
assert.equal(binary.manifest.keywords, undefined, 'the add-on should not advertise the main package’s keywords');
assert.equal(root.manifest.types, './dist/index.d.ts', 'npm must point to the bundled declarations');
assert.equal(root.manifest.exports['.'].types, root.manifest.types);
assert.equal(binary.manifest.types, undefined, 'the native add-on does not ship declarations');
assert.deepEqual(
  root.manifest.optionalDependencies,
  Object.fromEntries(platforms.map((suffix) => [binaryName(suffix), version])),
  'the root package does not name each exact add-on version',
);
const { os, cpu, libc } = binary.manifest;
assert.deepEqual({ os, cpu, libc }, restrictions(platform), 'the add-on package has the wrong restrictions');

// A package found from here would hide a failed install.
assert(!isInside(checkout, outside), 'the temporary directory is inside this checkout');
await refusesToLoad('before installing', createConsumer('empty', 'http://127.0.0.1:9/'), isNotInstalled);

// A manager must skip these from their restrictions alone. They have no archive.
const others = platforms
  .filter((suffix) => suffix !== platform)
  .map((suffix) => ({ manifest: { name: binaryName(suffix), version, ...restrictions(suffix) } }));

const consumers = {};
for (const manager of Object.keys(managers)) {
  consumers[manager] = await install(manager, 'install', [root, binary, ...others]);
  await checkInstalled(manager, consumers[manager], packages);
}
await checkTypes(consumers.npm);
if (withGo) await checkGo(consumers.npm);

for (const [label, apply] of Object.entries(damage)) {
  const project = join(outside, 'damaged');
  rmSync(project, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  const [installedRoot, installedNative] = [name, native].map((packageName) => {
    const copy = join(project, 'node_modules', packageName);
    cpSync(join(consumers.npm.project, 'node_modules', packageName), copy, { recursive: true });
    return copy;
  });
  apply(installedRoot, installedNative);
  await refusesToLoad(label, { project, env: consumers.npm.env }, isNativeFailure);
  console.log(`${label}: refused`);
}

// The add-on is an optional dependency, so a manager may skip a bad one or stop.
// In both cases nothing may load.
const badNatives = {
  'no add-on in the registry': [],
  'add-on for another platform': [{ ...binary, manifest: { ...binary.manifest, ...restrictions(otherPlatform) } }],
  'stale add-on': [{ ...binary, manifest: { ...binary.manifest, version: staleVersion } }],
};
for (const manager of Object.keys(managers)) {
  for (const [label, offered] of Object.entries(badNatives)) {
    const consumer = await install(manager, label, [root, ...offered, ...others]);
    const installed = existsSync(join(consumer.project, 'node_modules', name));
    assert(installed || consumer.status !== 0, `${manager}, ${label}: reported success without the root package`);
    await refusesToLoad(`${manager}, ${label}`, consumer, installed ? isNativeFailure : isNotInstalled);
    console.log(`${manager}, ${label}: ${consumer.status === 0 ? 'skipped by the install, ' : 'install failed, '}refused`);
  }
}
console.log(`installed packages: passed for ${platform} ${version}`);
