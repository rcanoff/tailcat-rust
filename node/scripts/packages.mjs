// Defines the npm packages. Packing, tests and verification share it, so it
// must not need Cargo or installed dependencies.
import { existsSync, readFileSync } from 'node:fs';
import { isStable } from '../../release/version.mjs';

/** Git may check text out with CRLF on Windows. Packages always contain LF. */
const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8').replaceAll('\r\n', '\n');

const source = JSON.parse(read('../package.json'));
const targets = {
  'darwin-arm64': { os: ['darwin'], cpu: ['arm64'] },
  'darwin-x64': { os: ['darwin'], cpu: ['x64'] },
  'linux-arm64-gnu': { os: ['linux'], cpu: ['arm64'], libc: ['glibc'] },
  'linux-x64-gnu': { os: ['linux'], cpu: ['x64'], libc: ['glibc'] },
  'win32-x64-msvc': { os: ['win32'], cpu: ['x64'] },
};

/** The root package. */
export const name = source.name;
/** The version of every npm package, independent of the crate's. Source builds keep `source.version`, which no release may use. */
export const version = source.releaseVersion;
if (!isStable(version) || version === source.version) {
  throw new Error(`node/package.json: releaseVersion ${version} is not a stable release version`);
}
export const platforms = Object.keys(targets);
const supportedLibc =
  process.platform !== 'linux' || process.report.getReport().header.glibcVersionRuntime !== undefined;
/** This host's platform, or undefined if it is not supported, such as Linux without glibc. */
export const platform = platforms.find(
  (suffix) => supportedLibc && targets[suffix].os[0] === process.platform && targets[suffix].cpu[0] === process.arch,
);
export const binaryName = (suffix) => `@rcanoff/${name}-${suffix}`;
/** The file name that `npm pack` gives a package. */
export const archive = (packageName) => `${packageName.replace('@', '').replace('/', '-')}-${version}.tgz`;

function manifest(packageName) {
  const { description, keywords, license, repository, engines, type, exports } = source;
  const common = { name: packageName, version, license, repository, engines };
  if (packageName === name) {
    const optionalDependencies = Object.fromEntries(platforms.map((suffix) => [binaryName(suffix), version]));
    return {
      ...common, description, homepage: source.homepage, keywords, type,
      types: exports['.'].types, exports, optionalDependencies,
    };
  }
  const suffix = platforms.find((candidate) => binaryName(candidate) === packageName);
  return { ...common, description: `Native add-on of ${name} for ${suffix}`, ...targets[suffix] };
}

/** The exact files of a package: the contents of each `texts` path, and the paths that a build creates. */
export function contents(packageName) {
  const details = manifest(packageName);
  const readme = new URL('../README.md', import.meta.url);
  return {
    texts: {
      'package.json': `${JSON.stringify(details, null, 2)}\n`,
      'README.md':
        packageName === name && existsSync(readme)
          ? read(readme)
          : `# ${packageName}\n\n${details.description}.\n`,
      LICENSE: read('../../LICENSE'),
      'THIRD_PARTY_NOTICES.md': read('../../THIRD_PARTY_NOTICES.md'),
      'DEPENDENCY_LICENSES.txt': read('../../DEPENDENCY_LICENSES.txt'),
      'BINDING_LICENSES.txt': read('../BINDING_LICENSES.txt'),
    },
    built: packageName === name ? ['dist/index.js', 'dist/index.d.ts'] : ['tailcat_node.node'],
  };
}
