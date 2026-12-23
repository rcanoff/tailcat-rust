// Finds the committed changes to what each product ships.
import { execFileSync } from 'node:child_process';

const shared =
  /^(src\/|\.cargo\/|(build\.rs|Cargo\.toml|rust-toolchain\.toml|LICENSE|THIRD_PARTY_NOTICES\.md|DEPENDENCY_LICENSES\.txt)$)/;
const own = new Map([
  // The bindings resolve the same crate with their own workspace lockfiles.
  ['rust', /^(Cargo\.lock$|examples\/)/],
  ['swift', /^(apple\/Sources\/|ffi\/|(apple\/(build|inputs)\.sh|Package\.swift)$)/],
  ['npm', /^node\//],
]);
// Anything else under ffi/ and node/ counts, so a new input cannot be missed.
const unshipped =
  /(^|\/)((tests?|benches)\/|(AGENTS\.md|\.gitignore)$)|^node\/scripts\/(interop\.mjs|licenses\.sh|release\.mjs|verify\.mjs)$/;

// These remove only the versions that a release writes. Any other edit still counts.
const manifest = (text) => text.replace(/^(\[package\]\n(?:(?!\[).*\n)*?version = ")[^"\n]*/m, '$1');
// A package from a registry has a source line. The packages in this repository do not.
const lock = (text) => text.replace(/^(name = "tailcat-(?:rust|ffi|node)"\nversion = ")[^"\n]*(?="\n(?!source = ))/gm, '$1');
const swift = (text) => text.replace(/^(let (?:version|checksum) = ")[^"\n]*(?="$)/gm, '$1');
const npm = (text) => JSON.stringify({ ...JSON.parse(text), releaseVersion: undefined });
const withoutVersions = new Map([
  ['Cargo.toml', manifest],
  ['ffi/Cargo.toml', manifest],
  ['node/Cargo.toml', manifest],
  ['Cargo.lock', lock],
  ['ffi/Cargo.lock', lock],
  ['node/Cargo.lock', lock],
  ['Package.swift', swift],
  ['node/package.json', npm],
]);

const git = (...args) =>
  execFileSync('git', args, { encoding: 'utf8', maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'pipe'] });
const resolve = (revision) => git('rev-parse', '--verify', '--end-of-options', `${revision}^{commit}`).trim();

/** The files `product` ships or is built from that differ between the commit `base` and HEAD. */
export function changedFiles(product, base) {
  const inputs = own.get(product);
  if (!inputs) throw new Error(`unknown product: ${product}`);
  const [from, to] = [resolve(base), resolve('HEAD')];
  // Pairs of a status and an exact path. Unlike `git diff`, this ignores the user's diff settings.
  const fields = git('diff-tree', '-r', '-z', '--no-renames', '--name-status', from, to).split('\0');
  const files = [];
  for (let index = 0; index + 1 < fields.length; index += 2) {
    const [status, path] = [fields[index], fields[index + 1]];
    if (unshipped.test(path) || !(shared.test(path) || inputs.test(path))) continue;
    const normalize = status === 'M' && withoutVersions.get(path);
    if (normalize) {
      const [before, after] = [from, to].map((commit) => normalize(git('cat-file', 'blob', `${commit}:${path}`)));
      if (before === after) continue;
    }
    files.push(path);
  }
  return files;
}
