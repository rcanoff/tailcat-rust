import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkEnvironment, prepareVersion, signedArtifact } from './swift.mjs';

const environment = {
  name: 'swift-signing',
  can_admins_bypass: false,
  deployment_branch_policy: { custom_branch_policies: true, protected_branches: false },
  protection_rules: [{ type: 'required_reviewers', reviewers: [{ type: 'User', reviewer: { login: 'rcanoff' } }] }],
};
const main = { total_count: 1, branch_policies: [{ type: 'branch', name: 'main' }] };

test('only the owner can approve signing and only main can deploy', () => {
  checkEnvironment(environment, main);
  for (const change of [{ protection_rules: [] }, { can_admins_bypass: true }, { deployment_branch_policy: null },
    { protection_rules: [{ type: 'required_reviewers', reviewers: [{ type: 'User', reviewer: { login: 'other' } }] }] }]) {
    assert.throws(() => checkEnvironment({ ...environment, ...change }, main));
  }
  for (const change of [{ total_count: 2 }, { branch_policies: [{ type: 'tag', name: 'main' }] },
    { branch_policies: [{ type: 'branch', name: '*' }] }]) {
    assert.throws(() => checkEnvironment(environment, { ...main, ...change }));
  }
});

test('either release reviewer can approve publication, but not access signing keys', () => {
  const owner = environment.protection_rules[0].reviewers[0];
  const felipe = { type: 'User', reviewer: { login: 'felipefdl' } };
  const publish = (...reviewers) => ({
    ...environment, name: 'swift-publish', protection_rules: [{ type: 'required_reviewers', reviewers }],
  });
  checkEnvironment(publish(owner, felipe), main);
  checkEnvironment(publish(felipe, owner), main);
  assert.throws(() => checkEnvironment({ ...publish(owner, felipe), name: 'swift-signing' }, main));
  for (const reviewers of [[owner], [felipe], [owner, { ...felipe, type: 'Team' }],
    [owner, felipe, { type: 'User', reviewer: { login: 'other' } }]]) {
    assert.throws(() => checkEnvironment(publish(...reviewers), main));
  }
});

test('only a successful main preparation can supply the selected version and attempt', () => {
  const run = { path: '.github/workflows/swift.yml', event: 'workflow_dispatch', head_branch: 'main',
    head_repository: { full_name: 'rcanoff/tailcat-rust' }, conclusion: 'success', run_attempt: 2 };
  const artifact = { id: 41, name: 'swift-v1.2.3-2', expired: false };
  assert.equal(signedArtifact(run, [artifact], 'v1.2.3'), 41);
  for (const change of [{ path: '.github/workflows/ci.yml' }, { event: 'pull_request' }, { head_branch: 'topic' },
    { head_repository: { full_name: 'fork/tailcat-rust' } }, { conclusion: 'failure' }, { run_attempt: 3 }]) {
    assert.throws(() => signedArtifact({ ...run, ...change }, [artifact], 'v1.2.3'));
  }
  for (const files of [[], [artifact, artifact], [{ ...artifact, expired: true }], [{ ...artifact, name: 'swift-v1.2.4-2' }]]) {
    assert.throws(() => signedArtifact(run, files, 'v1.2.3'));
  }
});

test('prepare updates only the Swift version, lock entry, installation example and notes', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'swift-release-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const read = path => readFileSync(join(root, path), 'utf8');
  const write = (path, text) => writeFileSync(join(root, path), text);
  for (const dir of ['ffi', 'docs']) mkdirSync(join(root, dir));
  write('ffi/Cargo.toml', '[package]\nname = "tailcat-ffi"\nversion = "1.2.3"\n');
  write('ffi/Cargo.lock', 'name = "other"\nversion = "1.2.3"\nname = "tailcat-ffi"\nversion = "1.2.3"\n');
  write('docs/ios.md', '.package(url: "https://github.com/rcanoff/tailcat-rust.git", exact: "1.2.3")\n');
  write('CHANGELOG.md', '# Changelog\n\n## Rust 1.2.3\n\n- Existing.\n');
  for (const [v, notes] of [['1.2', 'Bad'], ['1.2.4', '  '], ['1.2.4', 'Bad\n## npm 3.2.1']]) {
    assert.throws(() => prepareVersion(root, v, notes));
  }
  prepareVersion(root, '1.2.4', 'Fix $& in a path.');
  assert.match(read('ffi/Cargo.toml'), /version = "1\.2\.4"/);
  assert.equal(read('ffi/Cargo.lock'), 'name = "other"\nversion = "1.2.3"\nname = "tailcat-ffi"\nversion = "1.2.4"\n');
  assert.match(read('docs/ios.md'), /exact: "1\.2\.4"/);
  assert.equal(read('CHANGELOG.md'), '# Changelog\n\n## Swift 1.2.4\n\n- Fix $& in a path.\n\n## Rust 1.2.3\n\n- Existing.\n');
});

test('reject other repositories, non-main refs and malformed tags before touching a keychain', () => {
  const script = fileURLToPath(new URL('../apple/hosted-sign.sh', import.meta.url));
  for (const [repo, ref, tag] of [
    ['fork/tailcat-rust', 'refs/heads/main', 'v1.2.3'],
    ['rcanoff/tailcat-rust', 'refs/heads/topic', 'v1.2.3'],
    ['rcanoff/tailcat-rust', 'refs/tags/main', 'v1.2.3'],
    ['rcanoff/tailcat-rust', 'refs/heads/main', 'v1.2.3-rc'],
  ]) {
    const result = spawnSync('/bin/bash', [script, tag], {
      env: { GITHUB_REF: ref, GITHUB_REPOSITORY: repo }, encoding: 'utf8',
    });
    assert.equal(result.status, 2, result.stderr);
  }
});
