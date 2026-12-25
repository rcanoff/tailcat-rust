// Validation shared by the two manual stages of swift.yml. No signing material here.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isStable } from './version.mjs';

const repo = 'rcanoff/tailcat-rust';
const api = path => JSON.parse(execFileSync('gh', ['api', `repos/${repo}/${path}`], { encoding: 'utf8' }));

// Referencing an absent environment in a job would create it without any protections.
export function checkEnvironment(env, policies) {
  assert.equal(env.can_admins_bypass, false, 'Disable administrator bypass');
  const rule = env.protection_rules.find(r => r.type === 'required_reviewers');
  const expected = env.name === 'swift-publish' ? ['felipefdl', 'rcanoff'] : ['rcanoff'];
  assert(rule?.reviewers.every(r => r.type === 'User'), 'Require individual reviewers');
  assert.deepEqual(rule.reviewers.map(r => r.reviewer.login).sort(), expected, `Unexpected reviewers for ${env.name}`);
  assert.equal(env.deployment_branch_policy?.custom_branch_policies, true);
  assert.equal(policies.total_count, 1);
  assert.deepEqual(policies.branch_policies.map(p => [p.type, p.name]), [['branch', 'main']], 'Allow only the main branch');
}

export function signedArtifact(run, artifacts, tag) {
  assert.equal(run.path, '.github/workflows/swift.yml');
  assert.equal(run.event, 'workflow_dispatch');
  assert.equal(run.head_repository.full_name, repo);
  assert.equal(run.head_branch, 'main');
  assert.equal(run.conclusion, 'success');
  const files = artifacts.filter(a => a.name === `swift-${tag}-${run.run_attempt}`);
  assert.equal(files.length, 1, 'Expected one signed archive from the successful attempt');
  assert.equal(files[0].expired, false, 'Prepare a fresh Swift release PR');
  return files[0].id;
}

export function prepareVersion(root, version, notes) {
  assert(isStable(version), 'Expected a stable Swift version');
  assert(notes.trim() && !/[\r\n]/.test(notes), 'Supply a single release note');
  const read = path => readFileSync(join(root, path), 'utf8');
  const write = (path, text) => writeFileSync(join(root, path), text);
  const manifest = read('ffi/Cargo.toml');
  const current = manifest.match(/^name = "tailcat-ffi"\nversion = "([^"]+)"$/m)?.[1];
  assert(isStable(current));
  const packageEntry = `name = "tailcat-ffi"\nversion = "${current}"`;
  const guide = read('docs/ios.md');
  const lock = read('ffi/Cargo.lock');
  const log = read('CHANGELOG.md');
  assert(lock.includes(packageEntry) && guide.includes(`exact: "${current}"`));
  assert(log.startsWith('# Changelog\n\n'));
  const heading = `## Swift ${version}`;
  const existing = log.split('\n').includes(heading);
  assert(!existing || current === version, 'Duplicate Swift changelog section');
  for (const [file, text] of [['ffi/Cargo.toml', manifest], ['ffi/Cargo.lock', lock]]) {
    write(file, text.replace(packageEntry, `name = "tailcat-ffi"\nversion = "${version}"`));
  }
  write('docs/ios.md', guide.replace(`exact: "${current}"`, `exact: "${version}"`));
  if (!existing) write('CHANGELOG.md', log.replace('# Changelog\n', () => `# Changelog\n\n${heading}\n\n- ${notes.trim()}\n`));
}

if (import.meta.main) {
  const { VERSION, NOTES, PREPARE_RUN, STAGE } = process.env;
  assert(isStable(VERSION), 'Expected X.Y.Z');
  if (process.argv[2] === 'prepare') {
    prepareVersion('.', VERSION, NOTES);
  } else {
    assert.equal(process.argv[2], 'guard');
    for (const name of ['swift-signing', 'swift-publish']) {
      const path = `environments/${name}`;
      checkEnvironment(api(path), api(`${path}/deployment-branch-policies`));
    }
    if (STAGE === 'publish') {
      assert(/^[1-9]\d*$/.test(PREPARE_RUN), 'Supply the preparation run ID');
      const path = `actions/runs/${PREPARE_RUN}`;
      const id = signedArtifact(api(path), api(`${path}/artifacts?per_page=100`).artifacts, `v${VERSION}`);
      console.log(`artifact=${id}`);
    } else {
      assert.equal(STAGE, 'prepare');
      assert(!PREPARE_RUN && NOTES.trim(), 'Provide notes, not a run ID, when preparing');
    }
  }
}
