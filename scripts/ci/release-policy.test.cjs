const { test } = require('node:test');
const assert = require('node:assert/strict');
const { requireSuccessfulRun } = require('./release-gate.cjs');
const releaseGate = require('./release-gate.cjs');
const { execFileSync } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const success = { id: 1, run_attempt: 1, head_sha: 'exact-sha', head_branch: 'main', event: 'push', status: 'completed', conclusion: 'success', html_url: 'https://example.test/run/1' };
const check = runs => requireSuccessfulRun(runs, 'exact-sha', 'build.yml');
test('release requires successful main push checks for the exact SHA', () => {
  assert.equal(check([success]), success);
  for (const runs of [[], [{ ...success, head_sha: 'older-sha' }], [{ ...success, event: 'pull_request' }], [{ ...success, head_branch: 'feature' }]]) {
    assert.throws(() => check(runs), /missing/);
  }
});
test('release blocks failed, cancelled, skipped, pending and rerunning checks', () => {
  for (const conclusion of ['failure', 'cancelled', 'skipped', 'timed_out', 'action_required', null]) {
    assert.throws(() => check([{ ...success, conclusion }]), /must succeed/);
  }
  for (const status of ['queued', 'in_progress']) {
    assert.throws(() => check([{ ...success, status }]), /must succeed/);
  }
  assert.throws(() => check([success, { ...success, id: 2, conclusion: 'failure' }]), /must succeed/);
  assert.throws(() => check([success, { ...success, run_attempt: 2, status: 'in_progress', conclusion: null }]), /must succeed/);
});

test('dev policy accepts only exact successful PR or main runs and fails closed', () => {
  const pr = { ...success, event: 'pull_request', head_branch: 'feature' };
  assert.equal(requireSuccessfulRun([pr], 'exact-sha', 'build.yml', true), pr);
  assert.throws(() => check([pr]), /missing/, 'stable releases still require main push');
  for (const invalid of [
    { head_sha: 'older-sha' }, { event: 'workflow_dispatch' }, { event: 'schedule' },
    { event: 'push', head_branch: 'feature' }, { conclusion: 'failure' },
  ]) {
    assert.throws(() => requireSuccessfulRun([{ ...pr, ...invalid }], 'exact-sha', 'build.yml', true), /must succeed/);
  }
  for (const runs of [[], [{ ...pr, status: 'in_progress', conclusion: null }]]) {
    assert.throws(() => requireSuccessfulRun(runs, 'exact-sha', 'build.yml', true), error => error.retryable === true);
  }
  assert.throws(() => requireSuccessfulRun([{ ...pr, conclusion: 'failure' }], 'exact-sha', 'build.yml', true), error => error.retryable === false);
});

test('an automatic stable release verifies the triggering SHA, not the workflow SHA', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const artifactDir = mkdtempSync(join(tmpdir(), 'komari-stable-release-'));
  const summary = { addHeading() { return this; }, addRaw() { return this; }, async write() {} };
  const options = {
    artifactDir, core: { info() {}, summary },
    github: { rest: { actions: { async listWorkflowRuns() {
      return { data: { workflow_runs: [{ ...success, head_sha: sha }] } };
    } } } },
    context: {
      sha: 'b'.repeat(40), eventName: 'workflow_run', repo: { owner: 'example', repo: 'agent' },
      payload: { workflow_run: { head_sha: sha } },
    },
  };
  try {
    await releaseGate(options);
    options.context.payload.workflow_run.head_sha = options.context.sha;
    await assert.rejects(releaseGate(options), /checkout .* differs from event/);
  } finally { rmSync(artifactDir, { recursive: true, force: true }); }
});

test('only a dev-tagged prerelease event enables exact PR CI evidence', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const artifactDir = mkdtempSync(join(tmpdir(), 'komari-dev-release-'));
  const summary = { addHeading() { return this; }, addRaw() { return this; }, async write() {} };
  const base = {
    artifactDir, core: { info() {}, summary },
    github: { rest: { actions: { async listWorkflowRuns() {
      return { data: { workflow_runs: [{ ...success, head_sha: sha, event: 'pull_request', head_branch: 'feature' }] } };
    } } } },
  };
  const release = { prerelease: true, tag_name: '1.2.97-dev.20261103.1' };
  const context = { sha, eventName: 'release', repo: { owner: 'example', repo: 'agent' }, payload: { release } };
  try {
    await releaseGate({ ...base, context });
    for (const invalid of [
      { ...context, eventName: 'workflow_dispatch' },
      { ...context, payload: { release: { ...release, prerelease: false } } },
      { ...context, payload: { release: { ...release, tag_name: '1.2.97' } } },
      { ...context, payload: { release: { ...release, tag_name: 'Snapshot-2611031234' } } },
    ]) await assert.rejects(releaseGate({ ...base, context: invalid }), /must succeed/);
  } finally { rmSync(artifactDir, { recursive: true, force: true }); }
});

test('release checks all required workflows and retains API failures as evidence', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const artifactDir = mkdtempSync(join(tmpdir(), 'komari-release-gate-'));
  const requests = [];
  const summary = { addHeading() { return this; }, addRaw() { return this; }, async write() {} };
  const options = {
    artifactDir, context: { sha, repo: { owner: 'example', repo: 'agent' } },
    core: { info() {}, summary },
    github: { rest: { actions: {
      async listWorkflowRuns(query) {
        assert.equal(query.head_sha, undefined);
        assert.equal(query.event, undefined);
        assert.equal(query.branch, undefined);
        requests.push(query.workflow_id);
        return { data: { workflow_runs: [{ ...success, head_sha: sha }] } };
      },
    } } },
  };
  const evidence = () => JSON.parse(readFileSync(join(artifactDir, 'release-gate.json'), 'utf8'));
  try {
    await releaseGate(options);
    assert.deepEqual(requests, ['build.yml', 'codeql.yml']);
    assert.equal(evidence().result, 'success');
    assert.equal(evidence().evidence.length, 2);
    options.github.rest.actions.listWorkflowRuns = async () => { throw new Error('API unavailable'); };
    await assert.rejects(releaseGate(options), /API unavailable/);
    assert.equal(evidence().result, 'failure');
    assert.equal(evidence().error, 'API unavailable');
    await assert.rejects(releaseGate({ ...options, context: { ...options.context, sha: 'wrong-sha' } }), /differs from event/);
  } finally {
    rmSync(artifactDir, { recursive: true, force: true });
  }
});

test('release discovery pages workflow history without API search filters', async () => {
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const artifactDir = mkdtempSync(join(tmpdir(), 'komari-release-discovery-'));
  const summary = { addHeading() { return this; }, addRaw() { return this; }, async write() {} };
  const requests = [];
  let results = [{ ...success, head_sha: sha }];
  const options = {
    artifactDir, context: { sha, repo: { owner: 'example', repo: 'agent' } },
    core: { info() {}, summary },
    github: { rest: { actions: { async listWorkflowRuns(query) {
      assert.equal(query.head_sha, undefined, 'must not use the empty SHA-filtered search');
      assert.equal(query.event, undefined, 'must not use the empty event-filtered search');
      assert.equal(query.branch, undefined, 'branch must be verified locally');
      requests.push({ workflow: query.workflow_id, page: query.page });
      if (query.page === 1) return { data: { workflow_runs: Array.from({ length: 100 }, (_, id) => ({ ...success, id: id + 10, head_sha: 'newer-sha' })) } };
      return { data: { workflow_runs: results } };
    } } } },
  };
  const evidence = () => JSON.parse(readFileSync(join(artifactDir, 'release-gate.json'), 'utf8'));
  try {
    await releaseGate(options);
    assert.deepEqual(requests.map(r => r.page), [1, 2, 1, 2]);
    assert.equal(evidence().observations.length, 4);
    for (const invalid of [
      { head_sha: 'another-sha' }, { event: 'pull_request' }, { head_branch: 'feature' },
      { conclusion: 'failure' }, { status: 'in_progress', conclusion: null },
    ]) {
      results = [{ ...success, head_sha: sha, ...invalid }];
      await assert.rejects(releaseGate(options), /must succeed/);
      assert.equal(evidence().result, 'failure');
      assert.equal(evidence().observations.at(-1).runs[0].head_sha, results[0].head_sha);
    }
    options.github.rest.actions.listWorkflowRuns = async () => ({ data: {} });
    await assert.rejects(releaseGate(options), /invalid workflow_runs response/);
  } finally {
    rmSync(artifactDir, { recursive: true, force: true });
  }
});

test('CodeQL discovery survives the empty event-filtered API and rejects unrelated runs', async () => {
  const { discoverRuns } = require('./release-gate.cjs');
  const github = { rest: { actions: { async listWorkflowRuns(query) {
    assert.equal(query.workflow_id, 'codeql.yml');
    // Reproduce the real API: event=push returned zero CodeQL runs while
    // unfiltered history contained the successful main push for the same SHA.
    return { data: { workflow_runs: query.event ? [] : [
      { ...success, id: 10, event: 'pull_request' },
      { ...success, id: 11, event: 'workflow_dispatch' },
      { ...success, id: 12, event: 'schedule' },
      { ...success, id: 13, head_branch: 'feature' },
      { ...success, id: 14, head_sha: 'other-sha' },
      success,
    ] } };
  } } } };
  const observations = [];
  const runs = await discoverRuns(github, { owner: 'example', repo: 'agent' }, 'exact-sha', 'codeql.yml', observations);
  assert.deepEqual(runs, [success]);
  assert.equal(requireSuccessfulRun(runs, 'exact-sha', 'codeql.yml'), success);
  assert.equal(observations[0].count, 6);
});
