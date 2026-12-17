// SPDX-License-Identifier: MPL-2.0
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const autoLabel = require('./auto-label.cjs');
const helpers = autoLabel._test;

function createHarness({
  eventName = 'issues',
  action = 'opened',
  payload = {},
  repoLabels = [],
  prFiles = [],
  createLabelError = null,
  listFilesError = null,
  addLabelsError = null,
  removeLabelError = null,
} = {}) {
  const calls = {
    createdLabels: [],
    addedLabels: [],
    removedLabels: [],
  };
  const github = {
    rest: {
      issues: {
        listLabelsForRepo: 'issues.listLabelsForRepo',
        async createLabel(args) {
          if (createLabelError) {
            const err = typeof createLabelError === 'function' ? createLabelError(args) : createLabelError;
            if (err) throw err;
          }
          calls.createdLabels.push(args);
        },
        async addLabels(args) {
          if (addLabelsError) throw addLabelsError;
          calls.addedLabels.push(args);
        },
        async removeLabel(args) {
          if (removeLabelError) {
            const err = typeof removeLabelError === 'function' ? removeLabelError(args) : removeLabelError;
            if (err) throw err;
          }
          calls.removedLabels.push(args);
        },
      },
      pulls: {
        listFiles: 'pulls.listFiles',
      },
    },
    async paginate(endpoint) {
      if (endpoint === 'issues.listLabelsForRepo') {
        return repoLabels.map((name) => ({ name }));
      }
      if (endpoint === 'pulls.listFiles') {
        if (listFilesError) throw listFilesError;
        return prFiles;
      }
      throw new Error(`Unexpected endpoint: ${endpoint}`);
    },
  };

  const logs = { info: [], warnings: [], failures: [] };
  const core = {
    info(msg) { logs.info.push(msg); },
    warning(msg) { logs.warnings.push(msg); },
    setFailed(msg) { logs.failures.push(msg); },
  };

  const context = {
    eventName,
    repo: { owner: 'Klyvex-Studios', repo: 'klyvexsecurity' },
    payload: { action, ...payload },
  };

  return { github, context, core, calls, logs };
}

test('classifies bug report issue across multiple components and adds triage on open', () => {
  const plan = helpers.classifyIssue({
    title: '[Bug]: klyvex scan crashes on malformed composer.json',
    body: '### Component\nCodeGuard CLI\n### Steps to Reproduce\n1. Run `klyvex scan` on Laravel project with composer.json.',
    labels: [{ name: 'bug' }],
  }, { action: 'opened' });

  assert.deepEqual(plan.toRemove, []);
  assert.ok(plan.toAdd.includes('codeguard'));
  assert.ok(plan.toAdd.includes('runtime:php'));
  assert.ok(plan.toAdd.includes('triage'));
  assert.equal(plan.toAdd.includes('bug'), false);
});

test('classifies false positive and security-rule proposal issues cleanly without re-adding triage on edit', () => {
  const fpPlan = helpers.classifyIssue({
    title: '[FP]: KLY-DEP-001 incorrectly flagged patched package in advisory bundle',
    body: '### Why This Case Is Safe\nThis OSV advisory does not affect our version.',
    labels: [],
  }, { action: 'edited' });

  assert.ok(fpPlan.toAdd.includes('false-positive'));
  assert.ok(fpPlan.toAdd.includes('security-rule'));
  assert.ok(fpPlan.toAdd.includes('intelligence'));
  assert.equal(fpPlan.toAdd.includes('triage'), false);

  const btsPlan = helpers.classifyIssue({
    title: '[Feature]: Back to Sender evidence bundle summary for Node.js runtime',
    body: '### Proposed Solution\nAdd Express replay plan metadata and update docs/README.md plus GitHub Actions workflow.',
    labels: [],
  }, { action: 'opened' });

  for (const expected of ['enhancement', 'back-to-sender', 'runtime:node', 'documentation', 'ci', 'triage']) {
    assert.ok(btsPlan.toAdd.includes(expected), `Expected label ${expected}`);
  }
});

test('computes PR size labels accurately across S, M, and L thresholds', () => {
  assert.equal(helpers.computeSizeLabel([{ filename: 'README.md', changes: 0 }]), 'size/S');
  assert.equal(helpers.computeSizeLabel([{ filename: 'README.md', changes: 100 }]), 'size/S');
  assert.equal(helpers.computeSizeLabel([{ filename: 'a.py', additions: 60, deletions: 41 }]), 'size/M');
  assert.equal(helpers.computeSizeLabel([{ filename: 'a.py', changes: 500 }]), 'size/M');
  assert.equal(helpers.computeSizeLabel([{ filename: 'a.py', changes: 501 }]), 'size/L');
});

test('classifies PR paths across all areas and replaces stale size labels', () => {
  const files = [
    { filename: 'codeguard/back_to_sender.py', changes: 120 },
    { filename: 'runtime/php/src/ShieldRuntime.php', changes: 40 },
    { filename: 'runtime/node/src/ShieldRuntime.js', changes: 40 },
    { filename: 'intelligence/advisories/index.json', changes: 10 },
    { filename: 'specification/event.schema.json', changes: 5 },
    { filename: 'docs/V0_1_RELEASE_READINESS.md', changes: 300 },
    { filename: '.github/workflows/auto-label.yml', changes: 50 },
    { filename: 'tests/test_release_readiness.py', changes: 60 },
  ];

  const plan = helpers.classifyPullRequestFiles(files, [{ name: 'size/S' }, { name: 'codeguard' }]);

  assert.equal(plan.sizeLabel, 'size/L');
  assert.deepEqual(plan.toRemove, ['size/S']);
  assert.deepEqual(plan.toAdd, [
    'back-to-sender',
    'ci',
    'documentation',
    'intelligence',
    'runtime:node',
    'runtime:php',
    'size/L',
    'specification',
    'tests',
  ]);
});

test('creates missing labels idempotently and ignores HTTP 422 already_exists races', async () => {
  const harness = createHarness({
    eventName: 'issues',
    action: 'opened',
    repoLabels: ['triage'],
    payload: {
      issue: {
        number: 42,
        title: '[Bug]: Zizmor warning in workflow',
        body: 'CI & Docs issue affecting .github/workflows',
        labels: [],
      },
    },
    createLabelError: (args) => {
      if (args.name === 'ci') {
        const err = new Error('Validation Failed: already_exists');
        err.status = 422;
        return err;
      }
      return null;
    },
  });

  const result = await autoLabel(harness);

  assert.equal(result.skipped, false);
  assert.equal(harness.logs.failures.length, 0);
  assert.equal(harness.logs.warnings.length, 0);
  assert.ok(result.added.includes('bug'));
  assert.ok(result.added.includes('ci'));
  assert.ok(result.added.includes('documentation'));
  assert.ok(result.added.includes('triage'));
  // 'triage' already existed, 'ci' hit 422 race -> 'bug' and 'documentation' created cleanly
  assert.deepEqual(
    harness.calls.createdLabels.map((c) => c.name).sort(),
    ['bug', 'documentation']
  );
});

test('replaces stale PR size label via GitHub API and ignores 404 on removal', async () => {
  const harness = createHarness({
    eventName: 'pull_request_target',
    action: 'synchronize',
    repoLabels: ['codeguard', 'size/M'],
    prFiles: [{ filename: 'codeguard/cli.py', changes: 250 }],
    payload: {
      pull_request: {
        number: 99,
        labels: [{ name: 'size/S' }, { name: 'size/L' }],
      },
    },
    removeLabelError: (args) => {
      if (args.name === 'size/L') {
        const err = new Error('Not Found');
        err.status = 404;
        return err;
      }
      return null;
    },
  });

  const result = await autoLabel(harness);

  assert.equal(harness.logs.failures.length, 0);
  assert.equal(harness.logs.warnings.length, 0);
  assert.deepEqual(result.removed, ['size/S']);
  assert.deepEqual(result.added, ['codeguard', 'size/M']);
  assert.deepEqual(harness.calls.addedLabels[0].labels, ['codeguard', 'size/M']);
});

test('fails cleanly with sanitized error when pulls.listFiles rejects', async () => {
  const harness = createHarness({
    eventName: 'pull_request_target',
    action: 'opened',
    payload: {
      pull_request: { number: 101, labels: [] },
    },
    listFilesError: new Error('API rate limit\nexceeded'),
  });

  const result = await autoLabel(harness);

  assert.equal(result.error, true);
  assert.equal(harness.logs.failures.length, 1);
  assert.doesNotMatch(harness.logs.failures[0], /[\r\n]/);
  assert.match(harness.logs.failures[0], /Unable to list pull request files for #101/);
});

test('every managed label definition has valid 6-char hex color and non-empty description', () => {
  for (const [name, def] of Object.entries(helpers.LABEL_DEFINITIONS)) {
    assert.match(def.color, /^[0-9a-f]{6}$/i, `Invalid hex color for ${name}`);
    assert.ok(typeof def.description === 'string' && def.description.length > 0 && def.description.length <= 100);
  }
});
