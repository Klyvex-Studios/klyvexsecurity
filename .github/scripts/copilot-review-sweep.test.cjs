'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const sweep = require('./copilot-review-sweep.cjs');
const helpers = sweep._test;
const SHA = 'a'.repeat(40);
const OLD = 'b'.repeat(40);

function fixture({reviews = [], comments = [], mode = 'all_open', dryRun = 'true'} = {}) {
  const pr = {
    number: 17, state: 'open', node_id: 'PR_test', head: {sha: SHA},
    requested_reviewers: [],
  };
  const api = {reviewRequests: [], posted: []};
  const github = {
    rest: {
      pulls: {list: 'pulls.list', listReviews: 'pulls.listReviews'},
      issues: {
        listComments: 'issues.listComments',
        async createComment(args) { api.posted.push(args); },
        async updateComment(args) { api.posted.push(args); },
      },
    },
    async paginate(method) {
      if (method === 'pulls.list') return [pr];
      if (method === 'pulls.listReviews') return reviews;
      if (method === 'issues.listComments') return comments;
      throw new Error('unexpected pagination endpoint');
    },
    async graphql(query, params) {
      api.reviewRequests.push({query, params});
      return {requestReviewsByLogin: {pullRequest: {number: 17}}};
    },
  };
  const core = {
    failures: [], table: [],
    setFailed(s) { this.failures.push(s); },
    summary: {
      addHeading() { return this; },
      addRaw() { return this; },
      addTable(t) { api.table = t; return this; },
      async write() {},
    },
  };
  const env = {
    BATCH_MODE: mode, BATCH_START_PR: '17', BATCH_END_PR: '17',
    BATCH_MAX_REQUESTS: '5', BATCH_DRY_RUN: dryRun,
  };
  return {pr, api, github, core, env, context: {repo: {owner: 'Klyvex-Studios', repo: 'klyvexsecurity'}}};
}

test('allows 20 requests but rejects unbounded batches', () => {
  assert.equal(helpers.parseInputs({BATCH_MAX_REQUESTS: '20'}).maxRequests, 20);
  assert.throws(() => helpers.parseInputs({BATCH_MAX_REQUESTS: '21'}));
  assert.equal(helpers.parseInputs({BATCH_MODE: 'range', BATCH_START_PR: '17', BATCH_END_PR: '36'}).mode, 'range');
  assert.throws(() => helpers.parseInputs({BATCH_MODE: 'range', BATCH_START_PR: '17', BATCH_END_PR: '37'}));
  assert.equal(helpers.parseInputs({BATCH_MODE: 'all_open', BATCH_START_PR: '17', BATCH_END_PR: '1000'}).mode, 'all_open');
});
test('detects Lite Copilot reviewer login and quota failures', () => {
  assert.equal(helpers.isCopilot('copilot-pull-request-reviewer[bot]'), true);
  assert.equal(helpers.isCopilot('github-actions[bot]'), false);
  assert.equal(helpers.isQuotaFailure('Insufficient remaining quota'), true);
});
test('does not mistake old commit review for current head', () => {
  assert.equal(helpers.isCurrentReview({head: {sha: SHA}}, {
    user: {login: 'copilot-pull-request-reviewer'}, commit_id: OLD, body: '',
  }), false);
});
test('defaults to a read-only preview', async () => {
  const f = fixture();
  await sweep(f);
  assert.equal(f.api.reviewRequests.length, 0);
  assert.equal(f.api.posted.length, 0);
  assert.equal(f.core.failures.length, 0);
  assert.equal(f.api.table[1][1], 'preview');
});
test('skips existing current-head Copilot reviews', async () => {
  const f = fixture({reviews: [{
    user: {login: 'copilot-pull-request-reviewer'}, body: 'No open issues',
    submitted_at: new Date().toISOString(), commit_id: SHA,
  }], dryRun: 'false'});
  await sweep(f);
  assert.equal(f.api.reviewRequests.length, 0);
  assert.equal(f.core.failures.length, 0);
});
test('recent quota responses shut off the sweep without stopping other CI', async () => {
  const f = fixture({reviews: [{
    user: {login: 'copilot-pull-request-reviewer'}, body: 'Insufficient remaining quota',
    submitted_at: new Date().toISOString(), commit_id: SHA,
  }], dryRun: 'false'});
  await sweep(f);
  assert.equal(f.api.reviewRequests.length, 0);
  assert.equal(f.core.failures.length, 0);
});
test('requested head checkpoint blocks duplicate submissions', async () => {
  const f = fixture({comments: [{
    user: {login: 'github-actions[bot]'},
    body: '<!-- klyvex-copilot-review-sweep-v1 -->\nHead: ' + SHA +
      '\nRequested-At: ' + new Date().toISOString(),
  }], dryRun: 'false'});
  await sweep(f);
  assert.equal(f.api.reviewRequests.length, 0);
});
test('eligible open PR produces exactly one request and checkpoint', async () => {
  const f = fixture({dryRun: 'false'});
  await sweep(f);
  assert.equal(f.api.reviewRequests.length, 1);
  assert.equal(f.api.posted.length, 1);
  assert.equal(f.core.failures.length, 0);
  assert.match(f.api.posted[0].body, /does NOT mean Copilot finished/);
});
