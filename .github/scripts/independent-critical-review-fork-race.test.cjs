'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const reviewer = require('./independent-critical-review.cjs');

const HEAD = 'a'.repeat(40);

function fixture() {
  const calls = {statuses: [], failures: []};
  const jobs = [...reviewer._test.REQUIRED].map(name => ({
    name, status: 'completed', conclusion: 'success',
    started_at: '2026-11-06T10:00:00Z',
  }));
  const github = {
    rest: {
      pulls: {
        get: async () => ({
          data: {
            state: 'open',
            draft: false,
            base: {ref: 'main', repo: {default_branch: 'main'}},
            head: {sha: HEAD, repo: {full_name: 'OtherOrg/Repo'}},
            user: {login: 'author'},
          },
        }),
        listReviews: 'reviews',
        listFiles: 'files',
      },
      repos: {
        getCombinedStatusForRef: async () => ({
          data: {statuses: [{
            context: 'klyvex/critical-review',
            state: 'pending',
            description: '',
          }]},
        }),
        getCollaboratorPermissionLevel: async () => ({data: {permission: 'write'}}),
        createCommitStatus: async status => calls.statuses.push(status),
      },
      checks: {
        listForRef: async () => ({data: {check_runs: jobs, total_count: jobs.length}}),
      },
    },
    paginate: async method => method === 'reviews' ? [{
      id: 1,
      state: 'APPROVED',
      commit_id: HEAD,
      submitted_at: '2026-11-06T09:00:00Z',
      user: {login: 'reviewer', type: 'User'},
    }] : [{filename: 'docs/changelog.md'}],
    graphql: async () => ({
      repository: {pullRequest: {reviewThreads: {
        nodes: [],
        pageInfo: {hasNextPage: false},
      }}},
    }),
  };
  const core = {setFailed: message => calls.failures.push(message), notice() {}, summary: {addHeading(){return this;}, addRaw(){return this;}, async write(){}}};
  const context = {
    eventName: 'workflow_dispatch',
    repo: {owner: 'Org', repo: 'Repo'},
    payload: {inputs: {pr_number: '22'}},
  };
  return {github, core, context, calls};
}

test('forked head repository cannot receive independent human success', async () => {
  const f = fixture();
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 0);
});
