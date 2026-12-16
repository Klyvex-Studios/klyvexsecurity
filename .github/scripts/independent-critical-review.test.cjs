'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const reviewer = require('./independent-critical-review.cjs');
const {checkEvidence, validApproval, REQUIRED, CLI} = reviewer._test;
const HEAD = 'a'.repeat(40);
const required = ['Backend and security checks (Python 3.11)', 'GitHub Actions security lint'];
const checks = required.map(name => ({
  name, status: 'completed', conclusion: 'success',
  started_at: '2026-11-06T09:00:00Z',
}));
test('exact-name completed checks pass', () => {
  assert.deepEqual(checkEvidence(checks, required), {missing: [], notPassed: [], pass: true});
});
test('no passing result for a missing security check', () => {
  assert.equal(checkEvidence(checks.slice(0, 1), required).pass, false);
});
test('failed check on newest attempt blocks approval', () => {
  const failed = {...checks[0], conclusion: 'failure', started_at: '2026-11-06T09:01:00Z'};
  assert.equal(checkEvidence([...checks, failed], required).pass, false);
});
test('skipped or running check is not a success', () => {
  assert.equal(checkEvidence([{...checks[0], conclusion:'skipped'}, checks[1]], required).pass, false);
  assert.equal(checkEvidence([{...checks[0], status:'in_progress', conclusion:null}, checks[1]], required).pass, false);
});
test('approval must be at current head from a distinct human', () => {
  const approval = {state:'APPROVED', commit_id:HEAD, user:{login:'Reviewer', type:'User'}};
  assert.equal(validApproval(approval, HEAD, 'Author'), true);
  assert.equal(validApproval(approval, 'b'.repeat(40), 'Author'), false);
  assert.equal(validApproval(approval, HEAD, 'reviewer'), false);
  assert.equal(validApproval({...approval, state:'DISMISSED'}, HEAD, 'Author'), false);
  assert.equal(validApproval({...approval, user:{login:'bot', type:'Bot'}}, HEAD, 'Author'), false);
});

function fixture({
  permission = 'write', approvalState = 'APPROVED', approvalHead = HEAD,
  unresolved = 0, checkOverrides = {}, changedFiles = [{filename:'docs/changelog.md'}],
} = {}) {
  const calls = {statuses: [], comments: [], failures: [], notices: []};
  const reviews = [{
    id: 7, state: approvalState, commit_id: approvalHead,
    user: {login: 'reviewer', type: 'User'},
  }];
  const jobs = [...REQUIRED, ...CLI].map(name => ({
    name, status: 'completed', conclusion: 'success',
    started_at: '2026-11-06T10:00:00Z', ...(checkOverrides[name] || {}),
  }));
  const github = {
    rest: {
      pulls: {
        get: async () => ({data:{
          state: 'open', draft: false,
          base: {ref:'main', repo:{default_branch:'main'}},
          head: {sha:HEAD, repo:{full_name:'Org/Repo'}},
          user:{login:'author'}, html_url:'https://github.com/Org/Repo/pull/22',
        }}),
        listReviews: 'reviews',
        listFiles: 'files',
      },
      repos: {
        getCombinedStatusForRef: async () => ({
          data:{statuses:[{context:'klyvex/critical-review',state:'pending'}]},
        }),
        getCollaboratorPermissionLevel: async () => ({data:{permission}}),
        createCommitStatus: async (v) => {calls.statuses.push(v);},
      },
      checks: {
        listForRef: async () => ({data:{check_runs: jobs, total_count:jobs.length}}),
      },
      issues: {
        listComments:'comments',
        createComment:async (v) => {calls.comments.push(v);},
        updateComment:async (v) => {calls.comments.push(v);},
      },
    },
    paginate: async (method) => {
      if (method === 'reviews') return reviews;
      if (method === 'files') return changedFiles;
      if (method === 'comments') return [];
      throw Error('Unexpected pagination endpoint');
    },
    graphql: async () => ({repository:{pullRequest:{reviewThreads:{
      nodes:Array.from({length:unresolved},()=>({isResolved:false})),
      pageInfo:{hasNextPage:false},
    }}}}),
  };
  const summary = {addHeading(){return this;},addRaw(){return this;},async write(){}};
  const core = {
    summary, notice:s => calls.notices.push(s),
    setFailed:s => calls.failures.push(s),
  };
  const context = {
    eventName:'workflow_dispatch', repo:{owner:'Org',repo:'Repo'},
    payload:{inputs:{pr_number:'22'}},
  };
  return {calls, github, core, context};
}
test('genuine authorized independent review can clear gate only after exact-head CI', async () => {
  const f=fixture();
  await reviewer(f);
  assert.equal(f.calls.failures.length, 0);
  assert.equal(f.calls.statuses.length, 1);
  assert.equal(f.calls.statuses[0].state, 'success');
  assert.equal(f.calls.statuses[0].sha, HEAD);
  assert.equal(f.calls.comments.length, 1);
});
test('non-collaborator approval cannot clear review gate', async () => {
  const f=fixture({permission:'none'});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
});
test('stale commit approval cannot clear gate', async () => {
  const f=fixture({approvalHead:'b'.repeat(40)});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
});
test('dismissed approval cannot clear gate', async () => {
  const f=fixture({approvalState:'DISMISSED'});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
});
test('unresolved review threads prevent critical review success', async () => {
  const f=fixture({unresolved:1});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
});
test('failed security lint prevents critical review success', async () => {
  const f=fixture({checkOverrides:{'GitHub Actions security lint':{conclusion:'failure'}}});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
});
test('skipped required Python check prevents critical review success', async () => {
  const f=fixture({
    changedFiles:[{filename:'codeguard/core.py'}],
    checkOverrides:{'Backend and security checks (Python 3.11)':{conclusion:'skipped'}},
  });
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
});
