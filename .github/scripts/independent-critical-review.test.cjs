'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {checkEvidence, validApproval} = require('./independent-critical-review.cjs')._test;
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
