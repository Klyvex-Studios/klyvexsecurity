'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const reviewer = require('./independent-critical-review.cjs');
const {checkEvidence, validApproval, decisionTimestamp, latestEffectiveDecisions, REQUIRED, CLI} = reviewer._test;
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
test('malformed completed timestamp falls back to a valid update timestamp', () => {
  const malformed = {...checks[0], completed_at: 'not-a-date', updated_at: '2026-11-06T09:07:00Z', conclusion: 'failure'};
  const earlier = {...checks[0], completed_at: '2026-11-06T09:06:00Z', conclusion: 'success'};
  assert.equal(checkEvidence([earlier, malformed], required).pass, false);
  assert.equal(checkEvidence([malformed, earlier], required).pass, false);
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
  reviewItems = null, gateState = 'pending', gateDescription = '',
  permissionSequence = null, permissionByUser = null, reviewBatches = null,
  finalPrOverride = null,
} = {}) {
  const calls = {statuses: [], comments: [], failures: [], notices: []};
  let permissionCalls = 0;
  let reviewReads = 0;
  let prReads = 0;
  const reviews = reviewItems || [{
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
        get: async () => {
          prReads += 1;
          return {data: (finalPrOverride && prReads > 1) ? finalPrOverride : {
            state: 'open', draft: false,
            base: {ref:'main', repo:{default_branch:'main'}},
            head: {sha:HEAD, repo:{full_name:'Org/Repo'}},
            user:{login:'author'}, html_url:'https://github.com/Org/Repo/pull/22',
          }};
        },
        listReviews: 'reviews',
        listFiles: 'files',
      },
      repos: {
        getCombinedStatusForRef: async () => ({
          data:{statuses:[{context:'klyvex/critical-review',state:gateState,description:gateDescription}]},
        }),
        getCollaboratorPermissionLevel: async ({username}) => ({data:{permission:
          permissionByUser && Object.hasOwn(permissionByUser, username) ? permissionByUser[username] :
          permissionSequence ? permissionSequence[Math.min(permissionCalls++, permissionSequence.length - 1)] : permission}}),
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
      if (method === 'reviews') return reviewBatches ?
        reviewBatches[Math.min(reviewReads++, reviewBatches.length - 1)] : reviews;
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


test('invalid submitted timestamp falls back to a valid dismissal timestamp', () => {
  const review = {
    id: 12, state: 'DISMISSED', commit_id: HEAD,
    submitted_at: 'not-a-timestamp', dismissed_at: '2026-11-06T09:07:00Z',
    user: {login: 'reviewer', type: 'User'},
  };
  assert.equal(decisionTimestamp(review), Date.parse('2026-11-06T09:07:00Z'));
});

test('dismissed decision ordering uses dismissed_at when submitted_at is absent', () => {
  const approved = {id: 10, state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const dismissed = {id: 11, state:'DISMISSED', commit_id:HEAD,
    submitted_at:null, dismissed_at:'2026-11-06T09:05:00Z', user:approved.user};
  assert.equal(decisionTimestamp(dismissed), Date.parse('2026-11-06T09:05:00Z'));
  const effective = latestEffectiveDecisions([approved, dismissed], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'DISMISSED');
});

test('latest effective review decision ignores comments but respects changes requested', () => {
  const initial = {id: 1, state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const comments = {id: 2,state:'COMMENTED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:01:00Z',user:initial.user};
  const changes = {id: 3,state:'CHANGES_REQUESTED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:02:00Z',user:initial.user};
  const effective = latestEffectiveDecisions([initial,comments,changes],'author');
  assert.equal(effective.length,1);
  assert.equal(effective[0].state,'CHANGES_REQUESTED');
});
test('reviewer can resolve own changes request by later exact-head approval', async () => {
  const user = {login:'reviewer',type:'User'};
  const f=fixture({reviewItems:[
    {id:5,state:'CHANGES_REQUESTED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:00:00Z',user},
    {id:9,state:'APPROVED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:05:00Z',user},
  ]});
  await reviewer(f);
  assert.equal(f.calls.failures.length,0);
  assert.equal(f.calls.statuses[0]?.state,'success');
});
test('later changes request after genuine approval prevents any green critical status', async () => {
  const user={login:'reviewer',type:'User'};
  const f=fixture({reviewItems:[
    {id:7,state:'APPROVED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:00:00Z',user},
    {id:8,state:'CHANGES_REQUESTED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:06:00Z',user},
  ]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,1);
  assert.equal(f.calls.statuses[0].state,'failure');
});
test('outstanding independent changes request blocks approval from another reviewer',async()=>{
  const f=fixture({reviewItems:[
    {id:1,state:'CHANGES_REQUESTED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:01:00Z',user:{login:'security',type:'User'}},
    {id:2,state:'APPROVED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:02:00Z',user:{login:'reviewer',type:'User'}},
  ]});
  await reviewer(f);
  assert.equal(f.calls.statuses[0]?.state,'failure');
});
test('dismissal revokes previously verified human-only status',async()=>{
  const f=fixture({
    approvalState:'DISMISSED', gateState:'success',
    gateDescription:'Independent human critical approval + exact-head CI verified',
  });
  await reviewer(f);
  assert.equal(f.calls.statuses[0]?.state,'pending');
});
test('a commenter cannot manufacture an approval or an outstanding changes request',async()=>{
  const f=fixture({reviewItems:[{
    id:1,state:'COMMENTED',commit_id:HEAD,
    user:{login:'reviewer',type:'User'},
  }]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,0);
});
test('unprivileged changes-requested review does not block authorized exact-head approval',async()=>{
  const f=fixture({permissionByUser:{outsider:'none',reviewer:'write'},reviewItems:[
    {id:1,state:'CHANGES_REQUESTED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:01:00Z',user:{login:'outsider',type:'User'}},
    {id:2,state:'APPROVED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:02:00Z',user:{login:'reviewer',type:'User'}},
  ]});
  await reviewer(f);
  assert.equal(f.calls.failures.length,0);
  assert.equal(f.calls.statuses.length,1);
  assert.equal(f.calls.statuses[0].state,'success');
});

test('authorized changes request blocks another authorized approver', async () => {
  const f=fixture({permissionByUser:{security:'write',reviewer:'write'},reviewItems:[
    {id:1,state:'CHANGES_REQUESTED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:01:00Z',user:{login:'security',type:'User'}},
    {id:2,state:'APPROVED',commit_id:HEAD,
      submitted_at:'2026-11-06T09:02:00Z',user:{login:'reviewer',type:'User'}},
  ]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,1);
  assert.equal(f.calls.statuses[0].state,'failure');
});

test('revoked reviewer permission during CI verification cannot produce a green gate', async () => {
  const f = fixture({permissionSequence:['write', 'none']});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
  assert.match(f.calls.failures[0], /retained repository write permission|lost repository write permission/);
});

test('permission loss revokes a previously successful human-only critical status', async () => {
  const f = fixture({
    gateState: 'success',
    gateDescription: 'Independent human critical approval + exact-head CI verified',
    permissionSequence: ['write', 'none'],
  });
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 1);
  assert.equal(f.calls.statuses[0].state, 'pending');
  assert.equal(f.calls.statuses[0].context, 'klyvex/critical-review');
  assert.match(f.calls.statuses[0].description, /retains repository permission|lost repository permission/);
  assert.equal(f.calls.failures.length, 1);
});

test('final revalidation rejects a head repository change', async () => {
  const f = fixture({finalPrOverride: {
    state:'open', draft:false,
    base:{ref:'main', repo:{default_branch:'main'}},
    head:{sha:HEAD, repo:{full_name:'attacker/fork'}},
    user:{login:'author'}, html_url:'https://github.com/Org/Repo/pull/22',
  }});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
  assert.match(f.calls.failures[0], /head\/base\/state changed immediately/);
});

test('late authorized changes request during CI verification cannot publish success', async () => {
  const approver = {id: 1, state: 'APPROVED', commit_id: HEAD,
    submitted_at: '2026-11-06T09:00:00Z', user: {login:'reviewer', type:'User'}};
  const objection = {id: 2, state: 'CHANGES_REQUESTED', commit_id: HEAD,
    submitted_at: '2026-11-06T09:01:00Z', user: {login:'security', type:'User'}};
  const f = fixture({permissionByUser:{reviewer:'write', security:'write'},
    reviewBatches:[[approver], [approver, objection]]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
  assert.match(f.calls.failures[0], /Reviewer decision changed/);
});

test('late valid approval from a different authorized reviewer remains effective', async () => {
  const first = {id:1,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z',user:{login:'reviewer-a',type:'User'}};
  const second = {id:2,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:01:00Z',user:{login:'reviewer-b',type:'User'}};
  const dismissed = {...first, state:'DISMISSED', dismissed_at:'2026-11-06T09:02:00Z'};
  const f = fixture({
    permissionByUser:{'reviewer-a':'write','reviewer-b':'write'},
    reviewBatches:[[first, second],[dismissed, second]],
  });
  await reviewer(f);
  assert.equal(f.calls.failures.length, 0);
  assert.equal(f.calls.statuses.at(-1)?.state, 'success');
});

test('late dismissal during CI verification cannot reuse an earlier approval', async () => {
  const approver = {id: 1, state: 'APPROVED', commit_id: HEAD,
    submitted_at: '2026-11-06T09:00:00Z', user: {login:'reviewer', type:'User'}};
  const dismissed = {...approver, state:'DISMISSED'};
  const f = fixture({reviewBatches:[[approver], [dismissed]]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
  assert.match(f.calls.failures[0], /Reviewer decision changed/);
});

test('late objection revokes a previously successful human-only critical status', async () => {
  const approver = {id: 1, state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const objection = {id: 2, state:'CHANGES_REQUESTED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:01:00Z', user:{login:'security',type:'User'}};
  const f = fixture({permissionByUser:{reviewer:'write',security:'write'},
    gateState:'success',
    gateDescription:'Independent human critical approval + exact-head CI verified',
    reviewBatches:[[approver],[approver,objection]]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,1);
  assert.equal(f.calls.statuses[0].state,'failure');
  assert.equal(f.calls.failures.length,1);
});

test('late dismissal revokes a previously successful human-only critical status', async () => {
  const approval = {id:1,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z',user:{login:'reviewer',type:'User'}};
  const f = fixture({gateState:'success',
    gateDescription:'Independent human critical approval + exact-head CI verified',
    reviewBatches:[[approval],[{...approval,state:'DISMISSED'}]]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,1);
  assert.equal(f.calls.statuses[0].state,'pending');
  assert.equal(f.calls.failures.length,1);
});



test('outstanding objection does not overwrite unrelated Copilot-origin success', async () => {
  const approval = {id:1,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z',user:{login:'reviewer',type:'User'}};
  const objection = {id:2,state:'CHANGES_REQUESTED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:01:00Z',user:{login:'security',type:'User'}};
  const f = fixture({permissionByUser:{reviewer:'write',security:'write'},
    gateState:'success',gateDescription:'Copilot critical security review passed',
    reviewItems:[approval, objection]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,0);
  assert.equal(f.calls.failures.length,0);
});
test('late objection does not overwrite unrelated Copilot-origin success', async () => {
  const approval = {id:1,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z',user:{login:'reviewer',type:'User'}};
  const objection = {id:2,state:'CHANGES_REQUESTED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:01:00Z',user:{login:'security',type:'User'}};
  const f = fixture({permissionByUser:{reviewer:'write',security:'write'},
    gateState:'success',gateDescription:'Copilot critical security review passed',
    reviewBatches:[[approval],[approval,objection]]});
  await reviewer(f);
  assert.equal(f.calls.statuses.length,0);
  assert.equal(f.calls.failures.length,1);
});


test('late permission loss of first approver does not block a second valid approver', async () => {
  const first = {id:1,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z',user:{login:'reviewer-a',type:'User'}};
  const second = {id:2,state:'APPROVED',commit_id:HEAD,
    submitted_at:'2026-11-06T09:01:00Z',user:{login:'reviewer-b',type:'User'}};
  const f = fixture({
    permissionByUser:{'reviewer-a':'none','reviewer-b':'write'},
    reviewItems:[first, second],
  });
  await reviewer(f);
  assert.equal(f.calls.failures.length, 0);
  assert.equal(f.calls.statuses.at(-1)?.state, 'success');
});

test('dismissal timestamp outranks original submission timestamp', () => {
  const approved = {id: 20, state:'APPROVED', submitted_at:'2026-11-06T09:00:00Z',
    updated_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const dismissed = {id: 21, state:'DISMISSED', submitted_at:'2026-11-06T09:00:00Z',
    dismissed_at:'2026-11-06T09:10:00Z', updated_at:'2026-11-06T09:10:00Z',
    user:approved.user};
  assert.equal(decisionTimestamp(dismissed), Date.parse('2026-11-06T09:10:00Z'));
  const effective = latestEffectiveDecisions([dismissed, approved], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'DISMISSED');
});


test('equal-time nonnumeric review ids are ordered deterministically', () => {
  const first = {id:'PRR_b', state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const second = {id:'PRR_a', state:'DISMISSED', commit_id:HEAD,
    dismissed_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const effective = latestEffectiveDecisions([first, second], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'APPROVED');
});

test('large numeric review ids use numeric ordering without unsafe coercion', () => {
  const first = {id:'9007199254740993', state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const second = {id:'9007199254740992', state:'DISMISSED', commit_id:HEAD,
    dismissed_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const effective = latestEffectiveDecisions([first, second], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'APPROVED');
});

test('numeric review ids use exact magnitude even when digit lengths differ', () => {
  const smaller = {id:'2', state:'DISMISSED', commit_id:HEAD,
    dismissed_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const larger = {id:'10', state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const effective = latestEffectiveDecisions([smaller, larger], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'APPROVED');
});

test('latest check run selection prefers completion metadata over stale start order', () => {
  const olderStartedButLaterCompleted = {
    name: required[0], status: 'completed', conclusion: 'failure',
    started_at: '2026-11-06T10:10:00Z', completed_at: '2026-11-06T10:12:00Z',
  };
  const newerStartedButEarlierCompleted = {
    name: required[0], status: 'completed', conclusion: 'success',
    started_at: '2026-11-06T10:11:00Z', completed_at: '2026-11-06T10:11:30Z',
  };
  assert.equal(checkEvidence([olderStartedButLaterCompleted, newerStartedButEarlierCompleted], [required[0]]).pass, false);
});


test('valid check evidence replaces an earlier malformed timestamp record', () => {
  const malformed = {
    name: required[0], status: 'completed', conclusion: 'failure',
    started_at: 'not-a-timestamp',
  };
  const valid = {
    name: required[0], status: 'completed', conclusion: 'success',
    completed_at: '2026-11-06T10:20:00Z',
  };
  assert.equal(checkEvidence([malformed, valid], [required[0]]).pass, true);
});


test('malformed review timestamps are ordered before valid decisions', () => {
  const malformed = {id: 30, state:'APPROVED', commit_id:HEAD,
    submitted_at:'not-a-timestamp', updated_at:'also-not-a-timestamp',
    user:{login:'reviewer',type:'User'}};
  const valid = {id: 31, state:'DISMISSED', commit_id:HEAD,
    dismissed_at:'2026-11-06T09:10:00Z', user:malformed.user};
  const effective = latestEffectiveDecisions([valid, malformed], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'DISMISSED');
});


test('numeric review ids with different digit lengths use exact BigInt ordering', () => {
  const shorter = {id:'999999999999999', state:'DISMISSED', commit_id:HEAD,
    dismissed_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const longer = {id:'1000000000000000', state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const effective = latestEffectiveDecisions([longer, shorter], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'APPROVED');
});


test('malformed latest required check record fails closed instead of using older success', () => {
  const olderSuccess = {
    name: required[0], status: 'completed', conclusion: 'success',
    completed_at: '2026-11-06T10:19:00Z',
  };
  const malformedLatest = {
    name: required[0], status: 'completed', conclusion: null,
    completed_at: '2026-11-06T10:20:00Z',
  };
  assert.equal(checkEvidence([olderSuccess, malformedLatest], [required[0]]).pass, false);
});

test('same-time conflicting check records with different identities fail closed', () => {
  const first = {
    id: 77, name: required[0], status: 'completed', conclusion: 'failure',
    completed_at: '2026-11-06T10:20:00Z',
  };
  const second = {
    id: 78, name: required[0], status: 'completed', conclusion: 'success',
    completed_at: '2026-11-06T10:20:00Z',
  };
  assert.equal(checkEvidence([first, second], [required[0]]).pass, false);
  assert.equal(checkEvidence([second, first], [required[0]]).pass, false);
});

test('conflicting duplicate check records fail closed instead of using arrival order', () => {
  const duplicateFailure = {
    id: 77, name: required[0], status: 'completed', conclusion: 'failure',
    completed_at: '2026-11-06T10:20:00Z',
  };
  const duplicateSuccess = {...duplicateFailure, conclusion: 'success'};
  assert.equal(checkEvidence([duplicateFailure, duplicateSuccess], [required[0]]).pass, false);
  assert.equal(checkEvidence([duplicateSuccess, duplicateFailure], [required[0]]).pass, false);
});


test('base-branch change immediately before publication fails closed', async () => {
  const f = fixture({finalPrOverride: {
    state: 'open', draft: false,
    base: {ref: 'release', repo: {default_branch: 'main'}},
    head: {sha: HEAD, repo: {full_name: 'Org/Repo'}},
    user: {login: 'author'}, html_url: 'https://github.com/Org/Repo/pull/22',
  }});
  await reviewer(f);
  assert.equal(f.calls.statuses.length, 0);
  assert.equal(f.calls.failures.length, 1);
  assert.match(f.calls.failures[0], /head\/base\/state changed/);
});

test('same-time review decisions use numeric review id ordering and keep a later objection effective', () => {
  const approval = {id:'9007199254740992', state:'APPROVED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const objection = {id:'9007199254740993', state:'CHANGES_REQUESTED', commit_id:HEAD,
    submitted_at:'2026-11-06T09:00:00Z', user:{login:'reviewer',type:'User'}};
  const effective = latestEffectiveDecisions([approval, objection], 'author');
  assert.equal(effective.length, 1);
  assert.equal(effective[0].state, 'CHANGES_REQUESTED');
});
