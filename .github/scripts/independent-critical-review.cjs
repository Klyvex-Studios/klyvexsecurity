'use strict';
// SPDX-License-Identifier: MPL-2.0
// Trusted-default-branch workflow only. Never execute untrusted PR code.
// A HUMAN approval from a distinct write-authorized collaborator and exact-head CI
// are mandatory. Missing/failed evidence is NOT a passing review.

const REQUIRED = [
  'Backend and security checks (Python 3.11)',
  'Backend and security checks (Python 3.13)',
  'GitHub Actions security lint',
  'Independent Python checks (3.11)',
  'Independent Python checks (3.13)',
  'Workflow security lint',
];
const CLI = ['cli (3.11)', 'cli (3.13)'];
const CAN_REVIEW = new Set(['write', 'maintain', 'admin']);
const marker = '<!-- klyvex-independent-human-critical-review-v1 -->';

function checkEvidence(runs, names) {
  const byName = new Map();
  for (const run of runs) {
    const previous = byName.get(run.name);
    if (!previous || Date.parse(run.started_at || run.created_at || 0) >=
      Date.parse(previous.started_at || previous.created_at || 0)) {
      byName.set(run.name, run);
    }
  }
  const missing = names.filter(name => !byName.has(name));
  const notPassed = names.filter(name =>
    byName.has(name) &&
    !(byName.get(name).status === 'completed' && byName.get(name).conclusion === 'success'));
  return {missing, notPassed, pass: missing.length === 0 && notPassed.length === 0};
}

function validApproval(review, head, author) {
  return review.state?.toUpperCase() === 'APPROVED' &&
    review.commit_id === head &&
    review.user?.type !== 'Bot' &&
    typeof review.user?.login === 'string' &&
    review.user.login.toLowerCase() !== (author || '').toLowerCase();
}

async function unresolvedReviewThreads(github, owner, repo, number) {
  let cursor = null;
  let count = 0;
  // Fail closed if GraphQL is unavailable or there are more than 50 pages.
  for (let page = 0; page < 50; page++) {
    const response = await github.graphql(
      'query($owner:String!,$repo:String!,$number:Int!,$cursor:String){' +
      'repository(owner:$owner,name:$repo){pullRequest(number:$number){' +
      'reviewThreads(first:100,after:$cursor){nodes{isResolved}pageInfo{' +
      'hasNextPage endCursor}}}}}',
      {owner, repo, number, cursor});
    const threads = response.repository?.pullRequest?.reviewThreads;
    if (!threads || !Array.isArray(threads.nodes)) throw new Error('Review threads unavailable');
    count += threads.nodes.filter(thread => !thread.isResolved).length;
    if (!threads.pageInfo?.hasNextPage) return count;
    if (!threads.pageInfo.endCursor) throw new Error('Incomplete review-thread pagination');
    cursor = threads.pageInfo.endCursor;
  }
  throw new Error('Review-thread pagination limit reached');
}

async function run({github, context, core}) {
  const owner = context.repo.owner;
  const repo = context.repo.repo;
  const payload = context.payload;
  const action = context.eventName === 'pull_request_review' ? payload.action :
    context.eventName === 'workflow_dispatch' ? 'recheck' : '';
  if (!['submitted', 'dismissed', 'recheck'].includes(action)) return;
  if (action === 'submitted' && payload.review?.state?.toLowerCase() !== 'approved') return;
  const number = action === 'recheck' ? Number(payload.inputs?.pr_number) :
    payload.pull_request?.number;
  if (!Number.isSafeInteger(number)) throw new Error('Missing pull-request number');

  const pr = (await github.rest.pulls.get({owner, repo, pull_number: number})).data;
  if (pr.state !== 'open' || pr.draft || pr.base?.ref !== pr.base?.repo?.default_branch ||
      pr.head?.repo?.full_name?.toLowerCase() !== (owner + '/' + repo).toLowerCase()) {
    core.notice('Not an open, ready, same-repository PR against the default branch');
    return;
  }
  const head = pr.head.sha;
  const currentStatuses = (await github.rest.repos.getCombinedStatusForRef({
    owner, repo, ref: head,
  })).data.statuses || [];
  const gate = currentStatuses.find(s => s.context === 'klyvex/critical-review');
  if (!gate) { core.notice('No critical-review status exists on this head'); return; }

  const reviews = await github.paginate(github.rest.pulls.listReviews, {
    owner, repo, pull_number: number, per_page: 100,
  });
  const approved = reviews.filter(review => validApproval(review, head, pr.user?.login));
  const authorized = [];
  for (const review of approved) {
    const login = review.user.login;
    try {
      const level = (await github.rest.repos.getCollaboratorPermissionLevel({
        owner, repo, username: login,
      })).data.permission;
      if (CAN_REVIEW.has(level)) authorized.push({login, review});
    } catch (error) {
      if (error.status !== 404) throw error;
    }
  }

  // A dismissed approval must rescind a previously successful human-only gate.
  if (action === 'dismissed' && authorized.length === 0) {
    if ((gate.description || '').startsWith('Independent human critical approval')) {
      await github.rest.repos.createCommitStatus({
        owner, repo, sha: head, context: 'klyvex/critical-review', state: 'pending',
        description: 'Independent human approval dismissed; review required',
      });
    }
    return;
  }
  if (authorized.length === 0) {
    core.notice('No independent exact-head APPROVED review from an authorized collaborator');
    return;
  }

  const changed = await github.paginate(github.rest.pulls.listFiles, {
    owner, repo, pull_number: number, per_page: 100,
  });
  const changesCodeGuard = changed.some(f =>
    /^(codeguard\/|specification\/|pyproject\.toml$|scripts\/validate_schemas\.py$)/.test(f.filename));
  const required = changesCodeGuard ? [...REQUIRED, ...CLI] : REQUIRED;
  const response = (await github.rest.checks.listForRef({
    owner, repo, ref: head, per_page: 100, filter: 'latest',
  })).data;
  if (response.total_count > 100) throw new Error('Check-run set exceeds audited page');
  const checks = checkEvidence(response.check_runs || [], required);
  const openThreads = await unresolvedReviewThreads(github, owner, repo, number);
  if (!checks.pass || openThreads !== 0) {
    core.setFailed('Human review exists but current-head CI or review-thread gates are incomplete: ' +
      checks.missing.concat(checks.notPassed).join(', ').slice(0, 240) +
      '; unresolved threads=' + openThreads);
    return;
  }

  // The independent reviewer is not the PR author, has write access,
  // approved this exact SHA, and all current mandatory checks are green.
  const reviewer = authorized[0].login;
  await github.rest.repos.createCommitStatus({
    owner, repo, sha: head,
    context: 'klyvex/critical-review', state: 'success',
    description: 'Independent human critical approval + exact-head CI verified',
    target_url: pr.html_url,
  });
  const body = [
    marker,
    '### Independent critical security review',
    '',
    '✅ Authorized independent human approval verified for **this exact commit**.',
    '**PR head:** ' + String.fromCharCode(96) + head + String.fromCharCode(96),
    '**Approving collaborator:** ' + reviewer.replace(/[^a-zA-Z0-9_-]/g, ''),
    '**Tests:** required Python, security and applicable CodeGuard jobs passed.',
    '**Review threads:** zero unresolved.',
    '',
    'This status represents independent human critical approval, not Copilot approval or release readiness.',
    'Physical validation and downstream integration remain separate responsibilities.',
  ].join('\n');
  const comments = await github.paginate(github.rest.issues.listComments, {
    owner, repo, issue_number: number, per_page: 100,
  });
  const existing = comments.find(c => c.user?.login === 'github-actions[bot]' &&
    typeof c.body === 'string' && c.body.includes(marker));
  if (existing) {
    if (existing.body !== body) await github.rest.issues.updateComment({
      owner, repo, comment_id: existing.id, body,
    });
  } else {
    await github.rest.issues.createComment({owner, repo, issue_number: number, body});
  }
  await core.summary.addHeading('Verified independent human critical review')
    .addRaw('PR #' + number + ', exact SHA ' + head + ': required current-head CI passed; ' +
      'no unresolved review threads; independent approval recorded.\n').write();
}
module.exports = run;
module.exports._test = {checkEvidence, validApproval, CAN_REVIEW, REQUIRED, CLI};
