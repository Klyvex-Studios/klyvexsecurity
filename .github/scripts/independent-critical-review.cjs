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

function runTimestamp(run) {
  // Use the newest valid lifecycle timestamp, not the first field that happens
  // to parse. A later update can carry an older completed_at while updated_at
  // reflects the real current state; freshness must never regress in that case.
  const timestamps = [run?.completed_at, run?.updated_at, run?.started_at, run?.created_at]
    .map(value => Date.parse(value || ''))
    .filter(Number.isFinite);
  return timestamps.length ? Math.max(...timestamps) : Number.NEGATIVE_INFINITY;
}

function checkEvidence(runs, names) {
  const byName = new Map();
  const conflicts = new Set();
  const stableIdentity = (run) => String(run?.id ?? run?.run_number ?? run?.html_url ?? '');
  const materiallyDiffers = (a, b) =>
    a?.status !== b?.status || a?.conclusion !== b?.conclusion;
  for (const run of runs) {
    // A malformed current-head check record must never be bypassed by an
    // older valid record. Fail closed for required checks with invalid shape.
    if (names.includes(run?.name) &&
        (typeof run?.status !== 'string' ||
         (run.status === 'completed' && typeof run?.conclusion !== 'string'))) {
      conflicts.add(run.name);
    }
    const previous = byName.get(run.name);
    // Scan all timestamp fields so a malformed completed_at cannot hide a
    // valid updated_at/started_at value from the freshness comparison.
    const runTime = runTimestamp(run);
    const previousTime = runTimestamp(previous);
    const currentOrder = stableIdentity(run);
    const previousOrder = stableIdentity(previous);
    if (!previous) {
      byName.set(run.name, run);
      continue;
    }
    if (runTime === previousTime && materiallyDiffers(run, previous)) {
      // Conflicting outcomes at the same timestamp are unsafe to resolve by
      // arrival order, even when the API supplies different run identities.
      // Fail closed rather than letting the identity tie-breaker choose one.
      conflicts.add(run.name);
      if (currentOrder === previousOrder) continue;
    }
    if (runTime > previousTime ||
        (runTime === previousTime && currentOrder.localeCompare(previousOrder) >= 0)) {
      byName.set(run.name, run);
    }
  }
  const missing = names.filter(name => !byName.has(name));
  const notPassed = names.filter(name =>
    conflicts.has(name) ||
    (byName.has(name) &&
      !(byName.get(name).status === 'completed' && byName.get(name).conclusion === 'success')));
  return {missing, notPassed, pass: missing.length === 0 && notPassed.length === 0};
}

function validApproval(review, head, author) {
  return review.state?.toUpperCase() === 'APPROVED' &&
    review.commit_id === head &&
    review.user?.type !== 'Bot' &&
    typeof review.user?.login === 'string' &&
    review.user.login.toLowerCase() !== (author || '').toLowerCase();
}

function decisionTimestamp(review) {
  // GitHub review timestamps have different semantics by state. A dismissal
  // must be ordered by dismissed_at, not the original submitted_at, otherwise
  // a later dismissal can be sorted before the approval it invalidated.
  const state = (review.state || '').toUpperCase();
  const values = state === 'DISMISSED'
    ? [review.dismissed_at, review.updated_at, review.submitted_at, review.created_at]
    : [review.submitted_at, review.updated_at, review.dismissed_at, review.created_at];
  for (const value of values) {
    const parsed = Date.parse(value || '');
    if (Number.isFinite(parsed)) return parsed;
  }
  return Number.NEGATIVE_INFINITY;
}

function latestEffectiveDecisions(reviews, author) {
  // Only explicit review decisions change the reviewer gate. Ordinary COMMENTED
  // reviews must not silently undo or reinstate approvals.
  const ordered = reviews.filter(review =>
    review.user?.type !== 'Bot' &&
    typeof review.user?.login === 'string' &&
    review.user.login.toLowerCase() !== (author || '').toLowerCase() &&
    ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes((review.state || '').toUpperCase())
  ).sort((a, b) => {
    const atA = decisionTimestamp(a);
    const atB = decisionTimestamp(b);
    if (atA !== atB) return atA - atB;
    const idA = String(a.id ?? '');
    const idB = String(b.id ?? '');
    if (/^\d+$/.test(idA) && /^\d+$/.test(idB)) {
      const bigA = BigInt(idA);
      const bigB = BigInt(idB);
      if (bigA !== bigB) return bigA < bigB ? -1 : 1;
    }
    return idA.localeCompare(idB);
  });
  const latest = new Map();
  for (const review of ordered) latest.set(review.user.login.toLowerCase(), review);
  return [...latest.values()];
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
  if (action === 'submitted' &&
      !['approved', 'changes_requested', 'dismissed'].includes(payload.review?.state?.toLowerCase())) return;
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
  const decisions = latestEffectiveDecisions(reviews, pr.user?.login);
  const authorized = [];
  const outstandingChanges = [];
  for (const review of decisions) {
    const login = review.user.login;
    let level;
    try {
      level = (await github.rest.repos.getCollaboratorPermissionLevel({
        owner, repo, username: login,
      })).data.permission;
    } catch (error) {
      if (error.status === 404) continue;
      throw error;
    }
    if (!CAN_REVIEW.has(level)) continue;
    if (review.state.toUpperCase() === 'CHANGES_REQUESTED') {
      outstandingChanges.push(login);
    } else if (validApproval(review, head, pr.user?.login)) {
      authorized.push({login, review});
    }
  }

  // A later CHANGES_REQUESTED review from any authorized independent person
  // defeats older approvals. This is separate from test/Copilot availability.
  if (outstandingChanges.length) {
    // Do not overwrite a passing status owned by another reviewer system (for
    // example, Copilot or Gemini). Update pending gates or our own human gate.
    if (gate.state !== 'success' ||
        (gate.description || '').startsWith('Independent human critical approval')) {
      await github.rest.repos.createCommitStatus({
        owner, repo, sha: head, context: 'klyvex/critical-review', state: 'failure',
        description: 'Independent reviewer requested changes; review required',
      });
    }
    core.notice('Qualified reviewer(s) requested changes; critical gate rejected');
    return;
  }
  if (authorized.length === 0) {
    // Genuine approval dismissal or loss of permission must revoke an earlier
    // green human-only gate. Never revoke an unrelated Copilot-origin status.
    if (gate.state === 'success' &&
        (gate.description || '').startsWith('Independent human critical approval')) {
      await github.rest.repos.createCommitStatus({
        owner, repo, sha: head, context: 'klyvex/critical-review', state: 'pending',
        description: 'No current independent human approval; review required',
      });
    }
    core.notice('No qualified current-head independent human approval');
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

  // The PR may change while CI or review threads are being inspected.
  const freshPr = (await github.rest.pulls.get({owner, repo, pull_number: number})).data;
  if (freshPr.head?.sha !== head || freshPr.draft || freshPr.state !== 'open' ||
      freshPr.base?.ref !== freshPr.base?.repo?.default_branch) {
    core.setFailed('PR head/base/state changed during verification');
    return;
  }
  // Re-read decisions to prevent a late security objection from being ignored.
  const latestReviews = await github.paginate(github.rest.pulls.listReviews, {
    owner, repo, pull_number: number, per_page: 100,
  });
  const latest = latestEffectiveDecisions(latestReviews, pr.user?.login);
  let freshlyBlocked = false;
  for (const review of latest) {
    if (review.state.toUpperCase() !== 'CHANGES_REQUESTED') continue;
    let permission;
    try {
      permission = (await github.rest.repos.getCollaboratorPermissionLevel({
        owner, repo, username: review.user.login,
      })).data.permission;
    } catch (error) {
      if (error.status === 404) continue;
      throw error;
    }
    if (CAN_REVIEW.has(permission)) freshlyBlocked = true;
  }
  const stillAuthorized = authorized.filter(({login}) => latest.some(r =>
    r.user?.login?.toLowerCase() === login.toLowerCase() &&
    validApproval(r, head, pr.user?.login)));
  if (freshlyBlocked || stillAuthorized.length === 0) {
    // Revoke a previously-issued human-review success before failing. This closes
    // the stale-green window when a late objection or dismissal appears while
    // CI/review evidence is being inspected. Never overwrite unrelated Copilot
    // status descriptions.
    if (gate.state === 'success' &&
        (gate.description || '').startsWith('Independent human critical approval')) {
      await github.rest.repos.createCommitStatus({
        owner, repo, sha: head, context: 'klyvex/critical-review',
        state: freshlyBlocked ? 'failure' : 'pending',
        description: freshlyBlocked ?
          'Independent reviewer requested changes; review required' :
          'No current independent human approval; review required',
      });
    }
    core.setFailed('Reviewer decision changed while verifying; repeat independent review');
    return;
  }
  // Permission may be revoked while CI and review threads are being checked.
  // Revalidate the selected approving collaborator immediately before success.
  // Revalidate every still-valid exact-head approver and select one that
  // retains write/maintain/admin permission. A dismissed or permission-revoked
  // first approver must not block a separate valid approver.
  let reviewer = null;
  for (const candidate of stillAuthorized) {
    let permission;
    try {
      permission = (await github.rest.repos.getCollaboratorPermissionLevel({
        owner, repo, username: candidate.login,
      })).data.permission;
    } catch (error) {
      if (error.status === 404) continue;
      throw error;
    }
    if (CAN_REVIEW.has(permission)) {
      reviewer = candidate.login;
      break;
    }
  }
  if (!reviewer) {
    // Permission loss is another stale-green boundary: revoke a prior human-only
    // success before failing, while leaving unrelated Copilot-origin statuses intact.
    if (gate.state === 'success' &&
        (gate.description || '').startsWith('Independent human critical approval')) {
      await github.rest.repos.createCommitStatus({
        owner, repo, sha: head, context: 'klyvex/critical-review', state: 'pending',
        description: 'No current authorized approver retains repository permission; review required',
      });
    }
    core.setFailed('No independent approver retained repository write permission during verification');
    return;
  }

  // Re-read the PR head immediately before publishing success. This closes the
  // final race where the branch advances after the earlier freshness check.
  const finalPr = (await github.rest.pulls.get({owner, repo, pull_number: number})).data;
  if (finalPr.head?.sha !== head || finalPr.draft || finalPr.state !== 'open' ||
      finalPr.base?.ref !== finalPr.base?.repo?.default_branch ||
      finalPr.head?.repo?.full_name?.toLowerCase() !== (owner + '/' + repo).toLowerCase()) {
    core.setFailed('PR head/base/state changed immediately before critical status publication');
    return;
  }

  // Revalidate the exact-head required checks immediately before publishing
  // success. This closes the last race where a required check changes after the
  // earlier evidence read but before the green critical status is written.
  const finalChecks = (await github.rest.checks.listForRef({
    owner, repo, ref: head, per_page: 100, filter: 'latest',
  })).data;
  if (finalChecks.total_count > 100) throw new Error('Final check-run set exceeds audited page');
  const finalEvidence = checkEvidence(finalChecks.check_runs || [], required);
  if (!finalEvidence.pass) {
    core.setFailed('Required exact-head checks changed immediately before critical status publication');
    return;
  }

  // Re-read review threads immediately before publishing success. A new
  // unresolved thread can appear after the earlier audit and must block the
  // independent critical-review status just like an exact-head check change.
  const finalOpenThreads = await unresolvedReviewThreads(github, owner, repo, number);
  if (finalOpenThreads !== 0) {
    core.setFailed('Unresolved review threads appeared immediately before critical status publication');
    return;
  }

  // Re-read review decisions immediately before publishing success. A new
  // authorized CHANGES_REQUESTED or dismissal can arrive after the final
  // thread/check audits and must invalidate the selected approval.
  const finalReviews = await github.paginate(github.rest.pulls.listReviews, {
    owner, repo, pull_number: number, per_page: 100,
  });
  const finalDecisions = latestEffectiveDecisions(finalReviews, pr.user?.login);
  const finalChanges = [];
  let finalMatched = false;
  for (const review of finalDecisions) {
    let permission;
    try {
      permission = (await github.rest.repos.getCollaboratorPermissionLevel({
        owner, repo, username: review.user.login,
      })).data.permission;
    } catch (error) {
      if (error.status === 404) continue;
      throw error;
    }
    if (!CAN_REVIEW.has(permission)) continue;
    if (review.state.toUpperCase() === 'CHANGES_REQUESTED') {
      finalChanges.push(review.user.login);
    } else if (review.user.login.toLowerCase() === reviewer.toLowerCase() &&
               validApproval(review, head, pr.user?.login)) {
      finalMatched = true;
    }
  }
  if (finalChanges.length || !finalMatched) {
    core.setFailed('Reviewer decision changed immediately before critical status publication');
    return;
  }

  // Re-read the exact PR head after the final review-decision audit. A branch
  // update between the last freshness check and status publication must fail closed.
  const publicationPr = (await github.rest.pulls.get({owner, repo, pull_number: number})).data;
  if (publicationPr.head?.sha !== head || publicationPr.draft || publicationPr.state !== 'open' ||
      publicationPr.base?.ref !== publicationPr.base?.repo?.default_branch ||
      publicationPr.head?.repo?.full_name?.toLowerCase() !== (owner + '/' + repo).toLowerCase()) {
    core.setFailed('PR head/base/state changed immediately before critical status publication');
    return;
  }

  // The independent reviewer is not the PR author, has write access,
  // approved this exact SHA, and all current mandatory checks are green.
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
module.exports._test = {checkEvidence, runTimestamp, validApproval, decisionTimestamp, latestEffectiveDecisions, CAN_REVIEW, REQUIRED, CLI};
