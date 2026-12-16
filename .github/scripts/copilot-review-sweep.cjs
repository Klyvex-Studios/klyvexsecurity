'use strict';

// Run only from the default-branch workflow. This script only requests reviews;
// it never changes PR code, approvals, labels, branch protections, or merge state.
const BOT = 'copilot-pull-request-reviewer';
const MARKER = '<!-- klyvex-copilot-review-sweep-v1 -->';
const DAY = 24 * 60 * 60 * 1000;
const INDIVIDUAL_QUOTA_BACKOFF = 7 * DAY;
const GLOBAL_QUOTA_BACKOFF = DAY;
const RECENT_REQUEST_BACKOFF = DAY;
const MAX_PER_RUN = 20;

function isCopilot(login) {
  return /^copilot-pull-request-reviewer(?:\[bot\])?$/i.test(login || '');
}
function isQuotaFailure(body) {
  return /quota|insufficient remaining|unable to review|could not review|review unavailable|not available/i.test(body || '');
}
function newestCopilotReview(reviews) {
  return reviews
    .filter((review) => isCopilot(review.user?.login))
    .sort((a, b) => Date.parse(a.submitted_at || '1970-01-01') - Date.parse(b.submitted_at || '1970-01-01'))
    .at(-1);
}
function isCurrentReview(pr, review) {
  return Boolean(review && !isQuotaFailure(review.body) && review.commit_id === pr.head.sha);
}
function errorString(error) {
  return String(error?.message || 'Unknown GitHub API error').replace(/[\r\n]/g, ' ').slice(0, 160);
}
function parseInputs(env) {
  const mode = env.BATCH_MODE || 'all_open';
  const start = Number(env.BATCH_START_PR || '17');
  const end = Number(env.BATCH_END_PR || '118');
  const maxRequests = Number(env.BATCH_MAX_REQUESTS || '10');
  if (!['all_open', 'range'].includes(mode)
      || ![start, end, maxRequests].every(Number.isSafeInteger)
      || start < 1 || end < start
      || (mode === 'range' && end - start + 1 > MAX_PER_RUN)
      || maxRequests < 1 || maxRequests > MAX_PER_RUN) {
    throw new Error('Invalid review-sweep inputs: mode must be all_open/range, PR range must cover at most 20 numbers; max_requests must be 1-20');
  }
  return {
    mode, start, end, maxRequests,
    dryRun: env.BATCH_DRY_RUN !== 'false',
    onlyQuotaFailed: env.BATCH_ONLY_QUOTA_FAILED === 'true',
  };
}

async function run({github, context, core, env = process.env}) {
  const owner = context.repo.owner;
  const repo = context.repo.repo;
  const now = Date.now();
  const rows = [];
  let requests = 0;
  let blocked = false;
  let error = '';
  let settings;
  try {
    settings = parseInputs(env);
  } catch (cause) {
    core.setFailed(errorString(cause));
    return;
  }

  // Read all open PRs, not just the first GitHub API page. No PR is modified
  // during discovery, so we can check global quota status before requests.
  let all;
  try {
    all = await github.paginate(github.rest.pulls.list, {
      owner, repo, state: 'open', per_page: 100, sort: 'created', direction: 'asc',
    });
  } catch (cause) {
    core.setFailed('Cannot enumerate open PRs: ' + errorString(cause));
    return;
  }
  const prs = all.filter((pr) => settings.mode === 'all_open'
    || (pr.number >= settings.start && pr.number <= settings.end))
    .sort((a, b) => a.number - b.number);
  const candidates = [];
  let mostRecentQuotaAt = 0;

  for (const pr of prs) {
    let reviews;
    try {
      reviews = await github.paginate(github.rest.pulls.listReviews, {
        owner, repo, pull_number: pr.number, per_page: 100,
      });
    } catch (cause) {
      rows.push([String(pr.number), 'ERROR', 'Review lookup failed: ' + errorString(cause)]);
      error = 'Review discovery failed; no review requests made';
      break;
    }
    const latest = newestCopilotReview(reviews);
    if (latest && isQuotaFailure(latest.body)) {
      mostRecentQuotaAt = Math.max(mostRecentQuotaAt, Date.parse(latest.submitted_at || '') || 0);
    }
    if ((pr.requested_reviewers || []).some((reviewer) => isCopilot(reviewer.login))) {
      rows.push([String(pr.number), 'skip', 'Copilot review pending']);
      continue;
    }
    if (isCurrentReview(pr, latest)) {
      rows.push([String(pr.number), 'skip', 'Copilot reviewed this head; human/integration gates remain']);
      continue;
    }
    if (settings.onlyQuotaFailed && (!latest || !isQuotaFailure(latest.body))) {
      rows.push([String(pr.number), 'skip', 'Not a quota-unavailable review']);
      continue;
    }
    if (latest && isQuotaFailure(latest.body)
        && now - (Date.parse(latest.submitted_at || '') || now) < INDIVIDUAL_QUOTA_BACKOFF) {
      rows.push([String(pr.number), 'skip', 'Quota retry cooldown (7 days)']);
      continue;
    }
    candidates.push(pr);
  }

  if (!error && mostRecentQuotaAt && now - mostRecentQuotaAt < GLOBAL_QUOTA_BACKOFF) {
    blocked = true;
    rows.push(['—', 'quota pause', 'A recent Copilot quota/unavailability result exists; automatic requests deferred 24h']);
  }

  // The preview is a read-only dry run. Scheduled runs use a bounded batch
  // and re-check a durable per-PR marker to prevent duplicate requests.
  if (!error && !blocked) {
    for (const pr of candidates) {
      if (requests >= settings.maxRequests) break;
      let comments;
      try {
        comments = await github.paginate(github.rest.issues.listComments, {
          owner, repo, issue_number: pr.number, per_page: 100,
        });
      } catch (cause) {
        error = 'Cannot check recent PR request marker; stopping before review mutation';
        rows.push([String(pr.number), 'ERROR', errorString(cause)]);
        break;
      }
      const existing = comments.find((comment) =>
        comment.user?.login === 'github-actions[bot]'
        && typeof comment.body === 'string' && comment.body.includes(MARKER));
      const markerBody = existing?.body || '';
      const priorHead = markerBody.match(/^Head: ([0-9a-f]{40})$/m)?.[1];
      const priorDate = markerBody.match(/^Requested-At: ([^\r\n]+)$/m)?.[1];
      const attemptedAt = Date.parse(priorDate || '');
      if (priorHead === pr.head.sha
          && Number.isFinite(attemptedAt)
          && now - attemptedAt < RECENT_REQUEST_BACKOFF) {
        rows.push([String(pr.number), 'skip', 'Review requested for current head in the past 24h']);
        continue;
      }
      if (settings.dryRun) {
        rows.push([String(pr.number), 'preview', 'Eligible for one Lite-default review request']);
        requests += 1;
        continue;
      }

      try {
        if (!pr.node_id) throw new Error('Missing pull request GraphQL node ID');
        const response = await github.graphql(
          'mutation($id: ID!) { requestReviewsByLogin(input: { pullRequestId: $id, botLogins: ["copilot-pull-request-reviewer"] }) { pullRequest { number } } }',
          { id: pr.node_id },
        );
        if (response?.requestReviewsByLogin?.pullRequest?.number !== pr.number) {
          throw new Error('GraphQL did not confirm the target pull request');
        }
      } catch (cause) {
        error = 'Copilot review request rejected; remaining requests not attempted';
        rows.push([String(pr.number), 'ERROR', errorString(cause)]);
        break;
      }
      requests += 1;
      rows.push([String(pr.number), 'requested', 'GraphQL accepted request; Copilot review result pending verification']);

      const body = [
        MARKER,
        '### Klyvex Copilot review sweep checkpoint',
        'Head: ' + pr.head.sha,
        'Requested-At: ' + new Date(now).toISOString(),
        'Automated request submitted. This does NOT mean Copilot finished a review.',
        'Quota/unavailability, human/critical review, full-model integration and false-positive testing remain gates.',
      ].join('\n');
      try {
        if (existing) {
          await github.rest.issues.updateComment({
            owner, repo, comment_id: existing.id, body,
          });
        } else {
          await github.rest.issues.createComment({
            owner, repo, issue_number: pr.number, body,
          });
        }
      } catch (cause) {
        error = 'Request made but durable checkpoint write failed; stop to avoid duplicate re-requests';
        rows.push([String(pr.number), 'ERROR', errorString(cause)]);
        break;
      }
    }
  }

  await core.summary
    .addHeading('Klyvex Copilot review sweep')
    .addRaw('Mode: ' + settings.mode + '; open candidates: ' + prs.length
      + '; max requests: ' + settings.maxRequests + '; dry-run: ' + settings.dryRun + '\n')
    .addRaw('Requested/previewed this run: ' + requests
      + '; quota circuit breaker: ' + blocked + '\n')
    .addRaw('Copilot effort inherits the configured Lite default. Review requests are not approvals.\n')
    .addTable([
      [
        { data: 'PR', header: true },
        { data: 'Result', header: true },
        { data: 'Reason', header: true },
      ],
      ...rows.slice(0, 300),
    ])
    .write();

  if (error) core.setFailed(error);
}

module.exports = run;
module.exports._test = {
  isCopilot, isQuotaFailure, newestCopilotReview, isCurrentReview, parseInputs,
};
