// SPDX-License-Identifier: MPL-2.0
'use strict';

// Deterministic Codex-style auto-labeler for Klyvex Shield issues and PRs.
// Runs strictly from the trusted default branch; never checks out untrusted PR
// code or interpolates untrusted text into shell commands.

const LABEL_DEFINITIONS = Object.freeze({
  bug: {
    color: 'd73a4a',
    description: 'Reproducible defect or unexpected failure',
  },
  enhancement: {
    color: 'a2eeef',
    description: 'New feature or scoped improvement',
  },
  'security-rule': {
    color: '5319e7',
    description: 'Detection rule proposal, refinement, or rule pack update',
  },
  'false-positive': {
    color: 'fbca04',
    description: 'Incorrect or noisy security finding / incident report',
  },
  security: {
    color: 'b60205',
    description: 'Security boundary, privacy, redaction, or hardening work',
  },
  triage: {
    color: 'ededed',
    description: 'Needs initial maintainer triage',
  },
  codeguard: {
    color: '0052cc',
    description: 'CodeGuard CLI, watch mode, or static scanners',
  },
  'runtime:php': {
    color: '4f5d95',
    description: 'PHP Shield Runtime (runtime/php)',
  },
  'runtime:node': {
    color: '339933',
    description: 'Node.js Shield Runtime (runtime/node)',
  },
  intelligence: {
    color: '0e8a16',
    description: 'Offline dependency advisory bundles and intelligence schemas',
  },
  'back-to-sender': {
    color: '1d76db',
    description: 'Passive Back to Sender defensive analysis layer',
  },
  specification: {
    color: '6f42c1',
    description: 'Shared Draft 2020-12 JSON schemas and representative examples',
  },
  documentation: {
    color: '0075ca',
    description: 'Documentation, policies, guides, and release readiness docs',
  },
  ci: {
    color: 'bfdadc',
    description: 'GitHub Actions workflows, CI scripts, and quality gates',
  },
  tests: {
    color: 'c2e0c6',
    description: 'Automated unit, parity, validation, or regression tests',
  },
  'size/S': {
    color: '0e8a16',
    description: 'Small pull request (<= 100 changed lines)',
  },
  'size/M': {
    color: 'fbca04',
    description: 'Medium pull request (101–500 changed lines)',
  },
  'size/L': {
    color: 'd93f0b',
    description: 'Large pull request (> 500 changed lines)',
  },
});

const SIZE_LABELS = Object.freeze(['size/S', 'size/M', 'size/L']);

const ISSUE_RULES = Object.freeze([
  {
    label: 'bug',
    patterns: [
      /\[bug\]/i,
      /\bbug\b/i,
      /\bcrash(?:es|ed|ing)?\b/i,
      /\btraceback\b/i,
      /\bregression\b/i,
      /\bsteps to reproduce\b/i,
    ],
  },
  {
    label: 'enhancement',
    patterns: [
      /\[feature\]/i,
      /\bfeature request\b/i,
      /\benhancement\b/i,
      /\bproposed solution\b/i,
      /\bproblem statement\b/i,
    ],
  },
  {
    label: 'security-rule',
    patterns: [
      /\[rule\]/i,
      /\bsecurity rule\b/i,
      /\brule proposal\b/i,
      /\btarget rule id\b/i,
      /\bkly-[a-z0-9]+-[0-9]{3}\b/i,
    ],
  },
  {
    label: 'false-positive',
    patterns: [
      /\[fp\]/i,
      /\bfalse[\s-]positive\b/i,
      /\bincorrectly flagged\b/i,
      /\bwhy this case is safe\b/i,
    ],
  },
  {
    label: 'security',
    patterns: [
      /\bsecurity\b/i,
      /\bsecret(?:s)?\s+leak/i,
      /\bredact(?:ion|ed)\b/i,
      /\bsql\s*injection\b/i,
      /\bpath\s*traversal\b/i,
      /\bcsrf\b/i,
      /\bxss\b/i,
      /\bcve-[0-9]{4}-[0-9]+\b/i,
      /\bfail[\s-]closed\b/i,
    ],
  },
  {
    label: 'codeguard',
    patterns: [
      /\bcodeguard\b/i,
      /\bklyvex\s+(?:scan|dev|staged|ci)\b/i,
      /\.klyvex\.toml\b/i,
      /\bwatch mode\b/i,
      /\bcodeguard\/scanners\b/i,
    ],
  },
  {
    label: 'runtime:php',
    patterns: [
      /\bphp\s+(?:shield\s+)?runtime\b/i,
      /\bruntime\/php\b/i,
      /\bshield-runtime-php\b/i,
      /\bcomposer\.json\b/i,
      /\blaravel\b/i,
    ],
  },
  {
    label: 'runtime:node',
    patterns: [
      /\bnode(?:\.js)?\s+(?:shield\s+)?runtime\b/i,
      /\bruntime\/node\b/i,
      /\bshield-runtime-node\b/i,
      /\bexpress\b/i,
    ],
  },
  {
    label: 'intelligence',
    patterns: [
      /\bdependency\s+intelligence\b/i,
      /\badvisor(?:y|ies)\b/i,
      /\bintelligence\//i,
      /\bosv\b/i,
      /\bghsa\b/i,
      /\bkly-dep-[0-9]{3}\b/i,
    ],
  },
  {
    label: 'back-to-sender',
    patterns: [
      /\bback[\s_-]to[\s_-]sender\b/i,
      /\breplay\s+plan\b/i,
      /\bevidence\s+bundle\b/i,
    ],
  },
  {
    label: 'documentation',
    patterns: [
      /\bdocumentation\b/i,
      /\bdocs\//i,
      /\breadme\.md\b/i,
      /\bcontributing\.md\b/i,
      /\brelease[\s_-]process\b/i,
      /\bci\s*&\s*docs\b/i,
    ],
  },
  {
    label: 'ci',
    patterns: [
      /\bgithub\s+actions\b/i,
      /\.github\/workflows\b/i,
      /\bworkflow\b/i,
      /\bzizmor\b/i,
      /\bsemgrep\b/i,
      /\bauto-label\b/i,
      /\bci\s*&\s*docs\b/i,
    ],
  },
]);

const PR_PATH_RULES = Object.freeze([
  { label: 'codeguard', pattern: /^(?:codeguard\/|pyproject\.toml$)/ },
  { label: 'runtime:php', pattern: /^runtime\/php\// },
  { label: 'runtime:node', pattern: /^runtime\/node\// },
  { label: 'intelligence', pattern: /^intelligence\// },
  { label: 'back-to-sender', pattern: /(?:^|\/)back[_-]to[_-]sender/i },
  { label: 'specification', pattern: /^specification\// },
  {
    label: 'documentation',
    pattern: /^(?:docs\/|README\.md$|CONTRIBUTING\.md$|SECURITY\.md$|LICENSE$)/,
  },
  { label: 'ci', pattern: /^(?:\.github\/|\.semgrep\/|scripts\/)/ },
  {
    label: 'tests',
    pattern: /(?:^tests\/|^codeguard\/tests\/|^runtime\/(?:php|node)\/tests\/|\.test\.cjs$)/,
  },
]);

const MAX_TEXT_INSPECTED = 16384;

function sanitizeMessage(error) {
  const raw = error && typeof error.message === 'string' ? error.message : 'Unknown GitHub API error';
  return raw.replace(/[\r\n\x00-\x1f]+/g, ' ').slice(0, 160);
}

function normalizeLabelNames(labels) {
  if (!Array.isArray(labels)) return [];
  const names = [];
  for (const item of labels) {
    if (typeof item === 'string' && item.trim()) {
      names.push(item.trim());
    } else if (item && typeof item.name === 'string' && item.name.trim()) {
      names.push(item.name.trim());
    }
  }
  return names;
}

function classifyIssue(issue, { action = 'opened' } = {}) {
  const title = typeof issue?.title === 'string' ? issue.title : '';
  const body = typeof issue?.body === 'string' ? issue.body : '';
  const combined = `${title}\n${body}`.slice(0, MAX_TEXT_INSPECTED);
  const existing = new Set(normalizeLabelNames(issue?.labels));
  const desired = new Set();

  for (const rule of ISSUE_RULES) {
    if (rule.patterns.some((pattern) => pattern.test(combined))) {
      desired.add(rule.label);
    }
  }

  // Only auto-apply triage on initial issue creation so manual removal is respected on edit.
  if (action === 'opened' && !existing.has('triage')) {
    desired.add('triage');
  }

  const toAdd = Array.from(desired)
    .filter((label) => !existing.has(label))
    .sort();
  return { toAdd, toRemove: [] };
}

function computeSizeLabel(files) {
  let totalChanges = 0;
  for (const file of files || []) {
    if (Number.isFinite(file?.changes) && file.changes >= 0) {
      totalChanges += file.changes;
    } else {
      const additions = Number.isFinite(file?.additions) && file.additions >= 0 ? file.additions : 0;
      const deletions = Number.isFinite(file?.deletions) && file.deletions >= 0 ? file.deletions : 0;
      totalChanges += additions + deletions;
    }
  }
  if (totalChanges <= 100) return 'size/S';
  if (totalChanges <= 500) return 'size/M';
  return 'size/L';
}

function classifyPullRequestFiles(files, existingLabels = []) {
  const existing = new Set(normalizeLabelNames(existingLabels));
  const desired = new Set();

  for (const file of files || []) {
    const filename = typeof file?.filename === 'string' ? file.filename : '';
    if (!filename) continue;
    for (const rule of PR_PATH_RULES) {
      if (rule.pattern.test(filename)) {
        desired.add(rule.label);
      }
    }
  }

  const sizeLabel = computeSizeLabel(files);
  desired.add(sizeLabel);

  const toAdd = Array.from(desired)
    .filter((label) => !existing.has(label))
    .sort();

  const toRemove = SIZE_LABELS
    .filter((label) => label !== sizeLabel && existing.has(label))
    .sort();

  return { toAdd, toRemove, sizeLabel };
}

async function ensureLabelsExist({ github, owner, repo, labels, core }) {
  if (!labels.length) return [];

  let repoLabels = new Set();
  try {
    const fetched = await github.paginate(github.rest.issues.listLabelsForRepo, {
      owner,
      repo,
      per_page: 100,
    });
    repoLabels = new Set(
      fetched
        .map((item) => (typeof item?.name === 'string' ? item.name.toLowerCase() : ''))
        .filter(Boolean)
    );
  } catch (error) {
    core.warning(`Could not list existing repository labels; will create lazily: ${sanitizeMessage(error)}`);
  }

  const created = [];
  for (const name of labels) {
    if (repoLabels.has(name.toLowerCase())) continue;
    const def = LABEL_DEFINITIONS[name];
    if (!def) continue;
    try {
      await github.rest.issues.createLabel({
        owner,
        repo,
        name,
        color: def.color,
        description: def.description,
      });
      created.push(name);
    } catch (error) {
      if (error?.status === 422) {
        // Race condition or case-insensitive already_exists — safe to ignore.
        continue;
      }
      core.warning(`Failed to ensure label '${name}': ${sanitizeMessage(error)}`);
    }
  }
  return created;
}

async function run({ github, context, core }) {
  const { owner, repo } = context.repo;
  const eventName = context.eventName;
  const action = context.payload?.action || '';

  let issueNumber = null;
  let plan = { toAdd: [], toRemove: [] };

  if (eventName === 'issues') {
    const issue = context.payload?.issue;
    if (!issue || !Number.isSafeInteger(issue.number) || issue.number < 1) {
      core.warning('No valid issue payload present; skipping auto-label.');
      return { skipped: true, added: [], removed: [], created: [] };
    }
    issueNumber = issue.number;
    plan = classifyIssue(issue, { action });
  } else if (eventName === 'pull_request_target' || eventName === 'pull_request') {
    const pr = context.payload?.pull_request;
    if (!pr || !Number.isSafeInteger(pr.number) || pr.number < 1) {
      core.warning('No valid pull_request payload present; skipping auto-label.');
      return { skipped: true, added: [], removed: [], created: [] };
    }
    issueNumber = pr.number;
    let files;
    try {
      files = await github.paginate(github.rest.pulls.listFiles, {
        owner,
        repo,
        pull_number: pr.number,
        per_page: 100,
      });
    } catch (error) {
      core.setFailed(`Unable to list pull request files for #${pr.number}: ${sanitizeMessage(error)}`);
      return { skipped: false, error: true, added: [], removed: [], created: [] };
    }
    plan = classifyPullRequestFiles(files, pr.labels || []);
  } else {
    core.info(`Unsupported event '${String(eventName)}'; skipping auto-label.`);
    return { skipped: true, added: [], removed: [], created: [] };
  }

  const created = await ensureLabelsExist({
    github,
    owner,
    repo,
    labels: plan.toAdd,
    core,
  });

  const removed = [];
  for (const label of plan.toRemove) {
    try {
      await github.rest.issues.removeLabel({
        owner,
        repo,
        issue_number: issueNumber,
        name: label,
      });
      removed.push(label);
    } catch (error) {
      if (error?.status === 404) {
        continue;
      }
      core.warning(`Could not remove stale label '${label}' on #${issueNumber}: ${sanitizeMessage(error)}`);
    }
  }

  let added = [];
  if (plan.toAdd.length > 0) {
    try {
      await github.rest.issues.addLabels({
        owner,
        repo,
        issue_number: issueNumber,
        labels: plan.toAdd,
      });
      added = plan.toAdd.slice();
    } catch (error) {
      core.setFailed(`Unable to apply labels on #${issueNumber}: ${sanitizeMessage(error)}`);
      return { skipped: false, error: true, added: [], removed, created };
    }
  }

  core.info(
    `Auto-label #${issueNumber}: added=[${added.join(', ')}] removed=[${removed.join(', ')}] created=[${created.join(', ')}]`
  );
  return { skipped: false, added, removed, created };
}

run._test = {
  LABEL_DEFINITIONS,
  SIZE_LABELS,
  classifyIssue,
  computeSizeLabel,
  classifyPullRequestFiles,
  ensureLabelsExist,
  sanitizeMessage,
};

module.exports = run;
