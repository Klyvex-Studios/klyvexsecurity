// SPDX-License-Identifier: MPL-2.0
/**
 * Bounded, client-side public GitHub repository quick-scanner.
 * Mirrors Klyvex CodeGuard v0.1 Git hygiene and AppSec sink checks directly
 * from the visitor's browser using public GitHub APIs with fail-closed redaction.
 */

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface WebScanFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: FindingSeverity;
  category: string;
  path: string;
  line: number;
  summary: string;
  evidence: '<redacted>';
  remediation: string;
  blobUrl: string;
}

export interface RepoScanSummary {
  owner: string;
  repo: string;
  branch: string;
  description: string;
  stars: number;
  language: string;
  totalTreeEntries: number;
  sourceFilesInspected: number;
  manifestsDetected: string[];
  findings: WebScanFinding[];
  scannedAt: string;
  truncatedTree: boolean;
}

export interface ParsedGitHubRepo {
  owner: string;
  repo: string;
}

const VALID_SEGMENT = /^[A-Za-z0-9_.-]{1,100}$/;
const MAX_SOURCE_FILES = 18;
const MAX_FILE_BYTES = 65536;

export function parseGitHubRepoInput(raw: string): ParsedGitHubRepo | null {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return null;

  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      if (parsed.hostname.toLowerCase() !== 'github.com' && parsed.hostname.toLowerCase() !== 'www.github.com') {
        return null;
      }
      candidate = parsed.pathname.replace(/^\/+/, '');
    } catch {
      return null;
    }
  } else if (/^(?:www\.)?github\.com\//i.test(candidate)) {
    candidate = candidate.replace(/^(?:www\.)?github\.com\//i, '');
  }

  const parts = candidate.split('/').filter(Boolean);
  if (parts.length < 2) return null;

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');
  if (!VALID_SEGMENT.test(owner) || !VALID_SEGMENT.test(repo)) return null;
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..') return null;

  return { owner, repo };
}

const SKIP_DIR_RE =
  /(?:^|\/)(?:node_modules|vendor|dist|build|coverage|\.git|\.semgrep|tests?|__tests__|spec|fixtures|testdata|vulnerable|examples?)\//i;

const TEST_FILE_RE =
  /(?:^|\/)(?:test_[^/]+\.py|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?|[^/]+Test\.php)$/i;

const SENSITIVE_NAME_RE =
  /(?:^|\/)(?:\.env(?:\.(?:local|prod|production|staging|dev))?|id_rsa|id_ed25519|credentials\.json|[^/]+\.(?:pem|key|p12|pfx|sql|dump|sqlite3?))$/i;

const SAFE_ENV_EXAMPLE_RE = /\.(?:example|sample|template|dist)$/i;

const SOURCE_EXT_RE = /\.(?:php|phtml|js|mjs|cjs|jsx|ts|tsx|py)$/i;

const MANIFEST_NAMES = new Set([
  'package.json',
  'package-lock.json',
  'composer.json',
  'composer.lock',
  'pyproject.toml',
  'requirements.txt',
  'poetry.lock',
  'go.mod',
  'cargo.toml',
  'gemfile',
]);

// Patterns constructed cleanly to match Klyvex CodeGuard AppSec Sink detectors
const TLS_CHECKS: Array<{ re: RegExp; summary: string }> = [
  {
    re: new RegExp('NODE_TLS_' + 'REJECT_UNAUTHORIZED\\s*=\\s*[\'"]?0[\'"]?'),
    summary: 'Node TLS certificate validation disabled via environment override',
  },
  {
    re: new RegExp('reject' + 'Unauthorized\\s*:\\s*false\\b'),
    summary: 'TLS certificate validation flag explicitly set to false',
  },
  {
    re: new RegExp('CURLOPT_SSL_' + 'VERIFYPEER\\s*,\\s*(?:false|0)\\b', 'i'),
    summary: 'cURL SSL peer verification disabled',
  },
  {
    re: new RegExp('[\'"]verify[\'"]\\s*=>\\s*false\\b'),
    summary: 'PHP HTTP client TLS verification disabled',
  },
  {
    re: new RegExp('\\b(?:requests|httpx)\\.[a-z_]+\\([^)\\n]*\\bverify\\s*=\\s*False\\b'),
    summary: 'Python HTTP client TLS verification disabled',
  },
];

const LOCALHOST_RE = /\b(?:localhost|127\.0\.0\.1|::1)\b/i;

const CORS_WILDCARD_RE = new RegExp(
  '(?:Access-Control-Allow-Origin[\'":\\s=]+\\*|\\borigin\\s*:\\s*[\'"]\\*[\'"]|[\'"]allowed_origins[\'"]\\s*=>\\s*\\[\\s*[\'"]\\*[\'"]\\s*\\])',
  'i'
);
const CORS_CREDS_RE = new RegExp(
  '(?:Access-Control-Allow-Credentials[\'":\\s=]+true|\\bcredentials\\s*:\\s*true\\b|[\'"]supports_credentials[\'"]\\s*=>\\s*true\\b)',
  'i'
);

const PHP_UNSERIALIZE_RE = new RegExp(
  '\\bun' + 'serialize\\s*\\(\\s*(?:base64_decode\\s*\\(\\s*)?(?:\\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\\b|\\$request->|file_get_contents\\s*\\(\\s*[\'"]php://input[\'"])'
);
const PY_PICKLE_RE = new RegExp('\\bpic' + 'kle\\.loads?\\s*\\(');
const PY_YAML_LOAD_RE = new RegExp(
  '\\bya' + 'ml\\.load\\s*\\((?![^)\\n]*\\bLoader\\s*=\\s*(?:yaml\\.)?(?:SafeLoader|CSafeLoader)\\b)'
);

const WEAK_PRNG_RE = new RegExp(
  '\\b[a-z_]*?(?:token|secret|otp|pin|csrf|reset_?code|api_?key|nonce|salt|session_?id|auth_?code)[a-z0-9_]*\\b\\s*=\\s*[^;\\n]{0,80}\\b(?:Math\\.random|mt_rand|rand|uniqid)\\s*\\(',
  'i'
);
const WEAK_HASH_RE = new RegExp(
  '\\b(?:md5|sha1)\\s*\\(\\s*(?:\\$_(?:POST|GET|REQUEST)\\s*\\[[^\\]]*(?:pass|pwd)[^\\]]*\\]|\\$(?:password|passwd|pwd)\\b)',
  'i'
);

const RAW_ORM_RE = new RegExp(
  '(?:DB::raw|->whereRaw|->selectRaw|->orderByRaw|\\$wpdb->query|sequelize\\.query|prisma\\.\\$queryRawUnsafe)\\s*\\(\\s*(?:["\'][^"\'\\n]*(?:\\$[A-Za-z_]|(?<!\\\\)\\$\\{)|`[^`\\n]*\\$\\{|["\'][^"\'\\n]*["\']\\s*(?:\\.|\\+)\\s*(?:\\$|req\\.|request\\.))'
);

function stripCommentsPreserveLines(content: string, isPython: boolean): string {
  if (isPython) {
    return content.replace(/#[^\n]*/g, (m) => ' '.repeat(m.length));
  }
  return content
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:\\])\/\/[^\n]*/g, (_m, prefix: string) => prefix);
}

export function scanSourceContent(
  content: string,
  relPath: string,
  blobBaseUrl: string
): WebScanFinding[] {
  const findings: WebScanFinding[] = [];
  const isPython = relPath.toLowerCase().endsWith('.py');
  const cleaned = stripCommentsPreserveLines(content, isPython);
  const lines = cleaned.split(/\r?\n/);

  const push = (
    ruleId: string,
    title: string,
    severity: FindingSeverity,
    category: string,
    line: number,
    summary: string,
    remediation: string
  ) => {
    findings.push({
      id: `${ruleId}-${relPath}-${line}`,
      ruleId,
      title,
      severity,
      category,
      path: relPath,
      line,
      summary,
      evidence: '<redacted>',
      remediation,
      blobUrl: `${blobBaseUrl}/${relPath}#L${line}`,
    });
  };

  let corsWildcardLine: number | null = null;
  let corsCredsLine: number | null = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineText = lines[idx];
    const lineNo = idx + 1;

    if (!LOCALHOST_RE.test(lineText)) {
      for (const check of TLS_CHECKS) {
        if (check.re.test(lineText)) {
          push(
            'KLY-TLS-001',
            'TLS certificate verification explicitly disabled',
            'high',
            'transport-security',
            lineNo,
            check.summary,
            'Remove TLS verification bypass flags and configure a valid CA bundle.'
          );
          break;
        }
      }
    }

    if (corsWildcardLine === null && CORS_WILDCARD_RE.test(lineText)) {
      corsWildcardLine = lineNo;
    }
    if (corsCredsLine === null && CORS_CREDS_RE.test(lineText)) {
      corsCredsLine = lineNo;
    }

    if (PHP_UNSERIALIZE_RE.test(lineText) || PY_PICKLE_RE.test(lineText) || PY_YAML_LOAD_RE.test(lineText)) {
      push(
        'KLY-DESER-001',
        'Unsafe deserialization on untrusted or unguarded data',
        'critical',
        'deserialization',
        lineNo,
        'Dangerous native deserializer invocation detected in application code.',
        'Replace unserialize(), pickle.load(s), and unguarded yaml.load() with strict JSON or yaml.safe_load().'
      );
    }

    if (WEAK_PRNG_RE.test(lineText) || WEAK_HASH_RE.test(lineText)) {
      push(
        'KLY-CRYPTO-001',
        'Weak PRNG or broken password hash in security-sensitive context',
        'medium',
        'cryptography',
        lineNo,
        'Non-CSPRNG token generator or unsalted MD5/SHA-1 password hashing detected.',
        'Use crypto.randomBytes(), random_bytes(), or secrets.token_urlsafe(), and Argon2id/bcrypt for passwords.'
      );
    }

    if (RAW_ORM_RE.test(lineText)) {
      push(
        'KLY-ORM-001',
        'Raw ORM/SQL method receives interpolated or concatenated input',
        'high',
        'sql-injection',
        lineNo,
        'Interpolated or concatenated variable passed into raw SQL/ORM execution sink.',
        'Use parameterized bindings (? or :param) or typed ORM query builders with allowlisted column names.'
      );
    }
  }

  if (corsWildcardLine !== null && corsCredsLine !== null) {
    const lineNo = Math.min(corsWildcardLine, corsCredsLine);
    push(
      'KLY-CORS-001',
      'Wildcard CORS origin configured alongside credentials',
      'high',
      'cors-security',
      lineNo,
      'Wildcard CORS origin and credentialed requests detected in the same module.',
      'Replace wildcard * CORS origins with an explicit allowlist of trusted HTTPS origins.'
    );
  }

  return findings;
}

interface GitHubTreeItem {
  path: string;
  type: 'blob' | 'tree' | string;
  size?: number;
}

export async function runPublicGitHubScan(
  repoInput: string,
  onProgress: (step: string) => void
): Promise<RepoScanSummary> {
  const parsed = parseGitHubRepoInput(repoInput);
  if (!parsed) {
    throw new Error('Enter a valid public GitHub repository URL (e.g. https://github.com/owner/repo) or owner/repo.');
  }

  const { owner, repo } = parsed;
  onProgress(`Resolving repository metadata for ${owner}/${repo}...`);

  const metaRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
    headers: { Accept: 'application/vnd.github+json' },
  });

  if (metaRes.status === 404) {
    throw new Error(`Repository ${owner}/${repo} was not found or is private. Browser scans support public repositories only.`);
  }
  if (metaRes.status === 403) {
    throw new Error('GitHub public API rate limit reached from this IP (60 requests/hour). Run "pip install klyvex-codeguard && klyvex scan" locally with zero rate limits.');
  }
  if (!metaRes.ok) {
    throw new Error(`GitHub API returned HTTP ${metaRes.status} while loading repository metadata.`);
  }

  const meta = (await metaRes.json()) as {
    default_branch?: string;
    description?: string | null;
    stargazers_count?: number;
    language?: string | null;
  };
  const branch = meta.default_branch || 'main';
  const blobBaseUrl = `https://github.com/${owner}/${repo}/blob/${encodeURIComponent(branch)}`;

  onProgress(`Fetching bounded file tree for branch "${branch}"...`);
  const treeRes = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
    { headers: { Accept: 'application/vnd.github+json' } }
  );
  if (!treeRes.ok) {
    throw new Error(`Unable to read repository file tree (HTTP ${treeRes.status}).`);
  }

  const treeData = (await treeRes.json()) as { tree?: GitHubTreeItem[]; truncated?: boolean };
  const blobs = (treeData.tree || []).filter((item) => item.type === 'blob');

  const findings: WebScanFinding[] = [];
  const manifestsDetected: string[] = [];
  let hasRootGitignore = false;

  onProgress(`Checking Git hygiene across ${blobs.length} tracked files...`);
  for (const item of blobs) {
    const p = item.path;
    const base = p.split('/').pop()?.toLowerCase() || '';

    if (p === '.gitignore') {
      hasRootGitignore = true;
    }
    if (MANIFEST_NAMES.has(base) && !SKIP_DIR_RE.test(p)) {
      manifestsDetected.push(p);
    }

    if (
      SENSITIVE_NAME_RE.test(p) &&
      !SAFE_ENV_EXAMPLE_RE.test(p) &&
      !SKIP_DIR_RE.test(p) &&
      !TEST_FILE_RE.test(p)
    ) {
      findings.push({
        id: `KLY-GIT-001-${p}`,
        ruleId: 'KLY-GIT-001',
        title: 'Git-tracked sensitive artifact path',
        severity: 'high',
        category: 'git-metadata',
        path: p,
        line: 1,
        summary: `Sensitive artifact "${base}" appears tracked in Git history.`,
        evidence: '<redacted>',
        remediation: 'Remove from Git tracking (git rm --cached), add to .gitignore, and rotate any exposed credentials immediately.',
        blobUrl: `${blobBaseUrl}/${p}`,
      });
    }
  }

  if (!hasRootGitignore) {
    findings.push({
      id: 'KLY-GIT-002-root',
      ruleId: 'KLY-GIT-002',
      title: 'Missing root .gitignore coverage for secret artifacts',
      severity: 'medium',
      category: 'git-ignore-policy',
      path: '.gitignore',
      line: 1,
      summary: 'Repository root does not contain a .gitignore file protecting .env and private keys.',
      evidence: '<redacted>',
      remediation: 'Add a root .gitignore ignoring .env, .env.*, *.pem, *.key, *.p12, and database dumps.',
      blobUrl: `https://github.com/${owner}/${repo}`,
    });
  }

  const candidateSources = blobs
    .filter((item) => {
      const size = item.size ?? 0;
      if (size <= 0 || size > MAX_FILE_BYTES) return false;
      if (!SOURCE_EXT_RE.test(item.path)) return false;
      if (SKIP_DIR_RE.test(item.path) || TEST_FILE_RE.test(item.path)) return false;
      return true;
    })
    .sort((a, b) => {
      const score = (pathStr: string) => {
        if (/(?:auth|login|api|route|controller|server|app|config|db|sql|http|client)/i.test(pathStr)) return 0;
        if (/^(?:src|app|api|backend|server)\//i.test(pathStr)) return 1;
        return 2;
      };
      return score(a.path) - score(b.path) || a.path.localeCompare(b.path);
    })
    .slice(0, MAX_SOURCE_FILES);

  onProgress(`Inspecting ${candidateSources.length} prioritized source files for AppSec sinks...`);

  const fetchResults = await Promise.allSettled(
    candidateSources.map(async (item) => {
      const encodedPath = item.path.split('/').map(encodeURIComponent).join('/');
      const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${encodedPath}`;
      const res = await fetch(rawUrl);
      if (!res.ok) return [];
      const text = await res.text();
      if (text.length > MAX_FILE_BYTES) return [];
      return scanSourceContent(text, item.path, blobBaseUrl);
    })
  );

  let sourceFilesInspected = 0;
  for (const r of fetchResults) {
    if (r.status === 'fulfilled') {
      sourceFilesInspected += 1;
      findings.push(...r.value);
    }
  }

  const severityOrder: Record<FindingSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    informational: 4,
  };
  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.path.localeCompare(b.path));

  onProgress(`Completed deterministic browser scan (${findings.length} finding${findings.length === 1 ? '' : 's'}).`);

  return {
    owner,
    repo,
    branch,
    description: meta.description || 'Public GitHub repository',
    stars: meta.stargazers_count ?? 0,
    language: meta.language || 'Mixed',
    totalTreeEntries: blobs.length,
    sourceFilesInspected,
    manifestsDetected: manifestsDetected.slice(0, 12),
    findings,
    scannedAt: new Date().toISOString(),
    truncatedTree: Boolean(treeData.truncated),
  };
}
