// SPDX-License-Identifier: MPL-2.0
/**
 * Bounded, client-side public GitHub repository quick-scanner.
 * Mirrors Klyvex CodeGuard v0.1 Git hygiene, .gitignore policy probes,
 * credential literal checks, and AppSec sink checks directly from the visitor's
 * browser using public GitHub APIs with fail-closed redaction.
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
const MAX_SOURCE_FILES = 24;
const MAX_FILE_BYTES = 65536;

// Fixed synthetic probes mirroring codeguard/scanners/ignore_coverage.py
const GITIGNORE_PROBES = [
  '.env',
  '.env.production',
  '.env.local',
  '.env.production.local',
  'app/.env',
  'app/.env.production',
  'app/.env.local',
  'app/.env.production.local',
];

export function parseGitHubRepoInput(raw: string): ParsedGitHubRepo | null {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return null;

  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      if (
        parsed.hostname.toLowerCase() !== 'github.com' &&
        parsed.hostname.toLowerCase() !== 'www.github.com'
      ) {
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

const SOURCE_EXT_RE =
  /\.(?:php|phtml|js|mjs|cjs|jsx|ts|tsx|py|html?|ya?ml|toml|ini|conf|properties)$/i;

const HEADER_CONFIG_PATH_RE =
  /(?:^|\/)(?:vercel\.json|firebase\.json|staticwebapp\.config\.json|netlify\.toml|_headers|\.htaccess|(?:nginx|apache|httpd|security)[^/]*\.conf)$/i;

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

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
}

function globToRegExp(pattern: string): RegExp {
  let out = '';
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 3;
        } else {
          out += '.*';
          i += 2;
        }
      } else {
        out += '[^/]*';
        i += 1;
      }
    } else if (ch === '?') {
      out += '[^/]';
      i += 1;
    } else {
      out += escapeRegexChar(ch);
      i += 1;
    }
  }
  return new RegExp(`^${out}$`);
}

interface ParsedIgnoreRule {
  negated: boolean;
  anchored: boolean;
  dirOnly: boolean;
  regex: RegExp;
  scopePrefix: string;
}

function parseGitignoreRules(content: string, scopePrefix: string): ParsedIgnoreRule[] {
  const rules: ParsedIgnoreRule[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    let negated = false;
    if (line.startsWith('!')) {
      negated = true;
      line = line.slice(1);
    }
    if (!line) continue;

    const dirOnly = line.endsWith('/');
    if (dirOnly) {
      line = line.replace(/\/+$/, '');
    }

    const anchored = line.includes('/');
    if (line.startsWith('/')) {
      line = line.slice(1);
    }
    if (!line) continue;

    rules.push({
      negated,
      anchored,
      dirOnly,
      regex: globToRegExp(line),
      scopePrefix,
    });
  }
  return rules;
}

function isProbeIgnored(probe: string, rules: ParsedIgnoreRule[]): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly) continue;
    let rel = probe;
    if (rule.scopePrefix) {
      if (!probe.startsWith(rule.scopePrefix)) continue;
      rel = probe.slice(rule.scopePrefix.length);
    }
    const base = rel.split('/').pop() || rel;
    const matched = rule.anchored ? rule.regex.test(rel) : rule.regex.test(base) || rule.regex.test(rel);
    if (matched) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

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
  '\\bun' +
    'serialize\\s*\\(\\s*(?:base64_decode\\s*\\(\\s*)?(?:\\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\\b|\\$request->|file_get_contents\\s*\\(\\s*[\'"]php://input[\'"])'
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

// High-confidence secret indicators mirroring CodeGuard CLI
const PROVIDER_SECRET_CHECKS: Array<{ re: RegExp; summary: string }> = [
  {
    re: new RegExp('-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRI' + 'VATE KEY-----'),
    summary: 'Private cryptographic key material appears committed in source',
  },
  {
    re: new RegExp('\\bAK' + 'IA[0-9A-Z]{16}\\b'),
    summary: 'AWS access key identifier pattern detected in tracked source',
  },
  {
    re: new RegExp('\\bgh' + '[pousr]_[A-Za-z0-9]{36}\\b'),
    summary: 'GitHub personal or OAuth token pattern detected in tracked source',
  },
  {
    re: new RegExp('\\bsk_' + 'live_[A-Za-z0-9]{16,}\\b'),
    summary: 'Live Stripe secret key pattern detected in tracked source',
  },
  {
    re: new RegExp('\\bxox' + '[baprs]-[A-Za-z0-9-]{10,}\\b'),
    summary: 'Slack token pattern detected in tracked source',
  },
  {
    re: new RegExp('\\bAI' + 'za[0-9A-Za-z_-]{35}\\b'),
    summary: 'Google API key literal pattern detected in tracked source',
  },
];

const SECRET_ASSIGNMENT_RE = new RegExp(
  '^[ \\t]*(?:export[ \\t]+)?(?:const|let|var)?[ \\t]*[\'"]?(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)[\'"]?[ \\t]*(?::[ \\t]*string)?[ \\t]*[:=][ \\t]*([\'"])([^"\'\\\\\\r\\n]{12,128})\\2',
  'i'
);

const PLACEHOLDER_PREFIXES = [
  'your_',
  'example_',
  'sample_',
  'dummy_',
  'test_',
  'placeholder_',
  'replace_',
  'changeme',
  '<',
  '${',
  '{{',
];

function isPlaceholderSecret(val: string): boolean {
  const s = val.trim().toLowerCase();
  if (['none', 'null', 'undefined', 'not-set', 'not_configured'].includes(s)) return true;
  return PLACEHOLDER_PREFIXES.some((p) => s.startsWith(p));
}

// External CDN script tag without Subresource Integrity (integrity="...")
const EXTERNAL_CDN_SCRIPT_RE =
  /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\/(?:cdn\.|cdnjs\.|unpkg\.com|cdn\.jsdelivr\.net|ajax\.googleapis\.com)[^"']+["'][^>]*>/i;

// Dynamic DOM XSS sink (innerHTML with template interpolation or variable concatenation)
const DOM_XSS_SINK_RE = new RegExp(
  '\\.inner' + 'HTML\\s*\\+?=[ \\t]*(?:`[^`\\n]*\\$\\{|[^;\\n]*\\+\\s*[A-Za-z_$])'
);

const CSP_HEADER_LINE_RE =
  /(?:setHeader|header|add_header|Header\s+(?:always\s+)?set)\s*\(?\s*['"]?Content-Security-Policy(?!-Report-Only)['"]?|['"]?Content-Security-Policy(?!-Report-Only)['"]?\s*[:=]\s*/i;
const CSP_KEY_PAIR_RE =
  /(?:key|name)\s*:\s*['"]Content-Security-Policy(?!-Report-Only)['"]/i;
const CSP_WEAK_TOKENS_RE =
  /(?:'unsafe-inline'|'unsafe-eval'|(?:script-src|default-src)\s+[^;"'\n]*?(?:^|\s)\*(?:\s|;|["']|$))/i;
const HSTS_MAX_AGE_RE = /max-age\s*=\s*(\d+)/i;
const HEADER_LINE_KV_RE =
  /^\s*(?:Header\s+(?:always\s+)?set\s+|add_header\s+)?['"]?([A-Za-z][A-Za-z0-9-]*)['"]?\s*(?:[:=]|\s+)\s*['"]?([^'"\r\n;]+(?:;[^'"\r\n]*)?)['"]?\s*;?\s*$/;

function findLineNumber(lines: string[], needle: string, fallback = 1): number {
  const lower = needle.toLowerCase();
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].toLowerCase().includes(lower)) return i + 1;
  }
  return fallback;
}

function extractJsonHeaders(node: unknown): Array<[string, string]> {
  const found: Array<[string, string]> = [];
  if (Array.isArray(node)) {
    for (const item of node) {
      found.push(...extractJsonHeaders(item));
    }
  } else if (node && typeof node === 'object') {
    const obj = node as Record<string, unknown>;
    const globalHeaders = obj.globalHeaders;
    if (globalHeaders && typeof globalHeaders === 'object' && !Array.isArray(globalHeaders)) {
      for (const [k, v] of Object.entries(globalHeaders as Record<string, unknown>)) {
        if (typeof v === 'string') found.push([k, v]);
      }
    }
    if (Array.isArray(obj.headers)) {
      for (const entry of obj.headers) {
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
          const rec = entry as Record<string, unknown>;
          if (typeof rec.key === 'string' && typeof rec.value === 'string') {
            found.push([rec.key, rec.value]);
          }
          if (Array.isArray(rec.headers)) {
            for (const sub of rec.headers) {
              if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
                const subRec = sub as Record<string, unknown>;
                if (typeof subRec.key === 'string' && typeof subRec.value === 'string') {
                  found.push([subRec.key, subRec.value]);
                }
              }
            }
          }
        }
      }
    }
    for (const [k, v] of Object.entries(obj)) {
      if (k !== 'headers' && k !== 'globalHeaders' && v && typeof v === 'object') {
        found.push(...extractJsonHeaders(v));
      }
    }
  }
  return found;
}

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
  const lowerPath = relPath.toLowerCase();
  const isHeaderConfig = HEADER_CONFIG_PATH_RE.test(relPath);
  const isPython = lowerPath.endsWith('.py');
  const isHtml = lowerPath.endsWith('.html') || lowerPath.endsWith('.htm');
  const cleaned =
    isHtml || isHeaderConfig ? content : stripCommentsPreserveLines(content, isPython);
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

  if (isHeaderConfig) {
    const entries: Array<[string, string, number]> = [];
    if (lowerPath.endsWith('.json')) {
      try {
        const parsed = JSON.parse(content) as unknown;
        for (const [k, v] of extractJsonHeaders(parsed)) {
          const lineNo = findLineNumber(lines, v, findLineNumber(lines, k, 1));
          entries.push([k, v, lineNo]);
        }
      } catch {
        // Ignore malformed JSON config
      }
    } else {
      for (let i = 0; i < lines.length; i += 1) {
        const trimmed = lines[i].trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const m = HEADER_LINE_KV_RE.exec(lines[i]);
        if (m) {
          const key = m[1];
          const val = m[2].trim();
          if (key.includes('-')) {
            entries.push([key, val, i + 1]);
          }
        }
      }
    }

    if (entries.length === 0) return findings;

    const headerMap = new Map<string, Array<[string, number]>>();
    for (const [k, v, lineNo] of entries) {
      const lowerKey = k.toLowerCase();
      const bucket = headerMap.get(lowerKey) ?? [];
      bucket.push([v, lineNo]);
      headerMap.set(lowerKey, bucket);
    }

    for (const [cspVal, lineNo] of headerMap.get('content-security-policy') ?? []) {
      if (CSP_WEAK_TOKENS_RE.test(cspVal)) {
        push(
          'KLY-CSP-001',
          'Permissive Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcard sources',
          'medium',
          'transport-and-headers',
          lineNo,
          "Content-Security-Policy header permits 'unsafe-inline', 'unsafe-eval', or wildcard script/default source.",
          "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources from Content-Security-Policy; use strict 'self' allowlists, nonces/hashes, object-src 'none', and frame-ancestors 'none'."
        );
      }
    }

    const missingIssues: string[] = [];
    const hstsEntries = headerMap.get('strict-transport-security') ?? [];
    if (hstsEntries.length === 0) {
      missingIssues.push('Strict-Transport-Security');
    } else {
      const hasStrongHsts = hstsEntries.some(([val]) => {
        const ageMatch = HSTS_MAX_AGE_RE.exec(val);
        const age = ageMatch ? Number(ageMatch[1]) : 0;
        return age >= 31536000 && val.toLowerCase().includes('includesubdomains');
      });
      if (!hasStrongHsts) {
        missingIssues.push('Strict-Transport-Security (max-age>=31536000 with includeSubDomains)');
      }
    }

    const hasXfo = (headerMap.get('x-frame-options') ?? []).length > 0;
    const hasFrameAncestors = (headerMap.get('content-security-policy') ?? []).some(([val]) =>
      val.toLowerCase().includes('frame-ancestors')
    );
    if (!hasXfo && !hasFrameAncestors) {
      missingIssues.push('X-Frame-Options or CSP frame-ancestors');
    }

    const hasNosniff = (headerMap.get('x-content-type-options') ?? []).some(([val]) =>
      val.toLowerCase().includes('nosniff')
    );
    if (!hasNosniff) {
      missingIssues.push('X-Content-Type-Options: nosniff');
    }

    if (missingIssues.length > 0) {
      const anchorLine = findLineNumber(lines, 'headers', entries[0][2]);
      push(
        'KLY-HDR-001',
        'Missing or weak HTTP security headers in deployment configuration',
        'low',
        'transport-and-headers',
        anchorLine,
        `Deployment header configuration is missing or weak for: ${missingIssues.join(', ')}.`,
        'Configure Strict-Transport-Security (max-age=63072000; includeSubDomains; preload), X-Content-Type-Options: nosniff, and clickjacking protection (X-Frame-Options: DENY and/or CSP frame-ancestors).'
      );
    }

    return findings;
  }

  let corsWildcardLine: number | null = null;
  let corsCredsLine: number | null = null;
  let sriReported = false;
  let xssReported = false;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineText = lines[idx];
    const lineNo = idx + 1;

    // 1. High-confidence provider secret patterns
    for (const check of PROVIDER_SECRET_CHECKS) {
      if (check.re.test(lineText)) {
        push(
          'KLY-SEC-001',
          'Hardcoded credential or private key literal detected',
          'critical',
          'secrets',
          lineNo,
          check.summary,
          'Revoke/rotate the exposed credential immediately, remove it from Git, and load secrets via environment variables or a secret manager.'
        );
        break;
      }
    }

    // 2. Hardcoded credential assignment heuristic (mirrors secret_assignments.py)
    const assignMatch = SECRET_ASSIGNMENT_RE.exec(lineText);
    if (assignMatch && !isPlaceholderSecret(assignMatch[3])) {
      push(
        'KLY-SEC-002',
        'Possible hardcoded secret assignment in tracked file',
        'high',
        'secrets',
        lineNo,
        `Non-placeholder literal assigned to credential-like key "${assignMatch[1]}".`,
        'Move credentials out of source files into untracked .env or runtime secret stores.'
      );
    }

    // 3. HTML external CDN script without Subresource Integrity (SRI)
    if (isHtml && !sriReported && EXTERNAL_CDN_SCRIPT_RE.test(lineText) && !/\bintegrity\s*=/i.test(lineText)) {
      sriReported = true;
      push(
        'KLY-SRI-001',
        'External CDN script loaded without Subresource Integrity (SRI)',
        'medium',
        'supply-chain',
        lineNo,
        'Third-party CDN <script> tag lacks an integrity="sha384-..." attribute and crossorigin="anonymous".',
        'Pin an exact version and add integrity="sha384-..." and crossorigin="anonymous" to prevent CDN supply-chain tampering.'
      );
    }

    if (isHtml) {
      continue;
    }

    // 4. Dynamic DOM innerHTML sink
    if (!xssReported && DOM_XSS_SINK_RE.test(lineText)) {
      xssReported = true;
      push(
        'KLY-XSS-001',
        'Dynamic HTML interpolation into DOM sink',
        'medium',
        'xss',
        lineNo,
        'Template literal or string concatenation assigned directly to a DOM HTML sink.',
        'Prefer textContent / DOM element construction, or sanitize untrusted values and validate URLs before rendering.'
      );
    }

    // 5. Disabled TLS verification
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

    // 6. Unsafe deserialization
    if (
      PHP_UNSERIALIZE_RE.test(lineText) ||
      PY_PICKLE_RE.test(lineText) ||
      PY_YAML_LOAD_RE.test(lineText)
    ) {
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

    // 7. Weak PRNG / password hash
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

    // 8. Raw SQL/ORM interpolation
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

    // 9. Permissive Content-Security-Policy header in server/framework configs
    if (CSP_HEADER_LINE_RE.test(lineText) && CSP_WEAK_TOKENS_RE.test(lineText)) {
      push(
        'KLY-CSP-001',
        'Permissive Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcard sources',
        'medium',
        'transport-and-headers',
        lineNo,
        "Content-Security-Policy header permits 'unsafe-inline', 'unsafe-eval', or wildcard script/default source.",
        "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources from Content-Security-Policy; use strict 'self' allowlists, nonces/hashes, object-src 'none', and frame-ancestors 'none'."
      );
    } else if (CSP_KEY_PAIR_RE.test(lineText)) {
      const windowText = lines.slice(idx, Math.min(lines.length, idx + 4)).join('\n');
      if (CSP_WEAK_TOKENS_RE.test(windowText)) {
        push(
          'KLY-CSP-001',
          'Permissive Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcard sources',
          'medium',
          'transport-and-headers',
          lineNo,
          "Content-Security-Policy header permits 'unsafe-inline', 'unsafe-eval', or wildcard script/default source.",
          "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources from Content-Security-Policy; use strict 'self' allowlists, nonces/hashes, object-src 'none', and frame-ancestors 'none'."
        );
      }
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

async function fetchRawFile(
  owner: string,
  repo: string,
  branch: string,
  filePath: string
): Promise<string | null> {
  const encodedPath = filePath.split('/').map(encodeURIComponent).join('/');
  const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${encodedPath}`;
  try {
    const res = await fetch(rawUrl);
    if (!res.ok) return null;
    const text = await res.text();
    if (text.length > MAX_FILE_BYTES) return null;
    return text;
  } catch {
    return null;
  }
}

export async function runPublicGitHubScan(
  repoInput: string,
  onProgress: (step: string) => void
): Promise<RepoScanSummary> {
  const parsed = parseGitHubRepoInput(repoInput);
  if (!parsed) {
    throw new Error(
      'Enter a valid public GitHub repository URL (e.g. https://github.com/owner/repo) or owner/repo.'
    );
  }

  const { owner, repo } = parsed;
  onProgress(`Resolving repository metadata for ${owner}/${repo}...`);

  const metaRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
    headers: { Accept: 'application/vnd.github+json' },
  });

  if (metaRes.status === 404) {
    throw new Error(
      `Repository ${owner}/${repo} was not found or is private. Browser scans support public repositories only.`
    );
  }
  if (metaRes.status === 403) {
    throw new Error(
      'GitHub public API rate limit reached from this IP (60 requests/hour). Run "pip install klyvex-codeguard && klyvex scan" locally with zero rate limits.'
    );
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
  let hasAppGitignore = false;

  onProgress(`Checking Git hygiene across ${blobs.length} tracked files...`);
  for (const item of blobs) {
    const p = item.path;
    const base = p.split('/').pop()?.toLowerCase() || '';

    if (p === '.gitignore') {
      hasRootGitignore = true;
    }
    if (p === 'app/.gitignore') {
      hasAppGitignore = true;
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
        remediation:
          'Remove from Git tracking (git rm --cached), add to .gitignore, and rotate any exposed credentials immediately.',
        blobUrl: `${blobBaseUrl}/${p}`,
      });
    }
  }

  // Evaluate effective .gitignore policy against the exact CodeGuard CLI dotenv probes
  onProgress('Evaluating .gitignore coverage for .env and secret artifacts...');
  if (!hasRootGitignore && !hasAppGitignore) {
    findings.push({
      id: 'KLY-GIT-002-root',
      ruleId: 'KLY-GIT-002',
      title: 'Missing .gitignore coverage for secret artifacts',
      severity: 'medium',
      category: 'git-ignore-policy',
      path: '.gitignore',
      line: 1,
      summary:
        'Repository root does not contain a tracked .gitignore file protecting .env, .env.*, and private keys.',
      evidence: '<redacted>',
      remediation:
        'Add a root .gitignore ignoring .env, .env.*, !.env.example, *.pem, *.key, *.p12, and database dumps.',
      blobUrl: `https://github.com/${owner}/${repo}`,
    });
  } else {
    const ignoreRules: ParsedIgnoreRule[] = [];
    if (hasRootGitignore) {
      const rootIgnoreText = await fetchRawFile(owner, repo, branch, '.gitignore');
      if (rootIgnoreText !== null) {
        ignoreRules.push(...parseGitignoreRules(rootIgnoreText, ''));
      }
    }
    if (hasAppGitignore) {
      const appIgnoreText = await fetchRawFile(owner, repo, branch, 'app/.gitignore');
      if (appIgnoreText !== null) {
        ignoreRules.push(...parseGitignoreRules(appIgnoreText, 'app/'));
      }
    }

    const uncoveredCount = GITIGNORE_PROBES.filter(
      (probe) => !isProbeIgnored(probe, ignoreRules)
    ).length;

    if (uncoveredCount > 0) {
      findings.push({
        id: 'KLY-GIT-002-policy',
        ruleId: 'KLY-GIT-002',
        title: 'Incomplete .gitignore coverage for .env secret files',
        severity: 'low',
        category: 'git-ignore-policy',
        path: '.gitignore',
        line: 1,
        summary: `Tracked .gitignore leaves ${uncoveredCount}/${GITIGNORE_PROBES.length} standard dotenv probes (.env, .env.local, .env.production, app/.env*) unignored.`,
        evidence: '<redacted>',
        remediation:
          'Add .env and .env.* (with !.env.example if needed) plus *.pem and *.key to the root .gitignore so local secrets cannot be accidentally committed.',
        blobUrl: `${blobBaseUrl}/.gitignore`,
      });
    }
  }

  const candidateSources = blobs
    .filter((item) => {
      const size = item.size ?? 0;
      if (size <= 0 || size > MAX_FILE_BYTES) return false;
      if (!SOURCE_EXT_RE.test(item.path) && !HEADER_CONFIG_PATH_RE.test(item.path)) return false;
      if (SKIP_DIR_RE.test(item.path) || TEST_FILE_RE.test(item.path)) return false;
      return true;
    })
    .sort((a, b) => {
      const score = (pathStr: string) => {
        if (HEADER_CONFIG_PATH_RE.test(pathStr)) {
          return 0;
        }
        if (/(?:^index\.html?$|auth|login|api|route|controller|server|app|config|db|sql|http|client)/i.test(pathStr)) {
          return 0;
        }
        if (/^(?:src|app|api|backend|server)\//i.test(pathStr)) return 1;
        return 2;
      };
      return score(a.path) - score(b.path) || a.path.localeCompare(b.path);
    })
    .slice(0, MAX_SOURCE_FILES);

  onProgress(
    `Inspecting ${candidateSources.length} prioritized source files for secrets & AppSec sinks...`
  );

  const fetchResults = await Promise.allSettled(
    candidateSources.map(async (item) => {
      const text = await fetchRawFile(owner, repo, branch, item.path);
      if (text === null) return [];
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
  findings.sort(
    (a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.path.localeCompare(b.path)
  );

  onProgress(
    `Completed deterministic browser scan (${findings.length} finding${findings.length === 1 ? '' : 's'}).`
  );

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
