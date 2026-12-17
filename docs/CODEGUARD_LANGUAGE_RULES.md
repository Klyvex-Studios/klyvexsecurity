# Klyvex CodeGuard Language- and Framework-Aware Security Rules

Status: **Experimental (Default-Off)**

This document defines the coverage matrix, explicit framework adapter boundaries, confidence limits, safety bounds, and experimental gating rules for the first CodeGuard language-aware security rules implemented in `codeguard/scanners/language_rules.py`.

All rules align with the frozen v0.1 definitions in `docs/rules/V0_1_RULE_PACK.md` and the lifecycle gate in `docs/RULE_SPECIFICATION.md`.

---

## Experimental Gating

Every rule in `RULE_CATALOG` ships with:

- `experimental = True`
- `enabled_by_default = False`

These rules are **not** enabled automatically in default CodeGuard scans until each candidate satisfies the full promotion gate (stable ID/version, explicit language/framework boundaries, safe/vulnerable/regression fixtures, false-positive review, performance validation, and secret-safe output verification). Callers must opt in explicitly via `scan_language_rules(context, enabled_rules=...)` or `scanner(enabled_rules=...)`.

Passing an unknown rule ID to `scan_language_rules` or `scanner` fails closed with `CodeGuardError`.

---

## Coverage Matrix (Priority Order)

| Priority | Rule ID | Version | Languages | Frameworks | Default Severity | Default Confidence | Framework Required | Default Enabled |
|---|---|---|---|---|---|---|---|---|
| 1 | `KLY-SESSION-001` | `0.1.0` | PHP, JS, TS | Laravel, Express, generic PHP | `high` / `medium` | `confirmed` / `likely` | No | `False` |
| 1 | `KLY-SESSION-002` | `0.1.0` | PHP, JS, TS | Laravel, Express, generic PHP | `high` / `medium` | `likely` | No | `False` |
| 2 | `KLY-FILE-001` | `0.1.0` | PHP, JS, TS | Laravel, Express, generic PHP | `high` / `critical` | `likely` / `confirmed` | No | `False` |
| 2 | `KLY-FILE-002` | `0.1.0` | PHP, JS, TS | Laravel, Express, generic PHP, generic Node | `high` / `medium` | `likely` | No | `False` |
| 3 | `KLY-SQL-001` | `0.1.0` | PHP, JS, TS | Laravel, Express, generic PHP, generic Node | `high` / `critical` | `likely` / `confirmed` | No | `False` |
| 4 | `KLY-XSS-001` | `0.1.0` | PHP, JS, TS | Laravel, Express, generic PHP | `high` | `likely` | No | `False` |
| 5 | `KLY-CSRF-001` | `0.1.0` | PHP, JS, TS | **Laravel, Express only** | `high` | `confirmed` / `likely` | **Yes** | `False` |
| 6 | `KLY-RATE-001` | `0.1.0` | PHP, JS, TS | **Laravel, Express only** | `high` / `medium` | `requires_review` (never `confirmed`) | **Yes** | `False` |
| 7 | `KLY-CODE-001` | `0.1.0` | PHP, JS, TS | Generic PHP, generic Node, Laravel, Express | `high` / `critical` | `likely` / `confirmed` | No | `False` |

---

## Explicit Framework Adapter Boundaries

Framework detection is performed deterministically by `detect_frameworks(root)` using bounded local project evidence only:

- **Laravel (`"laravel"`):**
  - `composer.json` declares `laravel/framework` or `illuminate/foundation` in `require` or `require-dev`; or
  - `artisan` exists alongside standard Laravel layout (`config/session.php`, `routes/web.php`, or `app/Http`); or
  - PHP source explicitly references recognized `Illuminate\...` HTTP/routing/middleware namespaces.
- **Express (`"express"`):**
  - `package.json` declares `express` in `dependencies` or `devDependencies`; or
  - JS/TS source explicitly imports/requires `'express'`.

### Unsupported Framework Handling (`KLY-CSRF-001`, `KLY-RATE-001`)

Rules marked `framework_required=True` **never guess** on generic PHP or generic Node.js applications:

- If neither Laravel nor Express is explicitly detected, `KLY-CSRF-001` and `KLY-RATE-001` emit **zero** vulnerability findings.
- Callers can inspect `unsupported_framework_rules(root, enabled_rules)` to surface a clear non-vulnerability notice explaining which framework-dependent rules were not applicable.

---

## Rule-by-Rule Scope and Confidence Limits

### 1. Session Configuration & Lifecycle (`KLY-SESSION-001`, `KLY-SESSION-002`)

- **`KLY-SESSION-001`**: Inspects Laravel `config/session.php` (`secure`, `http_only`, `same_site`), Express `express-session`/`cookie-session` cookie blocks (`secure`, `httpOnly`, `sameSite`), and generic PHP `ini_set` / `session_set_cookie_params`.
  - *Exclusions*: Local/development files (`*.local.*`, `dev`/`development` paths) and environment-guarded expressions (e.g., `secure: process.env.NODE_ENV === 'production'`) are excluded so local developer configs are not misclassified as production vulnerabilities.
- **`KLY-SESSION-002`**: Inspects bounded single-file login/logout handlers for missing session ID rotation (`session_regenerate_id`, `session()->regenerate()`, `req.session.regenerate()`) and incomplete logout invalidation (`session_destroy`, `session()->invalidate()`, `req.session.destroy()`).
  - *Coverage limit*: Custom cross-file authentication abstractions without visible session mutations are not flagged with false certainty.

### 2. File Upload & Path Traversal (`KLY-FILE-001`, `KLY-FILE-002`)

- **`KLY-FILE-001`**: Inspects PHP `move_uploaded_file` / Laravel upload storage and Express `multer` configurations for original client filenames, public/webroot destinations, missing server-side MIME/type validation, and missing size restrictions.
  - *Coverage limit*: Validation performed in external services or upstream web-server execution restrictions cannot be observed statically; every finding names the exact missing controls.
- **`KLY-FILE-002`**: Tracks direct and bounded short-path (1–2 local variable hops) request inputs (`$_GET`/`$_POST`/`$_REQUEST`/`$request->*`, `req.query`/`req.params`/`req.body`) to PHP and Node/Express filesystem APIs (`file_get_contents`, `include`/`require`, `unlink`, `fopen`, `fs.readFile*`, `fs.writeFile*`, `res.sendFile`, etc.).
  - *Accepted mitigations*: Canonicalization plus base-directory containment (`realpath` + `str_starts_with`/`strpos === 0`; `path.resolve`/`realpath` + `.startsWith`) or explicit allowlist maps/checks suppress findings. Whole-program interprocedural taint analysis is not claimed.

### 3. SQL Injection-Relevant Flows (`KLY-SQL-001`)

- Detects direct and short-path concatenation or string/template interpolation of untrusted inputs into PHP PDO/MySQLi/Laravel `DB::*` and Node/Express `*.query`/`*.execute`/`*.raw` sinks.
- Parameterized prepared statements (`prepare`/`execute`, `?`, `$1`, `:named` placeholders) and strict numeric casts produce zero findings.

### 4. XSS-Relevant Flows (`KLY-XSS-001`)

- Detects direct/short-path untrusted input reaching PHP `echo`/`print`/`<?=`, Laravel Blade raw `{!! ... !!}`, and Express `res.send`/`res.write`/`res.end`.
- Recognized encoders (`htmlspecialchars`, `htmlentities`, Blade `{{ ... }}`, `escapeHtml`, `DOMPurify.sanitize`) and JSON responses (`res.json(...)`, `Content-Type: application/json`) produce zero findings.

### 5. CSRF Protection (`KLY-CSRF-001` — Laravel & Express Only)

- **Laravel**: Flags `VerifyCsrfToken` `$except` or Laravel 11 `validateCsrfTokens(except: [...])` containing wildcards (`'*'`) or broad state-changing paths while excluding recognized stateless webhook/API paths.
- **Express**: Flags applications that combine cookie/session middleware with state-changing routes (`POST`/`PUT`/`PATCH`/`DELETE`) and lack recognized CSRF middleware (`csrf-csrf`, `csurf`, `csrf-sync`, `lusca.csrf`, etc.). Stateless token-only APIs without cookie/session middleware are not flagged.

### 6. Sensitive-Route Rate-Limit Evidence (`KLY-RATE-001` — Laravel & Express Only)

- Inspects sensitive routes (`/login`, `/signin`, `/password/reset`, `/forgot-password`, `/token`, `/otp`, `/2fa`, `/register`, `/admin*`) for application-level `throttle` (Laravel) or `express-rate-limit` / limiter middleware (Express), including route-level, group-level, and global registration.
- **Strict confidence cap**: Confidence is always `requires_review` (or `likely`) and **never `confirmed`**. Every finding includes `metadata.external_controls_possible = true` and explicitly notes that an upstream reverse proxy, WAF, CDN, or API gateway may enforce rate limits outside static visibility.

### 7. Suspicious Dynamic-Execution / Backdoor-Like Constructs (`KLY-CODE-001`)

- Inspects dangerous PHP (`eval`, `assert`, `system`, `shell_exec`, `exec`, `passthru`, `proc_open`, `popen`) and Node.js (`eval`, `new Function`, `child_process.exec*`) primitives.
- **Strengthening signal required**: A finding is emitted only when combined with untrusted request input or a decoding/obfuscation chain (`base64_decode`, `gzinflate`, `str_rot13`, `hex2bin`, `Buffer.from(..., 'base64')`, `atob`). Benign constant build/utility commands produce zero findings. Findings never assert developer intent.

---

## Operational Safety & Privacy Bounds

- **File size bound**: Files larger than `256 KB` (`MAX_FILE_BYTES`) are skipped.
- **File count bound**: Enumeration caps at `5,000` eligible source files (`MAX_FILES_SCANNED`).
- **Directory & symlink exclusions**: `.git`, `node_modules`, `vendor`, `__pycache__`, virtual environments, and all symlinks are skipped; staged paths are checked to stay strictly inside `context.root`.
- **Binary & comment safety**: Files containing NUL bytes or invalid UTF-8 are skipped. Comments are stripped while preserving exact line numbers so commented-out examples do not trigger false positives.
- **Secret-safe output**: All text fields are sanitized against control/format characters and credential patterns; source-derived evidence entries are marked `redacted: true` with `<redacted>` values; every emitted finding passes `codeguard.core.validate_finding`.

---

## Programmatic Usage

```python
from pathlib import Path
from codeguard.core import ScanContext, ScannerRegistry, build_report
from codeguard.scanners.language_rules import (
    RULE_CATALOG,
    detect_frameworks,
    scanner,
    unsupported_framework_rules,
)

root = Path(".")
frameworks = detect_frameworks(root)
unsupported = unsupported_framework_rules(root)

registry = ScannerRegistry()
registry.register(scanner(enabled_rules=list(RULE_CATALOG)))
report = build_report("full", ScanContext(root=root, git_root=None), registry)
```
