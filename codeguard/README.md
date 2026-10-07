# Klyvex CodeGuard CLI (issue #4 skeleton)

CodeGuard is the local, pre-runtime security surface. This milestone implements project discovery, Git staging awareness, strict JSON configuration, a deterministic scanner registry/aggregation contract, stable terminal/JSON reporting and policy exit codes. **There are no production detection scanners in this milestone. Zero findings does not mean a project is secure.**

## Requirements

Node.js 20 or later. No npm runtime dependencies, network access, cloud account or AI API key is required.

From the repository root:

    node codeguard/bin/klyvex.js scan
    node codeguard/bin/klyvex.js staged --json
    node codeguard/bin/klyvex.js ci --root .
    node codeguard/bin/klyvex.js --help
    npm --prefix codeguard test

Or run from the codeguard directory using npm's local bin linkage after npm install:

    npm install
    npx --no-install klyvex scan --root ..

The CLI finds the nearest parent containing .klyvex.json, package.json, composer.json or .git. Use --root DIRECTORY to override. Project discovery never executes project code. The staged command uses the Git index and requires a Git working tree; it restricts the future scanner context to staged files inside the selected project root.

## Configuration

Create .klyvex.json in the project root (optional):

    {"version":1,"failOn":"high"}

Supported failOn values: informational, low, medium, high, critical. Unknown keys and malformed JSON fail closed with exit code 2. The file is local and never uploaded by CodeGuard.

## Commands and exit codes

- scan: run registered scanners against the project context; human-readable by default.
- staged: provide only Git-index staged paths to scanners; no full scan fallback.
- ci: stable JSON on stdout; intended for future CI policy checks.
- dev: reserved, returns exit code 2 until incremental watch mode is implemented in issue #6.
- --json: JSON output for scan and staged as well.

Exit code 0: no findings meeting configured failOn policy (not proof of safety).
Exit code 1: one or more findings meet configured policy threshold.
Exit code 2: usage, configuration, or missing staged-Git prerequisite.
Exit code 3: internal/scanner failure (error details suppressed to protect project data).

JSON includes schema_version, mode, project basename, git_repository, files_considered, scanners_executed, findings and coverage. Empty registry is explicitly reported as no_detection_scanners_registered. No timestamp or absolute project path is included in the report.

## Extension boundary

The scanner registry is currently empty. Later scanner work must add { id, run(context) } entries in src/scanners.js, return arrays of Finding objects compatible with specification/finding.schema.json, use stable finding IDs, redact sensitive evidence and supply safe/vulnerable fixtures plus false-positive tests. This milestone intentionally does not implement Git secret detection, dependency auditing, language-aware analysis, watch mode, external telemetry, or hosted reporting.

The CLI is packaged as a private npm package for development only. Publishing/distribution remains a later release decision.
