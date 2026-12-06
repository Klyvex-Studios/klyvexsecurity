# Git metadata scanner — Issue #5 partial implementation

## Current shipped scope

The local CodeGuard CLI enables `git-path-metadata` for Git repositories in
`scan`, `staged`, and `ci`. It is a deterministic **filename-only heuristic**:

- `scan` / `ci` enumerate Git-tracked index paths with `git ls-files -z`.
- `staged` uses changed paths from the Git index. An empty staged index yields
  **zero staged findings**, even if sensitive filenames are tracked elsewhere.
- Candidate environment configurations and private-key filenames are high severity;
  backup/export filenames are medium; log filenames are low.
- Sample filenames such as `.env.example`, `.env.sample.local` and
  `.env.template.dev` are excluded on exact filename-component boundaries
  to reduce false positives; similarly named non-samples are still reviewed.
- All findings use `KLY-GIT-001`, `confidence=possible`; Git tracking is
  established, but filename sensitivity alone is **not** credential exposure proof.
- Reports contain no filename, file contents, or credential. A stable SHA-256
  path digest supports local deduplication; it is not a privacy guarantee
  against guessed filenames. The user should inspect flagged paths locally.
- Git commands run locally without a shell, network or repository hooks.
  Non-Git projects retain explicit no-scanner coverage notices.

## Verification

Run on Python 3.11 and 3.13:

```bash
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
klyvex scan --project . --format json
klyvex staged --project . --format json
```

`test_git_paths.py` includes synthetic tracked/staged/safe fixtures,
confirmation that sample filenames are ignored, staged-index isolation,
deterministic output, and absence of known fixture content/path strings.
The committed regression suite now exercises a 21-case synthetic filename
matrix (12 known-safe examples and 9 candidate filenames), plus an end-to-end
CLI check that distinguishes `.env.examplex` from actual example templates.
This fixture matrix is **not** a measured real-world false-positive rate.
Real-world false-positive review is still needed before broad rule enablement.

## Explicitly not yet implemented

Source-value/credential detection, ignore-policy coverage, sensitive structured
test data, full archive/deployment artifact inspection and real secret fixture
detection remain outstanding under Issue #5. This is a **partial checkpoint**,
not completion of that issue; the PR must not close Issue #5 by itself.

CLI output is not a proof that unreported repositories are secure.
