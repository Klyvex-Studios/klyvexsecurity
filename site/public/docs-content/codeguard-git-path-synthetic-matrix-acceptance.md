# KLY-GIT-001 synthetic classification matrix — Issue #5 partial acceptance

## Purpose and bounded scope

This checkpoint adds a **curated synthetic regression corpus** for the
existing Git-tracked/staged sensitive-filename classifier. It changes **no
scanner implementation, default-on policy, severity mapping, external network
behavior, or credential handling**. The test cases cover environment and
credential dotfiles, Git/Vault/Terraform/cloud CLI artifacts, private keys,
database exports/sidecars, personal-data exports, backup archives and logs.

The positive fixtures pin both severity and the exact **possible-exposure
filename cue**. Negative fixtures include sample/template variants, near
misses, non-secret neighboring paths and ordinary files. A dedicated test
computes TP/FN/FP/TN for this fixed corpus; unexpected classifications fail CI.

**Interpretation:** A zero-error result on deliberately selected fixtures
demonstrates regression consistency, **not** a measured production false-positive
rate, recall, precision, or proof that any named file contains a credential.
Real-world rates require independently labeled, authorized data and an
explicitly reviewed measurement protocol. In particular, the existing
filename-only scanner cannot infer whether an artifact actually contains
sensitive values or whether a custom-named file is sensitive.

## Redaction and deterministic integration

The full-corpus integration fixture additionally stages **every** curated
positive and negative filename in a fresh local Git repository, and compares
both staged and tracked findings against the complete expected severity/cue
map using SHA-256 path identities. It asserts no negative fixture produces a
finding, checks deterministic ordering and redaction, and uses only synthetic
placeholder content. This closes the earlier integration-coverage gap; it does
not establish real-world detection accuracy.

The temporary local Git fixture stages three conventional candidate names and
two safe names, with only a synthetic placeholder as file content. It asserts:

- Staged and tracked results are identical and deterministic.
- Only three candidates produce findings, with `possible` confidence.
- Raw filenames and synthetic content are absent from serialized findings.
- Path SHA-256 digests match the original Git path bytes.
- The evidence objects contain no raw `value` field.

An additional POSIX-only synthetic fixture creates Git paths containing raw non-UTF-8
bytes (including 0xFF/0xFE) and a newline/control-character path component.
It verifies staged/tracked parity, deterministic SHA-256 identities computed
from **original path bytes**, exact positive count, and absence of path text,
surrogate escape representations and placeholder content from serialized
findings. Windows skips this raw-byte fixture because its filesystem API does
not support POSIX byte-path semantics. This tests output privacy and byte
handling only; it does not add filename detections or prove real-world accuracy.

### Unicode normalization and full-corpus redaction boundary

A synthetic Git fixture stages two distinct UTF-8 path byte sequences using
composed and decomposed Unicode directory components, each with the same
sensitive basename. On filesystems preserving both paths, it verifies that
the scanner returns **two distinct SHA-256 identities** derived from the
original UTF-8 Git bytes, with deterministic staged/tracked parity and no
filename or placeholder-content disclosure in either ASCII-escaped or
Unicode-preserving JSON serialization. Filesystems collapsing the two names
skip this byte-distinction fixture; Windows is skipped for portability.

The full curated-corpus test also now rejects **any occurrence** of each raw
fixture path in serialized findings, not only a quoted whole-path string.
This strengthens the existing redaction assertion without changing scanner
rules, severity, policy, or default enablement. Neither test establishes
real-world detection precision or recall.

All fixtures use a temporary local repository; no external Git fetch, secret,
cloud API, runtime agent, network scan or adversarial target is involved.

### Git symlink metadata-only boundary

A POSIX-only synthetic fixture stages a sensitive-name symlink and an ordinary
README symlink, both initially pointing to the same external **synthetic**
placeholder file. It checks that only the sensitive Git *filename* is classified,
that its finding uses the SHA-256 of the link path (not its target), and that
neither the target filename, target contents, nor the link filename is emitted.
It then deletes the external placeholder, leaving both symlinks dangling, and
requires the same deterministic staged/tracked results. This pins the intended
**no symlink dereference / no content read** security boundary without inspecting
real credentials. Windows skips the test because symlink privileges and
semantics vary. The test does not imply Git symlinks are inherently malicious.

### Staged rename and index-removal boundaries

A local synthetic Git regression first commits a sensitive-looking filename,
then renames it to an explicitly sample-named file. Both the staged-diff and
tracked-index filename scanners must stop reporting the original name. The
fixture then restores the original name and removes it **from the Git index
only**, leaving its synthetic worktree file in place. Both metadata-only
scanners must remain silent: a staged deletion is not an exposed staged
artifact, and untracked worktree content is outside this rule's scope.

This specifically guards against false positives from deleted/renamed Git
paths and accidental worktree-content inspection. It does **not** imply that
removing a sensitive file from the index erases earlier Git history or
remediates a genuine credential leak. No real secrets are used.

## Validation

Run from the repository root with Python and Git installed:

```sh
python -m unittest codeguard.tests.test_git_path_synthetic_matrix -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
```

The CI workflow also checks Python 3.11 and 3.13. Record the actual CI run and
its outcome in the PR; do not mark validation green before the run completes.

## Dependencies and review

This test-only Issue #5 checkpoint is stacked on PR #64,
`phase3/codeguard-terraform-cli-config-paths-issue-5`. PRs #17–#64 remain
upstream dependencies. Review only the two-file diff against PR #64; this PR
is **not independently merge-ready** until upstream branches are merged and
the stack is reconciled. The four older outdated review threads on PR #17
remain an upstream review bookkeeping concern, not a reason to auto-merge.

**Non-goals:** enabling new detections, real-world accuracy claims, reading
credential contents, changing policies, approving/merging PRs, closing Issue #5
or claiming v0.1 release readiness.
