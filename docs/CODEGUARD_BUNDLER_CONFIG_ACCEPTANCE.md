# CodeGuard Ruby Bundler configuration filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 recognizes Git-tracked or staged exact .bundle/config paths, including nested and case-variant paths. Ruby Bundler configuration can contain credentials for private gem servers, but the filename alone does not prove a secret is present or valid. The finding is medium severity / possible confidence.

This is Git filename metadata only. The rule does not read YAML, Git-index blobs, worktree contents, or credentials, invoke Bundler, or contact gem registries. Findings use deterministic SHA-256 digests of original Git path bytes rather than raw paths.

## Synthetic acceptance checks

- Exact .bundle/config parent/basename boundaries, nested paths and case variants match.
- Generic config, bundle/config, unrelated parents, alternate extensions, and sample/template/dist names do not receive this cue.
- Existing Poetry and Docker credential-config classifications remain unchanged.
- Staged Git-index filenames remain detectable after deleting the worktree file.
- Repeated scanner findings and CLI JSON are deterministic and redact original paths and fixture contents.
- scan and staged report stable finding IDs; ci respects medium/high policy thresholds.
- Committing synthetic fixtures clears staged-only findings while preserving tracked findings.
- Four synthetic regression tests; no real credentials, external requests, or unauthorized scanning.

## False-positive / false-negative boundaries

Many legitimate .bundle/config files contain only harmless settings. Bundler can also be configured via environment variables, alternative BUNDLE_APP_CONFIG paths, or other locations; this filename-only rule does not claim to cover those cases. Untracked/ignored files are not reported by this Git metadata check. A matched filename is a review cue, not evidence of a leaked password. No real-world precision/recall is claimed. Representative authorized-repository false-positive measurement and owner/critical review remain required before public default-on release.

## Reproduce

    python -m unittest codeguard.tests.test_bundler_config_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #103 head 06ab12ffc80818490072b2e2f385c6a98fe85f24 and targets phase3/codeguard-poetry-auth-paths-issue-5. It depends on the upstream PR #17–#103 chain, is not independently merge-ready, and represents a partial Issue #5 checkpoint only. No issue closure or release authorization is implied.
