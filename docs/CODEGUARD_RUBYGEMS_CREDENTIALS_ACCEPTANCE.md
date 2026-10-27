# CodeGuard RubyGems credentials filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 flags Git-tracked or staged paths with the exact immediate parent and basename .gem/credentials, including nested and case-variant paths. RubyGems may store API authentication material in its conventional user credentials file. A filename match is **high severity / possible confidence**, not confirmation that a token exists, works, or has been exposed.

This check uses only Git filename metadata. It does not read YAML, worktree files, Git-index blobs, or credentials; invoke RubyGems; contact any service; or upload data. Findings contain deterministic SHA-256 digests of original Git path bytes rather than raw paths. Path hashes are deduplication aids, not a privacy guarantee against guessed filenames.

## Synthetic acceptance checks

- Exact .gem/credentials parent/basename, nested paths, and case variants classify as high/possible.
- Generic credentials, gem/credentials, other parent directories, alternate extensions, backup, example, sample, template and dist names do not receive the RubyGems cue.
- Existing Cargo registry credential and Bundler configuration classifiers retain their behavior.
- Staged Git-index filenames remain detectable after a worktree file is deleted; repeated scanner results and CLI JSON are deterministic and redact original paths and synthetic marker content.
- scan and staged retain stable finding IDs; ci fails at the high threshold and passes at the critical threshold.
- Committing synthetic files clears staged-only findings while tracked findings remain.
- Four regression tests use only synthetic data, no real credentials, and no network calls.

## False-positive and false-negative boundaries

A conventional credentials file may contain placeholders, expired keys, or non-sensitive content. RubyGems authentication can also be supplied through environment variables, alternative locations or other mechanisms. This check covers only matching tracked/staged Git filenames, not ignored/untracked files or credential values elsewhere. The result is a **review cue**, not proof of compromise or a measured real-world false-positive rate. Authorized-repository precision review and human/critical review remain prerequisites for public default-on release.

## Reproduce

    python -m unittest codeguard.tests.test_rubygems_credentials_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #105 head 9e6318ea41941bc85fa2c4bbcb3666fc95cbc808 and targets phase3/codeguard-cargo-credentials-paths-issue-5. It depends on PRs #17–#105 and is not independently merge-ready. This is a partial Issue #5 checkpoint only, with no issue closure or release authorization implied.
