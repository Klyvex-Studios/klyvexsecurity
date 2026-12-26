# Git artifact filename review rule (Issue #5 checkpoint)

This bounded extension to KLY-GIT-001 classifies Git-index filename
patterns for database containers, possible personnel CSV exports, archives
whose names suggest backups, and key-store file extensions.

These matches are **heuristics**. They do not establish that a file
contains private information. The CLI reports generic categories and
path digests, never the original filename or file contents.

Safe example filenames and candidate filenames have synthetic regression
tests. This matrix is not a measured false-positive rate. Human review
is required before stronger default enforcement.

This PR depends on the Git ignore-policy advisory PR #19, which depends
on #18 and #17. It is a partial Issue #5 checkpoint, not a completion
signal. Other Issue #5 acceptance work remains.
