"""Cross-family synthetic classification and privacy acceptance for Issue #5.

These are designed boundary fixtures, not measurements of real-world accuracy.
No actual credentials, customer data, or external repositories are used.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


# Representative candidates across credential stores, deployment artifacts,
# data exports, logs and local developer tooling. A "possible" finding is NOT
# a claim that the named file contains sensitive material.
CANDIDATES = {
    ".env.production": "high",
    ".aws/credentials": "high",
    ".kube/config": "high",
    ".docker/config.json": "high",
    ".npmrc": "high",
    ".pypirc": "high",
    ".netrc": "high",
    ".pgpass": "high",
    ".git-credentials": "high",
    ".vault-token": "high",
    ".gem/credentials": "high",
    ".m2/settings.xml": "medium",
    ".gradle/gradle.properties": "medium",
    ".composer/auth.json": "medium",
    ".bundle/config": "medium",
    "glab-cli/config.yml": "medium",
    ".nuget/NuGet/NuGet.Config": "medium",
    "AppData/Roaming/NuGet/NuGet.Config": "medium",
    "customers-export.csv": "medium",
    "db.sql.gz": "medium",
    "backup.tar.gz": "medium",
    "debug.log": "low",
    "db.sqlite-wal": "medium",
    "prod.tfstate": "high",
    "prod.tfvars": "medium",
    "tfplan": "medium",
    "fish/fish_history": "medium",
    ".node_repl_history": "medium",
}

# Known benign *names* deliberately outside these heuristics. This is not
# evidence that their contents are safe, or that other filename cues are sound.
NONCANDIDATES = (
    ".env.example",
    ".env.sample.local",
    ".env.production.sample",
    "README.md",
    ".aws/config",
    "credentials",
    "NuGet.Config",
    ".nuget/NuGet.Config",
    "AppData/NuGet/NuGet.Config",
    "config.yml",
    "gh/config.yml",
    "glab-cli/config.yml.example",
    ".m2/settings.xml.sample",
    "gradle.properties",
    ".gradle/gradle.properties.sample",
    "composer/auth.json.example",
    "bundle/config",
    "customers-sample-export.csv",
    "release.tar.gz",
    "users.csv",
    "db.sqlite.example",
    "public.pem",
    "db-backup.zip.sample",
    "example.tfvars",
)


class CrossFamilyClassificationTests(unittest.TestCase):
    def test_positive_candidate_matrix(self):
        self.assertEqual(len(CANDIDATES), len(set(CANDIDATES)))
        for path, expected_severity in CANDIDATES.items():
            with self.subTest(candidate=path):
                actual = _classify(path.encode("utf-8"))
                self.assertIsNotNone(actual)
                self.assertEqual(actual[0], expected_severity)
                # Legacy pattern labels are not uniformly prefixed with
                # "possible-"; confidence is asserted on emitted findings.
                self.assertIsInstance(actual[1], str)
                self.assertTrue(actual[1])

    def test_negative_boundary_matrix(self):
        self.assertEqual(len(NONCANDIDATES), len(set(NONCANDIDATES)))
        for path in NONCANDIDATES:
            with self.subTest(non_candidate=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_classification_is_deterministic_across_repeated_calls(self):
        for path in (*CANDIDATES, *NONCANDIDATES):
            encoded = path.encode("utf-8")
            with self.subTest(path=path):
                self.assertEqual(_classify(encoded), _classify(encoded))


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic index fixtures")
class CrossFamilyGitIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=True, capture_output=True,
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_index_only_privacy_and_post_commit_separation(self):
        candidates = (
            ".aws/credentials",
            ".nuget/NuGet/NuGet.Config",
            "db.sql.gz",
            "customers-export.csv",
        )
        noncandidates = (".aws/config", "NuGet.Config", "release.tar.gz", "users.csv")
        marker = "SYNTHETIC_MATRIX_CONTENT_NO_CREDENTIALS"
        for relative in (*candidates, *noncandidates):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(marker, encoding="utf-8")
        self.git("add", "--", *candidates, *noncandidates)

        # A staged index blob must remain scannable without its worktree copy.
        (self.root / candidates[0]).unlink()
        context = create_context(self.root, staged=True)
        findings = run_git_path_checks(context, staged_only=True)
        matched = [f for f in findings if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(matched), len(candidates))
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in matched},
            {hashlib.sha256(path.encode()).hexdigest() for path in candidates},
        )
        self.assertTrue(all(f["confidence"] == "possible" for f in matched))
        self.assertEqual(
            findings, run_git_path_checks(context, staged_only=True)
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            data = json.loads(output)
            self.assertEqual(
                sum(f["rule_id"] == "KLY-GIT-001" for f in data["findings"]),
                len(candidates),
            )
            self.assertEqual(output, self.invoke(command)[1])
            for raw in (*candidates, *noncandidates, marker):
                self.assertNotIn(raw, output + errors)

        self.git(
            "-c", "user.name=Synthetic", "-c",
            "user.email=synthetic@example.invalid", "commit", "-qm",
            "synthetic classification matrix",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(
            sum(f["rule_id"] == "KLY-GIT-001" for f in tracked),
            len(candidates),
        )


    def _stage_unusual_names(self, names, marker):
        if os.name == "nt":
            # Git for Windows rejects control characters even with --index-info.
            # Supply Git's NUL-delimited inventory at the subprocess boundary.
            from unittest.mock import patch

            raw = tuple(name.encode("utf-8") for name in names)
            self.enterContext(patch("codeguard.core._bounded_staged_output",
                                    return_value=b"".join(name + b"\0" for name in raw)))
            self.enterContext(patch("codeguard.scanners.git_paths._tracked_paths", return_value=raw))
            return
        for name in names:
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", *names)

    def test_control_characters_and_unicode_in_git_names_are_redacted(self):
        # Git -z inventories must not confuse embedded newlines/tabs with
        # record separators or disclose a path in CLI text/JSON output.
        candidates = (".env.\nCafé", ".env.\tλ")
        benign = "safe\nREADME.md"
        marker = "SYNTHETIC_UNUSUAL_FILENAME_CONTENT"
        self._stage_unusual_names((*candidates, benign), marker)

        staged = run_git_path_checks(create_context(self.root, staged=True),
                                     staged_only=True)
        self.assertEqual(len(staged), len(candidates))
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in staged},
            {hashlib.sha256(p.encode("utf-8")).hexdigest() for p in candidates},
        )
        self.assertTrue(all(f["confidence"] == "possible" for f in staged))
        self.assertEqual(staged, run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        ))
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            self.assertEqual(
                sum(f["rule_id"] == "KLY-GIT-001"
                    for f in json.loads(output)["findings"]),
                len(candidates),
            )
            for raw in (*candidates, benign, marker):
                self.assertNotIn(raw, output + errors)
                self.assertNotIn(json.dumps(raw, ensure_ascii=True)[1:-1],
                                 output + errors)

    def test_terminal_control_and_bidi_filenames_do_not_leak_in_text_or_json(self):
        # A filename is untrusted input even when Git accepts escape sequences
        # or bidirectional formatting controls. Neither output mode may echo it.
        candidates = (".env.\x1b[31m", ".env.\u202e", ".env.\rCR")
        benign = "safe\x1b[0m.txt"
        marker = "SYNTHETIC_CONTROL_PATH_PRIVACY_MARKER"
        self._stage_unusual_names((*candidates, benign), marker)

        expected = {hashlib.sha256(p.encode("utf-8")).hexdigest()
                    for p in candidates}
        for staged_only in (True, False):
            findings = run_git_path_checks(
                create_context(self.root, staged=staged_only),
                staged_only=staged_only,
            )
            self.assertEqual(
                {f["metadata"]["path_sha256"] for f in findings}, expected,
            )
            self.assertTrue(all(f["confidence"] == "possible"
                                for f in findings))

        for command in ("scan", "staged"):
            for output_format in ("json", "text"):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    status = main([command, "--project", str(self.root),
                                   "--format", output_format])
                output, errors = stdout.getvalue(), stderr.getvalue()
                self.assertEqual(status, EXIT_OK, errors)
                if output_format == "json":
                    parsed = json.loads(output)
                    self.assertEqual(
                        sum(f["rule_id"] == "KLY-GIT-001"
                            for f in parsed["findings"]), len(candidates),
                    )
                else:
                    self.assertEqual(output.count("KLY-GIT-001:"), len(candidates))
                    # Ignore-policy advice is a separate registered rule.
                for raw in (*candidates, benign, marker):
                    self.assertNotIn(raw, output + errors)
                    self.assertNotIn(json.dumps(raw, ensure_ascii=True)[1:-1],
                                     output + errors)
                self.assertNotIn("\\x1b[31m", output + errors)
                self.assertNotIn("\\u202e", output + errors)


    @unittest.skipUnless(os.name == "posix",
                         "Non-UTF-8 Git path bytes require a POSIX filesystem")
    def test_non_utf8_git_filename_preserves_raw_digest_and_redaction(self):
        # A surrogateescaped name must round-trip to the original Git bytes.
        # The digest identifies the raw index path, not a replacement-decoded
        # spelling; neither raw path nor content appears in findings.
        raw = b".env.\xff"
        name = os.fsdecode(raw)
        marker = "SYNTHETIC_NONUTF8_FILENAME_CONTENT"
        (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", name)

        digest = hashlib.sha256(raw).hexdigest()
        for staged_only in (True, False):
            findings = run_git_path_checks(
                create_context(self.root, staged=staged_only),
                staged_only=staged_only,
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["path_sha256"], digest)
            self.assertEqual(findings[0]["confidence"], "possible")
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            self.assertEqual(
                json.loads(output)["findings"][0]["metadata"]["path_sha256"],
                digest,
            )
            self.assertNotIn(marker, output + errors)
            self.assertNotIn(json.dumps(name, ensure_ascii=True)[1:-1],
                             output + errors)


    @unittest.skipUnless(os.name == "posix", "Git symlink type-change fixture requires POSIX")
    def test_staged_type_change_is_detected_without_reading_symlink_target(self):
        # Git records regular-file -> symlink conversions as type T. A staged
        # scanner must not silently omit the sensitive name or follow the link.
        sensitive, benign = ".env.production", "README.md"
        marker = "SYNTHETIC_TYPECHANGE_CONTENT_NOT_A_SECRET"
        for name in (sensitive, benign):
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", sensitive, benign)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm", "baseline")

        for name in (sensitive, benign):
            (self.root / name).unlink()
            (self.root / name).symlink_to("SYNTHETIC_NONEXISTENT_TARGET")
        self.git("add", "--", sensitive, benign)
        context = create_context(self.root, staged=True)
        self.assertEqual(set(context.staged_paths), {sensitive, benign})
        findings = run_git_path_checks(context, staged_only=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "KLY-GIT-001")
        self.assertEqual(findings[0]["confidence"], "possible")
        self.assertEqual(findings[0]["metadata"]["path_sha256"],
                         hashlib.sha256(sensitive.encode()).hexdigest())

        status, output, errors = self.invoke("staged")
        self.assertEqual(status, EXIT_OK, errors)
        cli_findings = [f for f in json.loads(output)["findings"]
                        if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(cli_findings), 1)
        self.assertEqual(cli_findings[0]["metadata"]["path_sha256"],
                         hashlib.sha256(sensitive.encode()).hexdigest())
        for private in (sensitive, benign, marker, "SYNTHETIC_NONEXISTENT_TARGET"):
            self.assertNotIn(private, output + errors)

        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm", "type change")
        self.assertEqual(create_context(self.root, staged=True).staged_paths, ())
        self.assertEqual(run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        ), [])


    def test_unmerged_git_conflicts_remain_visible_in_staged_inventory(self):
        # Git reports unresolved merge entries as U, not M. Excluding U
        # silently produces a clean staged scan for a sensitive conflict.
        sensitive, benign = ".env.production", "README.md"
        marker = "SYNTHETIC_UNMERGED_CONFLICT_CONTENT"
        for name in (sensitive, benign):
            (self.root / name).write_text(marker + " baseline\n", encoding="utf-8")
        self.git("add", "--", sensitive, benign)
        identity = ("-c", "user.name=Fixture", "-c",
                    "user.email=fixture@example.invalid")
        self.git(*identity, "commit", "-qm", "synthetic baseline")
        self.git("checkout", "-qb", "synthetic-left")
        for name in (sensitive, benign):
            (self.root / name).write_text(marker + " left\n", encoding="utf-8")
        self.git("add", "--", sensitive, benign)
        self.git(*identity, "commit", "-qm", "synthetic left")
        self.git("checkout", "-qb", "synthetic-right", "HEAD~1")
        for name in (sensitive, benign):
            (self.root / name).write_text(marker + " right\n", encoding="utf-8")
        self.git("add", "--", sensitive, benign)
        self.git(*identity, "commit", "-qm", "synthetic right")

        merge = subprocess.run(
            ["git", "-C", str(self.root), *identity, "merge", "--no-edit", "synthetic-left"],
            check=False, capture_output=True,
        )
        self.assertNotEqual(merge.returncode, 0)
        old_filter = subprocess.run(
            ["git", "-C", str(self.root), "diff", "--cached", "--name-only",
             "--diff-filter=ACMRT", "-z"],
            check=True, capture_output=True,
        )
        self.assertEqual(old_filter.stdout, b"")
        context = create_context(self.root, staged=True)
        self.assertEqual(set(context.staged_paths), {sensitive, benign})
        findings = run_git_path_checks(context, staged_only=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "KLY-GIT-001")
        self.assertEqual(findings[0]["confidence"], "possible")
        self.assertEqual(
            findings[0]["metadata"]["path_sha256"],
            hashlib.sha256(sensitive.encode()).hexdigest(),
        )
        for command in ("staged", "scan"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            matched = [finding for finding in json.loads(output)["findings"]
                       if finding["rule_id"] == "KLY-GIT-001"]
            self.assertEqual(len(matched), 1)
            for private in (sensitive, benign, marker):
                self.assertNotIn(private, output + errors)

        # Once the conflict is resolved and committed, staged mode is empty.
        for name in (sensitive, benign):
            (self.root / name).write_text(marker + " resolved\n", encoding="utf-8")
        self.git("add", "--", sensitive, benign)
        self.git(*identity, "commit", "-qm", "synthetic resolution")
        self.assertEqual(create_context(self.root, staged=True).staged_paths, ())
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )


    def test_staged_rename_into_sensitive_name_is_detected(self):
        # A Git rename must be classified by its destination filename, not
        # silently skipped or attributed to the old benign name.
        source, sensitive = "safe-notes.txt", ".env.production"
        marker = "SYNTHETIC_RENAME_CONTENT_NOT_A_SECRET"
        (self.root / source).write_text(marker, encoding="utf-8")
        self.git("add", "--", source)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm", "baseline")
        self.git("mv", "--", source, sensitive)

        context = create_context(self.root, staged=True)
        self.assertEqual(context.staged_paths, (sensitive,))
        findings = run_git_path_checks(context, staged_only=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "KLY-GIT-001")
        self.assertEqual(findings[0]["confidence"], "possible")
        self.assertEqual(findings[0]["metadata"]["path_sha256"],
                         hashlib.sha256(sensitive.encode()).hexdigest())
        status, output, errors = self.invoke("staged")
        self.assertEqual(status, EXIT_OK, errors)
        matched = [f for f in json.loads(output)["findings"]
                   if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(matched), 1)
        for private in (source, sensitive, marker):
            self.assertNotIn(private, output + errors)

    def test_staged_rename_away_from_sensitive_name_avoids_stale_false_positive(self):
        # Git rename status R has two paths, but --name-only emits the current
        # destination. A former sensitive basename must not remain a finding.
        sensitive, benign = ".env.production", "README.md"
        marker = "SYNTHETIC_RENAME_AWAY_CONTENT_NOT_A_SECRET"
        (self.root / sensitive).write_text(marker, encoding="utf-8")
        self.git("add", "--", sensitive)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm", "baseline")
        self.git("mv", "--", sensitive, benign)

        changed = subprocess.run(
            ["git", "-C", str(self.root), "diff", "--cached", "--name-status", "-z"],
            check=True, capture_output=True,
        ).stdout
        self.assertTrue(changed.startswith(b"R"), changed)
        self.assertEqual(create_context(self.root, staged=True).staged_paths,
                         (benign,))
        self.assertEqual(run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        ), [])
        self.assertEqual(run_git_path_checks(create_context(self.root)), [])
        for command in ("staged", "scan"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            self.assertFalse(any(f["rule_id"] == "KLY-GIT-001"
                                 for f in json.loads(output)["findings"]))
            for private in (sensitive, benign, marker):
                self.assertNotIn(private, output + errors)

    def test_staged_deletion_does_not_re_report_removed_sensitive_name(self):
        # D is intentionally excluded: a deleted file is absent from the
        # current index. Historical Git exposure requires separate analysis.
        sensitive, benign = ".env.production", "README.md"
        marker = "SYNTHETIC_DELETION_CONTENT_NOT_A_SECRET"
        for name in (sensitive, benign):
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", sensitive, benign)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm", "baseline")
        self.git("rm", "-q", "--", sensitive)

        deleted = subprocess.run(
            ["git", "-C", str(self.root), "diff", "--cached", "--name-only",
             "--diff-filter=D", "-z"],
            check=True, capture_output=True,
        )
        self.assertEqual(deleted.stdout, sensitive.encode() + b"\0")
        self.assertEqual(create_context(self.root, staged=True).staged_paths, ())
        self.assertEqual(run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        ), [])
        self.assertEqual(run_git_path_checks(create_context(self.root)), [])
        for command in ("staged", "scan"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            self.assertFalse(any(f["rule_id"] == "KLY-GIT-001"
                                 for f in json.loads(output)["findings"]))
            self.assertNotIn(sensitive, output + errors)
            self.assertNotIn(marker, output + errors)


if __name__ == "__main__":
    unittest.main()
