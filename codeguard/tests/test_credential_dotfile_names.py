"""Synthetic regression coverage for credential-bearing Git filename hints."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


class CredentialDotfileClassificationTests(unittest.TestCase):
    def test_exact_basename_candidates_are_case_insensitive(self):
        for basename in (".netrc", "_netrc", ".pgpass", ".NETRC", "_NETRC", ".PGPASS"):
            with self.subTest(basename=basename):
                self.assertEqual(
                    _classify(("fixtures/nested/" + basename).encode("utf-8")),
                    ("high", "possible-credential-dotfile filename"),
                )

    def test_noncredential_and_example_names_are_not_flagged(self):
        safe = (
            "netrc", "pgpass", "notes.netrc", "config.netrc", "credentials.pgpass",
            ".netrc.example", ".netrc.sample", ".netrc.template",
            ".pgpass.example", ".pgpass.sample", "_netrc.dist",
            ".netrc.example.local", "README.md",
        )
        for basename in safe:
            with self.subTest(basename=basename):
                self.assertIsNone(_classify(("fixtures/" + basename).encode("utf-8")))

    def test_near_miss_names_are_not_mistaken_for_credential_dotfiles(self):
        for basename in (".netrcx", "_netrcx", ".pgpassx", ".netrc2", ".pgpass-old"):
            with self.subTest(basename=basename):
                self.assertIsNone(_classify(basename.encode("utf-8")))


@unittest.skipUnless(shutil.which("git"), "Git is required for integration fixtures")
class CredentialDotfileGitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True
        )

    def test_staged_index_filenames_survive_unstaged_worktree_deletion(self):
        name = ".pgpass"
        (self.root / name).write_text("SYNTHETIC_FIXTURE_NOT_A_PASSWORD", encoding="utf-8")
        self.git("add", name)
        (self.root / name).unlink()
        context = create_context(self.root, staged=True)
        findings = run_git_path_checks(context, staged_only=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["path_sha256"], hashlib.sha256(name.encode()).hexdigest())
        self.assertEqual(findings[0]["confidence"], "possible")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["metadata"]["pattern"], "possible-credential-dotfile filename")

    def test_cli_redaction_determinism_and_committed_staged_boundary(self):
        names = (".netrc", "_netrc", ".pgpass")
        marker = "SYNTHETIC_PRIVATE_FIXTURE_DO_NOT_PRINT"
        for name in names:
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", *names)

        def invoke(command):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main([command, "--project", str(self.root), "--format", "json"])
            return status, stdout.getvalue(), stderr.getvalue()

        status, output, errors = invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [
            item for item in json.loads(output)["findings"]
            if item["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 3)
        self.assertEqual({f["metadata"]["pattern"] for f in findings},
                         {"possible-credential-dotfile filename"})
        self.assertEqual(output, invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        for name in names:
            self.assertNotIn(name, output + errors)

        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "synthetic credential filename fixtures")
        self.assertEqual(run_git_path_checks(create_context(self.root, staged=True),
                                             staged_only=True), [])
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 3)


if __name__ == "__main__":
    unittest.main()
