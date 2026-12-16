"""Synthetic direnv configuration filename regression tests (Issue #5)."""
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

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


CUE = ("medium", "possible-direnv-config filename")


class DirenvFilenameTests(unittest.TestCase):
    def test_exact_conventional_basename_casefolds(self):
        for path in (".envrc", ".ENVRC", "project/.envrc", "nested/CONFIG/.EnvRc"):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_sample_and_near_miss_boundaries(self):
        for path in (
            "envrc", "my.envrc", ".envrcx", ".envrc.local",
            ".envrc.example", ".envrc.sample", ".envrc.template",
            ".envrc.dist", "config/envrc", "README.md",
        ):
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        # Preserve existing environment-file and credential checks.
        self.assertEqual(
            _classify(b".env"), ("high", "configuration-or-key filename")
        )
        self.assertEqual(
            _classify(b".vault-token"), ("high", "possible-vault-cli-token filename")
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class DirenvGitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_after_worktree_deletion_and_redacted_determinism(self):
        marker = "SYNTHETIC_DIRENV_PLACEHOLDER_NOT_A_SECRET"
        for name in (".envrc", ".envrc.example", ".envrc.local"):
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", ".envrc", ".envrc.example", ".envrc.local")
        (self.root / ".envrc").unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(
            (finding["severity"], finding["confidence"], finding["metadata"]["pattern"]),
            ("medium", "possible", CUE[1]),
        )
        self.assertEqual(
            finding["metadata"]["path_sha256"],
            hashlib.sha256(b".envrc").hexdigest(),
        )
        self.assertEqual(
            findings, run_git_path_checks(create_context(self.root, staged=True), staged_only=True)
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            selected = [
                f for f in json.loads(output)["findings"] if f["rule_id"] == "KLY-GIT-001"
            ]
            self.assertEqual(len(selected), 1)
            self.assertEqual(output, self.invoke(command)[1])
            for name in (".envrc", ".envrc.example", ".envrc.local", marker):
                self.assertNotIn(name, output + errors)

    def test_ci_policy_and_committed_vs_staged_separation(self):
        (self.root / ".envrc").write_text(
            "export SYNTHETIC_VALUE=fixture_only\n", encoding="utf-8"
        )
        self.git("add", "--", ".envrc")
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c",
            "user.email=fixture@example.invalid", "commit", "-qm",
            "synthetic direnv filename fixture",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(tracked), 1)
        self.assertEqual(tracked[0]["metadata"]["pattern"], CUE[1])


if __name__ == "__main__":
    unittest.main()
