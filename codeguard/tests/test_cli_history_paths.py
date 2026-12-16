"""Synthetic CLI history Git filename checks (partial Issue #5)."""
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


CUE = ("medium", "possible-cli-history filename")
HISTORY_NAMES = (
    ".bash_history", ".zsh_history", ".python_history",
    ".mysql_history", ".psql_history",
)


class CliHistoryFilenameTests(unittest.TestCase):
    def test_exact_names_and_nested_casefolded_paths(self):
        for name in HISTORY_NAMES:
            for path in (name, "nested/" + name, "nested/" + name.upper()):
                with self.subTest(path=path):
                    self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_samples_near_misses_and_existing_classifications(self):
        for path in (
            "bash_history", ".bash_historyx", ".bash_history.local",
            ".bash_history.example", ".zsh_history.sample",
            ".python_history.template", ".mysql_history.dist",
            ".psql_history.txt", "notes.txt",
        ):
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        self.assertEqual(
            _classify(b".envrc"), ("medium", "possible-direnv-config filename")
        )
        self.assertEqual(
            _classify(b".env"), ("high", "configuration-or-key filename")
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class CliHistoryGitTests(unittest.TestCase):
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

    def test_staged_index_redaction_determinism_and_worktree_deletion(self):
        marker = "SYNTHETIC_HISTORY_PLACEHOLDER_NO_REAL_CREDENTIALS"
        names = (*HISTORY_NAMES, ".bash_history.example", ".bash_history.local")
        for name in names:
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", *names)
        (self.root / ".bash_history").unlink()

        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        self.assertEqual(len(findings), len(HISTORY_NAMES))
        self.assertEqual(
            findings, run_git_path_checks(create_context(self.root, staged=True), staged_only=True)
        )
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in findings},
            {hashlib.sha256(n.encode()).hexdigest() for n in HISTORY_NAMES},
        )
        self.assertTrue(all(
            (f["severity"], f["confidence"], f["metadata"]["pattern"])
            == ("medium", "possible", CUE[1]) for f in findings
        ))
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            selected = [
                f for f in json.loads(output)["findings"] if f["rule_id"] == "KLY-GIT-001"
            ]
            self.assertEqual(len(selected), len(HISTORY_NAMES))
            self.assertEqual(output, self.invoke(command)[1])
            for name in names:
                self.assertNotIn(name, output + errors)
            self.assertNotIn(marker, output + errors)

    def test_ci_threshold_and_committed_vs_staged_separation(self):
        (self.root / ".bash_history").write_text(
            "echo SYNTHETIC_ONLY\n", encoding="utf-8"
        )
        self.git("add", "--", ".bash_history")
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c",
            "user.email=fixture@example.invalid", "commit", "-qm",
            "synthetic CLI history fixture",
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
