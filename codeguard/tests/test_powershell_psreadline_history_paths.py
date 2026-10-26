"""Synthetic PSReadLine Git history-path tests (partial Issue #5)."""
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


CUE = ("medium", "possible-powershell-history filename")
HISTORY_PATH = "profile/PSReadLine/ConsoleHost_history.txt"


class PSReadLineFilenameTests(unittest.TestCase):
    def test_exact_parent_basename_and_casefolding(self):
        for path in (
            "PSReadLine/ConsoleHost_history.txt",
            HISTORY_PATH,
            "APPDATA/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
            "psreadline/consolehost_HISTORY.TXT",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_near_misses_samples_and_existing_history_classification(self):
        for path in (
            "ConsoleHost_history.txt",
            "profile/Other/ConsoleHost_history.txt",
            "PSReadLine/ConsoleHost_history.txt.bak",
            "PSReadLine/ConsoleHost_history.txt.example",
            "PSReadLine/ConsoleHost_history.txt.sample",
            "PSReadLine/ConsoleHost_history.txtx",
            "PSReadLine/ConsoleHost_history.log",
            "PSReadLine/ConsoleHost_history.txt/notes.txt",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)
        self.assertEqual(
            _classify(b".bash_history"),
            ("medium", "possible-cli-history filename"),
        )
        self.assertEqual(
            _classify(b".envrc"),
            ("medium", "possible-direnv-config filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class PSReadLineGitTests(unittest.TestCase):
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

    def write_history(self):
        file = self.root / HISTORY_PATH
        file.parent.mkdir(parents=True, exist_ok=True)
        marker = "SYNTHETIC_POWERSHELL_HISTORY_NO_REAL_CREDENTIALS"
        file.write_text(marker, encoding="utf-8")
        return file, marker

    def test_staged_index_after_worktree_deletion_and_redacted_output(self):
        file, marker = self.write_history()
        unrelated = self.root / "other" / "ConsoleHost_history.txt"
        unrelated.parent.mkdir()
        unrelated.write_text(marker, encoding="utf-8")
        self.git("add", "--", HISTORY_PATH, "other/ConsoleHost_history.txt")
        file.unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings,
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
        )
        self.assertEqual(
            findings[0]["metadata"]["path_sha256"],
            hashlib.sha256(HISTORY_PATH.encode()).hexdigest(),
        )
        self.assertEqual(
            (findings[0]["severity"], findings[0]["confidence"],
             findings[0]["metadata"]["pattern"]),
            ("medium", "possible", CUE[1]),
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            selected = [
                f for f in json.loads(output)["findings"]
                if f["rule_id"] == "KLY-GIT-001"
            ]
            self.assertEqual(len(selected), 1)
            self.assertEqual(output, self.invoke(command)[1])
            for sensitive in (HISTORY_PATH, "ConsoleHost_history.txt", marker):
                self.assertNotIn(sensitive, output + errors)

    def test_ci_threshold_and_committed_staged_separation(self):
        self.write_history()
        self.git("add", "--", HISTORY_PATH)
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c",
            "user.email=fixture@example.invalid", "commit", "-qm",
            "synthetic PSReadLine history fixture",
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
