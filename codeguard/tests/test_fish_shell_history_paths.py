"""Synthetic fish shell history Git filename regression tests (partial Issue #5)."""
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


CUE = ("medium", "possible-fish-shell-history filename")
CANDIDATES = ("fish/fish_history", "nested/FISH/FISH_HISTORY")


class FishHistoryClassificationTests(unittest.TestCase):
    def test_exact_immediate_parent_and_case_variants(self):
        for path in ("fish/fish_history", "nested/fish/fish_history",
                     "nested/FISH/FISH_HISTORY"):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode()), CUE)

    def test_near_misses_fixtures_and_existing_shell_history(self):
        for path in ("fish_history", "other/fish_history",
                     "fish/fish_history.txt",
                     "fish/fish_history.example", "fish/fish_history.sample",
                     "fish/fish_history.template", "fish/fish_history.dist",
                     "fish/fish_historyx", "fish/subdir/fish_history"):
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode()))
        # The existing generic backup rule still applies to .bak names;
        # only the new fish-history cue must reject this near miss.
        self.assertEqual(
            _classify(b"fish/fish_history.bak"),
            ("medium", "data-export-or-backup filename"),
        )
        self.assertEqual(
            _classify(b".bash_history"),
            ("medium", "possible-cli-history filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class FishHistoryGitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args],
                       check=True, capture_output=True)

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def stage(self):
        marker = "SYNTHETIC_FISH_HISTORY_NO_REAL_SECRETS"
        paths = (*CANDIDATES, "fish/fish_history.example",
                 "nested/fish_history", "fish/fish_history.txt")
        for relative in paths:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *paths)
        return marker

    def test_staged_deleted_worktree_redaction_and_determinism(self):
        marker = self.stage()
        (self.root / CANDIDATES[0]).unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            findings,
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True),
        )
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in findings},
            {hashlib.sha256(p.encode()).hexdigest() for p in CANDIDATES},
        )
        self.assertEqual(
            {(f["severity"], f["confidence"], f["metadata"]["pattern"])
             for f in findings},
            {("medium", "possible", CUE[1])},
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            self.assertEqual(
                len([f for f in json.loads(output)["findings"]
                     if f["rule_id"] == "KLY-GIT-001"]), 2
            )
            self.assertEqual(output, self.invoke(command)[1])
            for sensitive in (*CANDIDATES, marker, "fish/fish_history.example"):
                self.assertNotIn(sensitive, output + errors)

    def test_ci_threshold_and_committed_vs_staged_separation(self):
        self.stage()
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic fish shell history fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), []
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(tracked), 2)
        self.assertTrue(all(f["metadata"]["pattern"] == CUE[1] for f in tracked))


if __name__ == "__main__":
    unittest.main()
