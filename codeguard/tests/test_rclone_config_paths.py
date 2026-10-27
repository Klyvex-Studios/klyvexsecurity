"""Synthetic rclone configuration Git filename checks (Issue #5 partial)."""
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


CUE = ("medium", "possible-rclone-config filename")
CANDIDATES = ("profiles/rclone/rclone.conf", ".config/rclone/RCLONE.CONF")


class RcloneConfigFilenameClassificationTests(unittest.TestCase):
    def test_exact_parent_casefold_and_nested_paths(self):
        for path in ("rclone/rclone.conf", ".config/rclone/rclone.conf",
                     "NESTED/RCLONE/RCLONE.CONF"):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_near_misses_samples_and_existing_s3cmd_rule(self):
        for path in ("rclone.conf", "other/rclone.conf",
                     "rclone/rclone.conf.old", "rclone/rclone.conf.example",
                     "rclone/rclone.conf.sample", "rclone/rclone.conf.template",
                     "rclone/rclone.conf.dist", "rclone/rclone.conf/notes.txt",
                     "rclone/not-rclone.conf", "rclone/rclone.confx"):
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        self.assertEqual(
            _classify(b".s3cfg"),
            ("medium", "possible-s3cmd-config filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class RcloneConfigGitFilenameTests(unittest.TestCase):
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

    def stage_synthetic_paths(self):
        marker = "SYNTHETIC_RCLONE_CONFIG_PLACEHOLDER_NO_REAL_KEYS"
        paths = (*CANDIDATES, "profiles/other/rclone.conf",
                 "profiles/rclone/rclone.conf.sample")
        for relative in paths:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *paths)
        return marker

    def test_staged_worktree_deletion_hashes_and_redacted_cli(self):
        marker = self.stage_synthetic_paths()
        (self.root / CANDIDATES[0]).unlink()
        findings = run_git_path_checks(create_context(self.root, staged=True),
                                       staged_only=True)
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            findings,
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True),
        )
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in findings},
            {hashlib.sha256(path.encode()).hexdigest() for path in CANDIDATES},
        )
        self.assertEqual(
            {(f["severity"], f["confidence"], f["metadata"]["pattern"])
             for f in findings},
            {("medium", "possible", CUE[1])},
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            selected = [f for f in json.loads(output)["findings"]
                        if f["rule_id"] == "KLY-GIT-001"]
            self.assertEqual(len(selected), 2)
            self.assertEqual(output, self.invoke(command)[1])
            for sensitive in (*CANDIDATES, "rclone.conf", marker):
                self.assertNotIn(sensitive, output + errors)

    def test_ci_thresholds_and_committed_vs_staged_inventory(self):
        self.stage_synthetic_paths()
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        self.git("rm", "--cached", "-f", "--", CANDIDATES[0])
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        self.git("rm", "--cached", "-f", "--", CANDIDATES[1])
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic rclone config path fixture",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True),
            [],
        )
        self.assertEqual(run_git_path_checks(create_context(self.root)), [])


if __name__ == "__main__":
    unittest.main()
