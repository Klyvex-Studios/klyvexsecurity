"""Synthetic IPython history Git-path regression tests (partial Issue #5)."""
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


CUE = ("medium", "possible-ipython-history filename")
CANDIDATES = (
    ".ipython/profile_default/history.sqlite",
    "nested/.IPYTHON/PROFILE_WORK/HISTORY.SQLITE",
)


def ipython_findings(findings):
    return [finding for finding in findings
            if finding["metadata"]["pattern"] == CUE[1]]


class IPythonHistoryClassificationTests(unittest.TestCase):
    def test_conventional_and_named_profiles(self):
        for path in (
            ".ipython/profile_default/history.sqlite",
            ".ipython/profile_work/history.sqlite",
            "nested/.IPYTHON/PROFILE_WORK/HISTORY.SQLITE",
            ".ipython/profile_a-1/history.sqlite",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode()), CUE)

    def test_near_misses_keep_generic_or_sample_classification(self):
        for path in (
            "profile_default/history.sqlite",
            "ipython/profile_default/history.sqlite",
            ".ipython/profiles/history.sqlite",
            ".ipython/profile_/history.sqlite",
            ".ipython/profile_default/history.sqlite3",
            ".ipython/profile_default/history.sqlite.example",
            ".ipython/profile_default/history.sqlite.sample",
            ".ipython/profile_default/history.sqlite.template",
            ".ipython/profile_default/history.sqlite.dist",
            ".ipython/profile_default/history.sqlitex",
            ".ipython/profile_default/notes.txt",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode()), CUE)
        self.assertEqual(
            _classify(b"unrelated/history.sqlite"),
            ("medium", "data-export-or-backup filename"),
        )
        self.assertEqual(
            _classify(b".irb_history"),
            ("medium", "possible-ruby-irb-history filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class IPythonHistoryGitTests(unittest.TestCase):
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
        marker = "SYNTHETIC_IPYTHON_HISTORY_NO_REAL_CREDENTIALS"
        paths = (*CANDIDATES, ".ipython/profile_default/history.sqlite.example",
                 ".ipython/profile_default/notes.txt", "unrelated/history.sqlite")
        for relative in paths:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *paths)
        return marker

    def test_staged_redaction_determinism_and_deleted_worktree(self):
        marker = self.stage()
        (self.root / CANDIDATES[0]).unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        matches = ipython_findings(findings)
        self.assertEqual(len(matches), 2)
        self.assertEqual(
            findings,
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True),
        )
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in matches},
            {hashlib.sha256(path.encode()).hexdigest() for path in CANDIDATES},
        )
        self.assertEqual(
            {(f["severity"], f["confidence"]) for f in matches},
            {("medium", "possible")},
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            # Public JSON sanitization may omit the internal pattern field.
            # Identify the two expected findings by their deterministic IDs.
            expected_ids = {
                "git-path-" + hashlib.sha256(path.encode()).hexdigest()[:24]
                for path in CANDIDATES
            }
            observed_ids = {
                finding["finding_id"] for finding in json.loads(output)["findings"]
                if finding["finding_id"] in expected_ids
            }
            self.assertEqual(observed_ids, expected_ids)
            self.assertEqual(output, self.invoke(command)[1])
            for sensitive in (*CANDIDATES, marker):
                self.assertNotIn(sensitive, output + errors)

    def test_ci_policy_and_tracked_vs_staged_separation(self):
        self.stage()
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic IPython history fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), []
        )
        tracked = ipython_findings(run_git_path_checks(create_context(self.root)))
        self.assertEqual(len(tracked), 2)


if __name__ == "__main__":
    unittest.main()
