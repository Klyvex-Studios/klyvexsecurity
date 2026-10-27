"""Synthetic Redis CLI history Git filename checks (partial Issue #5)."""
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
CANDIDATES = (".rediscli_history", "nested/.REDISCLI_HISTORY")


class RedisCliHistoryClassificationTests(unittest.TestCase):
    def test_exact_basename_nested_casefold(self):
        for path in (".rediscli_history", "nested/.rediscli_history",
                     "NESTED/.REDISCLI_HISTORY"):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode()), CUE)

    def test_near_misses_fixtures_and_existing_history(self):
        for path in ("rediscli_history", ".rediscli_historyx",
                     ".rediscli_history.txt", ".rediscli_history.example",
                     ".rediscli_history.sample", ".rediscli_history.template",
                     ".rediscli_history.dist", "nested/rediscli_history"):
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode()))
        self.assertEqual(_classify(b".psql_history"), CUE)
        self.assertEqual(
            _classify(b"dump.rdb"),
            ("medium", "possible-redis-persistence filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class RedisCliHistoryGitTests(unittest.TestCase):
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
        marker = "SYNTHETIC_REDISCLI_HISTORY_NO_REAL_SECRETS"
        paths = (*CANDIDATES, ".rediscli_history.example",
                 "nested/.rediscli_history.txt")
        for relative in paths:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *paths)
        return marker

    def test_staged_index_worktree_deletion_redaction_determinism(self):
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
            for sensitive in (*CANDIDATES, marker, ".rediscli_history.example"):
                self.assertNotIn(sensitive, output + errors)

    def test_ci_policy_and_committed_vs_staged_separation(self):
        self.stage()
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic redis-cli history fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), []
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(tracked), 2)
        self.assertTrue(all(f["metadata"]["pattern"] == CUE[1] for f in tracked))


if __name__ == "__main__":
    unittest.main()
