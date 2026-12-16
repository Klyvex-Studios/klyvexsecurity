"""Synthetic MySQL client credential filename cues (partial Issue #5)."""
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


CUES = {
    ".my.cnf": ("high", "possible-mysql-client-config filename"),
    ".mylogin.cnf": ("medium", "possible-mysql-login-store filename"),
}
LIVE_PATHS = ("mysql/.my.cnf", "mysql/.mylogin.cnf")


class MySQLClientFilenameClassificationTests(unittest.TestCase):
    def test_exact_basename_casefold_and_nested_paths(self):
        for name, expected in CUES.items():
            for path in (name, "nested/" + name, "NESTED/" + name.upper()):
                with self.subTest(path=path):
                    self.assertEqual(_classify(path.encode("utf-8")), expected)

    def test_samples_near_misses_and_existing_rules(self):
        for name in (
            "my.cnf", "mylogin.cnf", ".my.cnfx", ".mylogin.cnfx",
            ".my.cnf.example", ".my.cnf.sample", ".my.cnf.template",
            ".mylogin.cnf.dist", "mysql/.my.cnf/notes.txt",
            "mysql/.mylogin.cnf/notes.txt", "mysql/mysql-client.cnf",
        ):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode("utf-8")))
        self.assertEqual(
            _classify(b".vault-token"),
            ("high", "possible-vault-cli-token filename"),
        )
        self.assertEqual(
            _classify(b".netrc"),
            ("high", "possible-credential-dotfile filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class MySQLClientGitFilenameTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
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
        marker = "SYNTHETIC_MYSQL_CLIENT_PLACEHOLDER_NO_REAL_CREDENTIALS"
        for relative in (*LIVE_PATHS, "mysql/my.cnf", "mysql/.my.cnf.example"):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *LIVE_PATHS, "mysql/my.cnf", "mysql/.my.cnf.example")
        return marker

    def test_staged_worktree_deletion_redaction_and_determinism(self):
        marker = self.stage_synthetic_paths()
        (self.root / LIVE_PATHS[0]).unlink()
        context = create_context(self.root, staged=True)
        findings = run_git_path_checks(context, staged_only=True)
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            findings,
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
        )
        self.assertEqual(
            {finding["metadata"]["path_sha256"] for finding in findings},
            {hashlib.sha256(path.encode()).hexdigest() for path in LIVE_PATHS},
        )
        self.assertEqual(
            {(finding["severity"], finding["metadata"]["pattern"]) for finding in findings},
            set(CUES.values()),
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            selected = [
                item for item in json.loads(output)["findings"]
                if item["rule_id"] == "KLY-GIT-001"
            ]
            self.assertEqual(len(selected), 2)
            self.assertEqual(output, self.invoke(command)[1])
            for private in (*LIVE_PATHS, ".my.cnf", ".mylogin.cnf", marker):
                self.assertNotIn(private, output + errors)

    def test_ci_thresholds_and_index_separation(self):
        self.stage_synthetic_paths()
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        self.git("rm", "--cached", "-f", "--", LIVE_PATHS[0])
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic MySQL client path fixture",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(tracked), 1)
        self.assertEqual(tracked[0]["metadata"]["pattern"], CUES[".mylogin.cnf"][1])


if __name__ == "__main__":
    unittest.main()
