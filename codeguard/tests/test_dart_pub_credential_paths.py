"""Synthetic Dart pub authentication Git-path regressions (partial Issue #5)."""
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


CUE = ("high", "possible-dart-pub-credentials filename")
CANDIDATES = (
    "dart/pub-credentials.json",
    ".config/dart/pub-credentials.json",
    "Library/Application Support/dart/pub-credentials.json",
    "nested/.CONFIG/DART/PUB-CREDENTIALS.JSON",
    ".pub-cache/credentials.json",
    "nested/.PUB-CACHE/CREDENTIALS.JSON",
)


def pub_findings(findings):
    return [
        finding for finding in findings
        if finding["metadata"]["pattern"] == CUE[1]
    ]


class DartPubCredentialClassificationTests(unittest.TestCase):
    def test_modern_and_legacy_exact_paths_and_case_variants(self):
        for path in CANDIDATES:
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode()), CUE)

    def test_unrelated_json_sample_backups_and_prior_rules(self):
        for path in (
            "pub-credentials.json", "credentials.json",
            "dart/credentials.json", "dart/pub-credentials.json.example",
            "dart/pub-credentials.json.sample",
            "dart/pub-credentials.json.template",
            "dart/pub-credentials.json.bak",
            "dart/pub-credentials.json/extra",
            "dart2/pub-credentials.json", ".pub-cache/pub-credentials.json",
            ".pub-cache/credentials", ".pub-cache/credentials.json.bak",
            ".pub-cache/credentials.json.example",
            "pub-cache/credentials.json", ".pub-cache2/credentials.json",
            "nested/dart/other/pub-credentials.json",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode()), CUE)
        self.assertEqual(
            _classify(b"helm/registry/config.json"),
            ("medium", "possible-helm-registry-auth filename"),
        )
        self.assertEqual(
            _classify(b".cargo/credentials.toml"),
            ("high", "possible-cargo-registry-credentials filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class DartPubCredentialGitTests(unittest.TestCase):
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
        marker = "SYNTHETIC_DART_PUB_AUTH_NO_REAL_CREDENTIALS"
        paths = (*CANDIDATES, "credentials.json", "dart/pub-credentials.json.example")
        for relative in paths:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *paths)
        return marker

    def test_staged_index_redaction_determinism_and_deleted_worktree(self):
        marker = self.stage()
        (self.root / CANDIDATES[0]).unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        matches = pub_findings(findings)
        self.assertEqual(len(matches), len(CANDIDATES))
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
            {("high", "possible")},
        )
        expected_ids = {
            "git-path-" + hashlib.sha256(path.encode()).hexdigest()[:24]
            for path in CANDIDATES
        }
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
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
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "critical"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Dart pub credential path fixtures")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), []
        )
        tracked = pub_findings(run_git_path_checks(create_context(self.root)))
        self.assertEqual(len(tracked), len(CANDIDATES))


if __name__ == "__main__":
    unittest.main()
