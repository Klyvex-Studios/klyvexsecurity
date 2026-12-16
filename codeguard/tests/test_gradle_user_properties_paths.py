"""Synthetic Gradle user-home properties Git-path regression tests (partial Issue #5)."""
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


CUE = ("medium", "possible-gradle-user-properties filename")
CANDIDATES = (
    ".gradle/gradle.properties",
    "nested/.gradle/gradle.properties",
    "project/.GRADLE/GRADLE.PROPERTIES",
    "other/.Gradle/Gradle.Properties",
)


def gradle_findings(findings):
    return [finding for finding in findings
            if finding["metadata"]["pattern"] == CUE[1]]


class GradleUserPropertiesClassificationTests(unittest.TestCase):
    def test_exact_parent_basename_nested_and_case_variants(self):
        for path in CANDIDATES:
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode()), CUE)

    def test_project_properties_near_misses_samples_and_prior_cues(self):
        for path in (
            "gradle.properties", "gradle/gradle.properties",
            "config/gradle.properties", ".gradle/properties",
            ".gradle/gradle.properties.bak", ".gradle/gradle.properties.example",
            ".gradle/gradle.properties.sample", ".gradle/gradle.properties.dist",
            ".gradle/gradle.properties.template", ".gradle/gradle.property",
            ".gradle/other/gradle.properties", ".gradle2/gradle.properties",
            ".gradle/gradle.properties.old",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode()), CUE)
        self.assertEqual(
            _classify(b".m2/settings.xml"),
            ("medium", "possible-maven-user-settings filename"),
        )
        self.assertEqual(
            _classify(b".bundle/config"),
            ("medium", "possible-bundler-config filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class GradleUserPropertiesGitTests(unittest.TestCase):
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
        marker = "SYNTHETIC_GRADLE_PROPERTIES_NO_REAL_CREDENTIALS"
        paths = (*CANDIDATES, "gradle.properties",
                 ".gradle/gradle.properties.example")
        for relative in paths:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(marker, encoding="utf-8")
        self.git("add", "--", *paths)
        return marker

    def test_staged_index_determinism_redaction_and_deleted_worktree(self):
        marker = self.stage()
        (self.root / CANDIDATES[0]).unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        matches = gradle_findings(findings)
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
            {("medium", "possible")},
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
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Gradle properties fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), []
        )
        tracked = gradle_findings(run_git_path_checks(create_context(self.root)))
        self.assertEqual(len(tracked), len(CANDIDATES))


if __name__ == "__main__":
    unittest.main()
