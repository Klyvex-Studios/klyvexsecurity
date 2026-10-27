"""Cross-family synthetic classification and privacy acceptance for Issue #5.

These are designed boundary fixtures, not measurements of real-world accuracy.
No actual credentials, customer data, or external repositories are used.
"""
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

from codeguard.cli import EXIT_OK, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


# Representative candidates across credential stores, deployment artifacts,
# data exports, logs and local developer tooling. A "possible" finding is NOT
# a claim that the named file contains sensitive material.
CANDIDATES = {
    ".env.production": "high",
    ".aws/credentials": "high",
    ".kube/config": "high",
    ".docker/config.json": "high",
    ".npmrc": "high",
    ".pypirc": "high",
    ".netrc": "high",
    ".pgpass": "high",
    ".git-credentials": "high",
    ".vault-token": "high",
    ".gem/credentials": "high",
    ".m2/settings.xml": "medium",
    ".gradle/gradle.properties": "medium",
    ".composer/auth.json": "medium",
    ".bundle/config": "medium",
    "glab-cli/config.yml": "medium",
    ".nuget/NuGet/NuGet.Config": "medium",
    "AppData/Roaming/NuGet/NuGet.Config": "medium",
    "customers-export.csv": "medium",
    "db.sql.gz": "medium",
    "backup.tar.gz": "medium",
    "debug.log": "low",
    "db.sqlite-wal": "medium",
    "prod.tfstate": "high",
    "prod.tfvars": "medium",
    "tfplan": "medium",
    "fish/fish_history": "medium",
    ".node_repl_history": "medium",
}

# Known benign *names* deliberately outside these heuristics. This is not
# evidence that their contents are safe, or that other filename cues are sound.
NONCANDIDATES = (
    ".env.example",
    ".env.sample.local",
    ".env.production.sample",
    "README.md",
    ".aws/config",
    "credentials",
    "NuGet.Config",
    ".nuget/NuGet.Config",
    "AppData/NuGet/NuGet.Config",
    "config.yml",
    "gh/config.yml",
    "glab-cli/config.yml.example",
    ".m2/settings.xml.sample",
    "gradle.properties",
    ".gradle/gradle.properties.sample",
    "composer/auth.json.example",
    "bundle/config",
    "customers-sample-export.csv",
    "release.tar.gz",
    "users.csv",
    "db.sqlite.example",
    "public.pem",
    "db-backup.zip.sample",
    "example.tfvars",
)


class CrossFamilyClassificationTests(unittest.TestCase):
    def test_positive_candidate_matrix(self):
        self.assertEqual(len(CANDIDATES), len(set(CANDIDATES)))
        for path, expected_severity in CANDIDATES.items():
            with self.subTest(candidate=path):
                actual = _classify(path.encode("utf-8"))
                self.assertIsNotNone(actual)
                self.assertEqual(actual[0], expected_severity)
                # Legacy pattern labels are not uniformly prefixed with\n                # "possible-"; confidence is asserted on emitted findings.\n                self.assertIsInstance(actual[1], str)\n                self.assertTrue(actual[1])

    def test_negative_boundary_matrix(self):
        self.assertEqual(len(NONCANDIDATES), len(set(NONCANDIDATES)))
        for path in NONCANDIDATES:
            with self.subTest(non_candidate=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_classification_is_deterministic_across_repeated_calls(self):
        for path in (*CANDIDATES, *NONCANDIDATES):
            encoded = path.encode("utf-8")
            with self.subTest(path=path):
                self.assertEqual(_classify(encoded), _classify(encoded))


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic index fixtures")
class CrossFamilyGitIntegrationTests(unittest.TestCase):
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

    def test_index_only_privacy_and_post_commit_separation(self):
        candidates = (
            ".aws/credentials",
            ".nuget/NuGet/NuGet.Config",
            "db.sql.gz",
            "customers-export.csv",
        )
        noncandidates = (".aws/config", "NuGet.Config", "release.tar.gz", "users.csv")
        marker = "SYNTHETIC_MATRIX_CONTENT_NO_CREDENTIALS"
        for relative in (*candidates, *noncandidates):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(marker, encoding="utf-8")
        self.git("add", "--", *candidates, *noncandidates)

        # A staged index blob must remain scannable without its worktree copy.
        (self.root / candidates[0]).unlink()
        context = create_context(self.root, staged=True)
        findings = run_git_path_checks(context, staged_only=True)
        matched = [f for f in findings if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(matched), len(candidates))
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in matched},
            {hashlib.sha256(path.encode()).hexdigest() for path in candidates},
        )
        self.assertTrue(all(f["confidence"] == "possible" for f in matched))
        self.assertEqual(
            findings, run_git_path_checks(context, staged_only=True)
        )
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            data = json.loads(output)
            self.assertEqual(
                sum(f["rule_id"] == "KLY-GIT-001" for f in data["findings"]),
                len(candidates),
            )
            self.assertEqual(output, self.invoke(command)[1])
            for raw in (*candidates, *noncandidates, marker):
                self.assertNotIn(raw, output + errors)

        self.git(
            "-c", "user.name=Synthetic", "-c",
            "user.email=synthetic@example.invalid", "commit", "-qm",
            "synthetic classification matrix",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(
            sum(f["rule_id"] == "KLY-GIT-001" for f in tracked),
            len(candidates),
        )


if __name__ == "__main__":
    unittest.main()
