"""Synthetic acceptance tests for exact Git credential-store filename cues.

No real credentials or external repositories are accessed.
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


CUE = ("high", "possible-git-credential-store filename")


class CredentialStoreFilenameTests(unittest.TestCase):
    def test_exact_basename_root_nested_and_case_variants(self):
        for name in (
            ".git-credentials", "nested/.git-credentials",
            "project/config/.git-credentials", ".GIT-CREDENTIALS",
            "Nested/.Git-Credentials",
        ):
            with self.subTest(name=name):
                self.assertEqual(_classify(name.encode("utf-8")), CUE)

    def test_samples_near_misses_and_unrelated_names_excluded(self):
        for name in (
            "git-credentials", ".git-credential", ".git-credentialsx",
            ".git-credentials.example", ".git-credentials.sample",
            ".git-credentials.template", ".git-credentials.dist",
            ".git-credentials.bak", ".git-credentials.json",
            "nested/.git-credentials.example", "git/.git-credential",
            ".git/config", "credentials", "README.md",
        ):
            with self.subTest(name=name):
                self.assertNotEqual(_classify(name.encode("utf-8")), CUE)

    def test_existing_credential_and_artifact_cues_unchanged(self):
        expected = {
            ".netrc": "possible-credential-dotfile filename",
            ".npmrc": "possible-credential-dotfile filename",
            ".pypirc": "possible-credential-dotfile filename",
            ".aws/credentials": "possible-aws-credentials filename",
            ".kube/config": "possible-kubeconfig filename",
            ".docker/config.json": "possible-docker-registry-config filename",
            "gcloud/application_default_credentials.json": "possible-gcloud-adc filename",
            "gh/hosts.yml": "possible-gh-cli-hosts filename",
            ".env": "configuration-or-key filename",
            "db.sql": "data-export-or-backup filename",
        }
        for name, pattern in expected.items():
            with self.subTest(name=name):
                self.assertEqual(_classify(name.encode("utf-8"))[1], pattern)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class CredentialStoreGitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=True, capture_output=True,
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_survives_worktree_deletion_and_redacts(self):
        marker = "SYNTHETIC_GIT_STORE_PLACEHOLDER_NOT_A_CREDENTIAL"
        folder = self.root / "nested"
        folder.mkdir()
        (folder / ".git-credentials").write_text(marker, encoding="utf-8")
        self.git("add", "--", "nested/.git-credentials")
        (folder / ".git-credentials").unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(
            (finding["severity"], finding["confidence"], finding["metadata"]["pattern"]),
            ("high", "possible", CUE[1]),
        )
        self.assertEqual(
            finding["metadata"]["path_sha256"],
            hashlib.sha256(b"nested/.git-credentials").hexdigest(),
        )
        output = json.dumps(findings, sort_keys=True)
        self.assertNotIn(marker, output)
        self.assertNotIn("nested/.git-credentials", output)

    def test_cli_determinism_sample_exclusion_and_post_commit_state(self):
        marker = "SYNTHETIC_GIT_CREDENTIAL_STORE_PLACEHOLDER"
        (self.root / ".git-credentials").write_text(marker, encoding="utf-8")
        (self.root / ".git-credentials.example").write_text("SAFE_SAMPLE", encoding="utf-8")
        self.git("add", "--", ".git-credentials", ".git-credentials.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], CUE[1])
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn(".git-credentials", output + errors)
        staged_status, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_status, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 1,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic credential-store filename")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
