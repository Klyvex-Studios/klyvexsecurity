"""Synthetic tests for exact Azure CLI token-cache Git filename cues.

All file contents are placeholders, not real access tokens or Azure profiles.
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


CUE = ("high", "possible-azure-cli-token-cache filename")


class AzureCliFilenameTests(unittest.TestCase):
    def test_exact_names_immediate_parent_and_case_variants(self):
        for path in (
            ".azure/msal_token_cache.json",
            ".azure/accessTokens.json",
            "nested/.azure/msal_token_cache.json",
            "home/profile/.azure/accessTokens.json",
            ".AZURE/MSAL_TOKEN_CACHE.JSON",
            "NESTED/.Azure/ACCESSTOKENS.JSON",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_near_misses_samples_and_generic_profiles_excluded(self):
        for path in (
            "msal_token_cache.json",
            "accessTokens.json",
            "azure/msal_token_cache.json",
            ".azure/other/msal_token_cache.json",
            ".azure/msal_token_cache.json.example",
            ".azure/msal_token_cache.json.sample",
            ".azure/msal_token_cache.json.template",
            ".azure/accessTokens.json.dist",
            ".azure/msal_token_cache.jsonx",
            ".azure/accessTokens.json.old",
            ".azure/azureProfile.json",
            ".azure/config",
            ".azure/README.md",
            "docs/msal_token_cache.json",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)

    def test_existing_classifications_remain_unchanged(self):
        expected = {
            ".aws/credentials": "possible-aws-credentials filename",
            ".kube/config": "possible-kubeconfig filename",
            ".docker/config.json": "possible-docker-registry-config filename",
            "gcloud/application_default_credentials.json": "possible-gcloud-adc filename",
            "gh/hosts.yml": "possible-gh-cli-hosts filename",
            ".git-credentials": "possible-git-credential-store filename",
            "terraform.tfstate": "possible-terraform-state filename",
            "db.sql": "data-export-or-backup filename",
            ".env.production": "configuration-or-key filename",
        }
        for path, pattern in expected.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8"))[1], pattern)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class AzureCliGitTests(unittest.TestCase):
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
        folder = self.root / ".azure"
        folder.mkdir()
        relative = ".azure/msal_token_cache.json"
        marker = "SYNTHETIC_CACHE_PLACEHOLDER_NOT_A_TOKEN"
        file = folder / "msal_token_cache.json"
        file.write_text(marker, encoding="utf-8")
        self.git("add", "--", relative)
        file.unlink()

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
            hashlib.sha256(relative.encode("utf-8")).hexdigest(),
        )
        output = json.dumps(findings, sort_keys=True)
        self.assertNotIn(relative, output)
        self.assertNotIn(marker, output)
        self.assertEqual(finding["evidence"][0]["type"], "git-metadata")

    def test_cli_determinism_sample_exclusion_and_post_commit_state(self):
        folder = self.root / ".azure"
        folder.mkdir()
        names = ("msal_token_cache.json", "accessTokens.json")
        marker = "SYNTHETIC_AZURE_CLI_PLACEHOLDER"
        for name in names:
            (folder / name).write_text(marker, encoding="utf-8")
        (folder / "msal_token_cache.json.example").write_text(
            "SAFE_SAMPLE_ONLY", encoding="utf-8",
        )
        self.git("add", "--", ".azure/msal_token_cache.json",
                 ".azure/accessTokens.json", ".azure/msal_token_cache.json.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 2)
        self.assertEqual({f["metadata"]["pattern"] for f in findings}, {CUE[1]})
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        for name in names:
            self.assertNotIn(name, output + errors)

        staged_status, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_status, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 2,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Azure CLI filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 2)


if __name__ == "__main__":
    unittest.main()
