"""Synthetic checks for the exact Vault CLI token-helper filename.

No real Vault token, authentication, service, or network access is used.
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


CUE = ("high", "possible-vault-cli-token filename")


class VaultCliTokenFilenameTests(unittest.TestCase):
    def test_exact_basename_at_root_and_nested_locations(self):
        for path in (
            ".vault-token",
            "home/.vault-token",
            "users/alice/.vault-token",
            ".VAULT-TOKEN",
            "nested/.Vault-Token",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_templates_near_misses_and_unrelated_vault_files_not_flagged(self):
        for path in (
            "vault-token",
            ".vault-tokens",
            ".vault-tokenx",
            ".vault-token.old",
            ".vault-token.example",
            ".vault-token.sample",
            ".vault-token.template",
            ".vault-token.dist",
            ".vault/config.hcl",
            "vault/token",
            "docs/vault-token.md",
            "nested/.vault-token.backup",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)

    def test_prior_metadata_classifications_are_preserved(self):
        expected = {
            ".aws/credentials": "possible-aws-credentials filename",
            ".kube/config": "possible-kubeconfig filename",
            ".docker/config.json": "possible-docker-registry-config filename",
            "gcloud/application_default_credentials.json": "possible-gcloud-adc filename",
            "gh/hosts.yml": "possible-gh-cli-hosts filename",
            ".azure/msal_token_cache.json": "possible-azure-cli-token-cache filename",
            ".git-credentials": "possible-git-credential-store filename",
            "terraform.tfstate": "possible-terraform-state filename",
            ".npmrc": "possible-credential-dotfile filename",
        }
        for path, pattern in expected.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8"))[1], pattern)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class VaultCliTokenGitTests(unittest.TestCase):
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
        relative = ".vault-token"
        marker = "SYNTHETIC_VAULT_HELPER_PLACEHOLDER_NOT_A_TOKEN"
        file = self.root / relative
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

    def test_cli_determinism_templates_and_post_commit_state(self):
        marker = "SYNTHETIC_VAULT_TOKEN_PLACEHOLDER"
        (self.root / ".vault-token").write_text(marker, encoding="utf-8")
        (self.root / ".vault-token.example").write_text(
            "SAFE_TEMPLATE_ONLY", encoding="utf-8",
        )
        self.git("add", "--", ".vault-token", ".vault-token.example")

        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], CUE[1])
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(".vault-token", output + errors)
        self.assertNotIn(marker, output + errors)

        staged_status, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_status, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 1,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Vault filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
