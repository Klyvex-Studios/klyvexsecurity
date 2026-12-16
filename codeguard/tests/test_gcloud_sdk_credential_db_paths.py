"""Synthetic acceptance tests for exact Cloud SDK credential DB filenames.

No real Google Cloud credentials, SDK installation or network access is used.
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


CUE = ("high", "possible-gcloud-sdk-credential-db filename")


class CloudSdkCredentialDbFilenameTests(unittest.TestCase):
    def test_exact_immediate_gcloud_parent_and_case_variants(self):
        for path in (
            "gcloud/credentials.db",
            "gcloud/access_tokens.db",
            ".config/gcloud/credentials.db",
            "home/user/.config/gcloud/access_tokens.db",
            "GCLOUD/CREDENTIALS.DB",
            "nested/Gcloud/Access_Tokens.Db",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_near_misses_samples_and_other_databases_not_upgraded(self):
        for path in (
            "credentials.db",
            "access_tokens.db",
            "cloud/credentials.db",
            ".config/credentials.db",
            "gcloud/other/credentials.db",
            "gcloud/credentials.db.example",
            "gcloud/access_tokens.db.sample",
            "gcloud/credentials.db.template",
            "gcloud/access_tokens.db.dist",
            "gcloud/credentials.dbx",
            "gcloud/credentials.db.old",
            "gcloud/credentials.json",
            "gcloud/configurations/config_default",
            "gcloud/application_default_credentials.json",
            "project/credentials.db",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)

    def test_prior_rules_and_generic_database_severity_unchanged(self):
        expected = {
            "gcloud/application_default_credentials.json":
                ("high", "possible-gcloud-adc filename"),
            ".azure/msal_token_cache.json":
                ("high", "possible-azure-cli-token-cache filename"),
            ".aws/credentials": ("high", "possible-aws-credentials filename"),
            ".docker/config.json": ("high", "possible-docker-registry-config filename"),
            ".vault-token": ("high", "possible-vault-cli-token filename"),
            "terraform.tfstate": ("high", "possible-terraform-state filename"),
            "project/credentials.db": ("medium", "data-export-or-backup filename"),
            "project/access_tokens.db": ("medium", "data-export-or-backup filename"),
        }
        for path, classification in expected.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), classification)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class CloudSdkCredentialDbGitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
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

    def test_staged_index_after_worktree_deletion_redacts_and_hashes(self):
        directory = self.root / ".config" / "gcloud"
        directory.mkdir(parents=True)
        relative = ".config/gcloud/credentials.db"
        marker = "SYNTHETIC_CLOUD_SDK_DB_PLACEHOLDER_NOT_A_CREDENTIAL"
        path = directory / "credentials.db"
        path.write_text(marker, encoding="utf-8")
        self.git("add", "--", relative)
        path.unlink()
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

    def test_cli_determinism_samples_and_post_commit_behavior(self):
        directory = self.root / "gcloud"
        directory.mkdir()
        marker = "SYNTHETIC_SDK_DB_PLACEHOLDER"
        for name in ("credentials.db", "access_tokens.db"):
            (directory / name).write_text(marker, encoding="utf-8")
        (directory / "credentials.db.example").write_text(
            "SYNTHETIC_SAFE_SAMPLE", encoding="utf-8",
        )
        self.git("add", "--", "gcloud/credentials.db",
                 "gcloud/access_tokens.db", "gcloud/credentials.db.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 2)
        self.assertEqual({f["metadata"]["pattern"] for f in findings}, {CUE[1]})
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        for name in ("credentials.db", "access_tokens.db"):
            self.assertNotIn(name, output + errors)

        staged_status, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_status, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 2,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Cloud SDK filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 2)


if __name__ == "__main__":
    unittest.main()
