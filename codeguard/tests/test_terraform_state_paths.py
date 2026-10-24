"""Synthetic acceptance for Terraform state and native backup Git filename cues.

Fixtures contain no real Terraform state, providers, tokens or cloud resources.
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


CUE = ("high", "possible-terraform-state filename")


class TerraformStateFilenameTests(unittest.TestCase):
    def test_exact_state_and_native_backup_suffixes(self):
        for path in (
            "terraform.tfstate", "production.tfstate", "prod.us-east-1.tfstate",
            "nested/terraform.tfstate", "terraform.tfstate.d/dev/terraform.tfstate",
            "terraform.tfstate.backup", "nested/production.tfstate.backup",
            "TERRAFORM.TFSTATE", "Nested/PROD.TFSTATE.BACKUP",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_samples_near_misses_and_non_state_files_excluded(self):
        for path in (
            ".tfstate", ".tfstate.backup", "tfstate", "tfstate.backup",
            "terraform.tfstatex", "terraform.tfstate.backupx",
            "terraform.tfstate.example", "terraform.tfstate.sample",
            "terraform.tfstate.template", "terraform.tfstate.dist",
            "terraform.tfstate.backup.example",
            "terraform.tfstate.lock.info", "terraform.tfstate.json",
            "terraform.tf", "terraform.tfvars", "main.tf", "README.md",
            "nested/state.tfstate.example", "terraform.tfstate.bak",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)

    def test_existing_artifact_and_credential_classifications_preserved(self):
        expected = {
            ".env": "configuration-or-key filename",
            ".git-credentials": "possible-git-credential-store filename",
            ".aws/credentials": "possible-aws-credentials filename",
            ".kube/config": "possible-kubeconfig filename",
            ".docker/config.json": "possible-docker-registry-config filename",
            "gcloud/application_default_credentials.json": "possible-gcloud-adc filename",
            "gh/hosts.yml": "possible-gh-cli-hosts filename",
            "db.sql": "data-export-or-backup filename",
            "db.sqlite": "data-export-or-backup filename",
            "backup.zip": "potential-backup-archive filename",
            "app.log": "log filename",
        }
        for path, pattern in expected.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8"))[1], pattern)
        # Native state backups take priority over the generic .backup cue.
        self.assertEqual(_classify(b"terraform.tfstate.backup"), CUE)
        self.assertNotEqual(_classify(b"terraform.tfstate.bak"), CUE)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class TerraformStateGitTests(unittest.TestCase):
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
        marker = "SYNTHETIC_STATE_PLACEHOLDER_NOT_A_SECRET"
        folder = self.root / "terraform.tfstate.d" / "development"
        folder.mkdir(parents=True)
        state = folder / "terraform.tfstate.backup"
        state.write_text(marker, encoding="utf-8")
        relative = "terraform.tfstate.d/development/terraform.tfstate.backup"
        self.git("add", "--", relative)
        state.unlink()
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
        self.assertNotIn(marker, output)
        self.assertNotIn(relative, output)

    def test_cli_determinism_sample_exclusion_and_post_commit_state(self):
        marker = "SYNTHETIC_TERRAFORM_STATE_PLACEHOLDER"
        (self.root / "terraform.tfstate").write_text(marker, encoding="utf-8")
        (self.root / "terraform.tfstate.example").write_text("SAFE_SAMPLE", encoding="utf-8")
        self.git("add", "--", "terraform.tfstate", "terraform.tfstate.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], CUE[1])
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn("terraform.tfstate", output + errors)
        staged_status, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_status, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 1,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Terraform filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
