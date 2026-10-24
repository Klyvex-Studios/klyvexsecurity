"""Synthetic acceptance for Terraform variable-file Git filename cues.

No Terraform execution, providers, real credentials or network calls.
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


CUE = ("medium", "possible-terraform-variable-values filename")


class TerraformVariableFilenameTests(unittest.TestCase):
    def test_standard_tfvars_suffixes_nested_and_case_variants(self):
        for path in (
            "terraform.tfvars", "production.tfvars", "dev.auto.tfvars",
            "terraform.tfvars.json", "prod.auto.tfvars.json",
            "environments/prod/terraform.tfvars",
            "nested/team.auto.tfvars.json",
            "TERRAFORM.TFVARS", "Nested/PROD.AUTO.TFVARS.JSON",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_empty_stems_near_misses_and_samples_are_not_upgraded(self):
        for path in (
            ".tfvars", ".tfvars.json", "tfvars", "tfvars.json",
            "terraform.tf", "terraform.tfvarsx", "terraform.tfvars.jsonx",
            "terraform.tfvars.example", "terraform.tfvars.sample",
            "terraform.tfvars.template", "terraform.tfvars.dist",
            "prod.auto.tfvars.example", "prod.auto.tfvars.json.sample",
            "terraform.tfvars.json.template", "README.md",
            "terraform.tfstate", "terraform.tfstate.backup",
            "terraform.tfvars.bak", "terraform.tfvars.json.backup",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)

    def test_explicit_sample_stem_tokens_do_not_trigger(self):
        # Terraform examples often put the sample marker *before* .tfvars.
        # Keep whole-token matching so real environment names still alert.
        safe = (
            "example.tfvars", "sample.tfvars.json", "template.auto.tfvars",
            "prod.sample.tfvars", "prod-example.auto.tfvars.json",
            "fixtures_terraform.tfvars", "mock.tfvars", "synthetic.tfvars",
            "team.templates.auto.tfvars.json", "examples.tfvars",
        )
        live = (
            "test.tfvars", "prod_sampled.tfvars", "myexample.tfvars",
            "production.tfvars", "team.auto.tfvars.json",
        )
        for path in safe:
            with self.subTest(sample=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        for path in live:
            with self.subTest(live=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_prior_rules_and_terraform_state_severity_unchanged(self):
        expected = {
            "terraform.tfstate": ("high", "possible-terraform-state filename"),
            "terraform.tfstate.backup": ("high", "possible-terraform-state filename"),
            ".aws/credentials": ("high", "possible-aws-credentials filename"),
            ".docker/config.json": ("high", "possible-docker-registry-config filename"),
            "gcloud/credentials.db": ("high", "possible-gcloud-sdk-credential-db filename"),
            ".vault-token": ("high", "possible-vault-cli-token filename"),
            "project/database.db": ("medium", "data-export-or-backup filename"),
            "prod.auto.tfvars": CUE,
            "prod.auto.tfvars.json": CUE,
        }
        for path, classification in expected.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), classification)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class TerraformVariableGitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True,
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_after_worktree_deletion_hashes_without_disclosure(self):
        folder = self.root / "envs" / "prod"
        folder.mkdir(parents=True)
        relative = "envs/prod/team.auto.tfvars.json"
        marker = "SYNTHETIC_TFVARS_PLACEHOLDER_NOT_A_SECRET"
        path = folder / "team.auto.tfvars.json"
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
            ("medium", "possible", CUE[1]),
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
        marker = "SYNTHETIC_TFVARS_TEST_VALUE_NOT_A_CREDENTIAL"
        for name in ("terraform.tfvars", "prod.auto.tfvars.json"):
            (self.root / name).write_text(marker, encoding="utf-8")
        (self.root / "terraform.tfvars.example").write_text(
            "SAFE_EXAMPLE_ONLY", encoding="utf-8",
        )
        (self.root / "sample.auto.tfvars").write_text(
            "SAFE_SAMPLE_ONLY", encoding="utf-8",
        )
        self.git("add", "--", "terraform.tfvars", "prod.auto.tfvars.json",
                 "terraform.tfvars.example", "sample.auto.tfvars")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 2)
        self.assertEqual({f["metadata"]["pattern"] for f in findings}, {CUE[1]})
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn("terraform.tfvars", output + errors)
        self.assertNotIn("prod.auto.tfvars.json", output + errors)
        self.assertNotIn("sample.auto.tfvars", output + errors)
        staged_status, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_status, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 2,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Terraform variable filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 2)


if __name__ == "__main__":
    unittest.main()
