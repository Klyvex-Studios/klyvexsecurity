"""Synthetic acceptance for Terraform CLI configuration Git filename cues.

No Terraform execution, real credentials, cloud access, or external repositories.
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


CUE = ("medium", "possible-terraform-cli-config filename")


class TerraformCliConfigFilenameTests(unittest.TestCase):
    def test_exact_unix_and_windows_config_basenames(self):
        for path in (
            ".terraformrc", "terraform.rc", ".TERRAFORMRC", "TERRAFORM.RC",
            "home/.terraformrc", "nested/settings/terraform.rc",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_near_misses_and_explicit_samples_not_classified_as_cli_config(self):
        for path in (
            "terraformrc", ".terraformrcx", "terraform.rcx",
            "my.terraformrc", "sample.terraform.rc", ".terraformrc.example",
            ".terraformrc.sample", "terraform.rc.template", "terraform.rc.dist",
            "terraform.rc.json", "README.md", "config/terraform.cfg",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)

    def test_prior_terraform_and_credential_classifiers_preserved(self):
        expected = {
            "terraform.tfstate": ("high", "possible-terraform-state filename"),
            "terraform.tfstate.backup": ("high", "possible-terraform-state filename"),
            "prod.auto.tfvars": ("medium", "possible-terraform-variable-values filename"),
            "sample.auto.tfvars": None,
            "prod.tfplan": ("medium", "possible-terraform-plan filename"),
            "example.tfplan": None,
            ".aws/credentials": ("high", "possible-aws-credentials filename"),
            ".vault-token": ("high", "possible-vault-cli-token filename"),
        }
        for path, classification in expected.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), classification)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class TerraformCliConfigGitTests(unittest.TestCase):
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
            code = main([command, "--project", str(self.root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_after_worktree_deletion_redacts_name_and_content(self):
        folder = self.root / "nested" / "settings"
        folder.mkdir(parents=True)
        relative = "nested/settings/terraform.rc"
        marker = "SYNTHETIC_TERRAFORM_CONFIG_PLACEHOLDER_NOT_A_TOKEN"
        path = folder / "terraform.rc"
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

    def test_cli_determinism_sample_exclusions_and_post_commit_behavior(self):
        marker = "SYNTHETIC_CONFIG_VALUE_NOT_A_CREDENTIAL"
        names = (".terraformrc", "terraform.rc", ".terraformrc.sample",
                 "terraform.rc.template", "terraform.rcx")
        for name in names:
            (self.root / name).write_text(marker, encoding="utf-8")
        self.git("add", "--", *names)
        code, output, errors = self.invoke("scan")
        self.assertEqual(code, EXIT_OK, errors)
        findings = [
            f for f in json.loads(output)["findings"]
            if f["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 2)
        self.assertEqual({f["metadata"]["pattern"] for f in findings}, {CUE[1]})
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        for name in names:
            self.assertNotIn(name, output + errors)
        staged_code, staged_output, staged_errors = self.invoke("staged")
        self.assertEqual(staged_code, EXIT_OK, staged_errors)
        self.assertEqual(
            len([f for f in json.loads(staged_output)["findings"]
                 if f["rule_id"] == "KLY-GIT-001"]), 2,
        )
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic Terraform CLI config filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 2)


if __name__ == "__main__":
    unittest.main()
