"""Synthetic acceptance for Terraform saved-plan Git filename cues.

No Terraform execution, real secrets, cloud calls, or external repositories.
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


CUE = ("medium", "possible-terraform-plan filename")


class TerraformPlanFilenameTests(unittest.TestCase):
    def test_saved_plan_conventional_names_and_case_variants(self):
        for name in (
            "tfplan", "TFPLAN", "plan.tfplan", "terraform.tfplan",
            "prod.tfplan", "DEV.TFPLAN", "nested/prod.tfplan",
            "envs/staging/terraform.tfplan", "a.tfplan",
        ):
            with self.subTest(path=name):
                self.assertEqual(_classify(name.encode("utf-8")), CUE)

    def test_samples_near_misses_and_unrelated_names(self):
        for name in (
            ".tfplan", "tfplan.txt", "plan.tfplanx", "plan.tfplan.json",
            "plan.out", "mytfplan", "tfplans", "terraform.plan",
            "example.tfplan", "sample.tfplan", "prod.sample.tfplan",
            "prod-example.tfplan", "template.tfplan", "fixture.tfplan",
            "mock.tfplan", "synthetic.tfplan", "plan.tfplan.example",
            "plan.tfplan.sample", "plan.tfplan.template", "README.md",
        ):
            with self.subTest(path=name):
                self.assertIsNone(_classify(name.encode("utf-8")))
        # Whole-token sample matching must not suppress similar live names.
        for name in ("prod_sampled.tfplan", "myexample.tfplan", "test.tfplan"):
            with self.subTest(path=name):
                self.assertEqual(_classify(name.encode("utf-8")), CUE)

    def test_existing_terraform_and_credential_rules_unchanged(self):
        expected = {
            "terraform.tfstate": ("high", "possible-terraform-state filename"),
            "terraform.tfstate.backup": ("high", "possible-terraform-state filename"),
            "prod.auto.tfvars": ("medium", "possible-terraform-variable-values filename"),
            "sample.auto.tfvars": None,
            ".aws/credentials": ("high", "possible-aws-credentials filename"),
            ".vault-token": ("high", "possible-vault-cli-token filename"),
            "db.sqlite": ("medium", "data-export-or-backup filename"),
            "prod_sampled.tfplan": CUE,
        }
        for name, expected_result in expected.items():
            with self.subTest(path=name):
                self.assertEqual(_classify(name.encode("utf-8")), expected_result)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class TerraformPlanGitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True,
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main([command, "--project", str(self.root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_after_worktree_deletion_redacts_filename_and_content(self):
        folder = self.root / "environments" / "prod"
        folder.mkdir(parents=True)
        relative = "environments/prod/terraform.tfplan"
        marker = "SYNTHETIC_PLAN_PLACEHOLDER_NOT_A_SECRET"
        path = folder / "terraform.tfplan"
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
        serialized = json.dumps(findings, sort_keys=True)
        self.assertNotIn(relative, serialized)
        self.assertNotIn(marker, serialized)
        self.assertEqual(finding["evidence"][0]["type"], "git-metadata")

    def test_cli_determinism_sample_exclusions_and_post_commit_behavior(self):
        marker = "SYNTHETIC_PLAN_VALUE_NOT_A_CREDENTIAL"
        names = ("tfplan", "prod.tfplan", "example.tfplan", "plan.tfplan.example")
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
                 "synthetic Terraform plan filename fixture")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 2)


if __name__ == "__main__":
    unittest.main()
