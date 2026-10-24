"""Synthetic Git-index tests for exact Google Cloud SDK ADC filename metadata.

No real cloud account, token, or credential is used.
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


ADC_CUE = ("high", "possible-gcloud-adc filename")


class GoogleCloudAdcClassificationTests(unittest.TestCase):
    def test_exact_gcloud_parent_and_adc_basename(self):
        paths = (
            ".config/gcloud/application_default_credentials.json",
            "gcloud/application_default_credentials.json",
            "project/.config/gcloud/application_default_credentials.json",
            "nested/gcloud/application_default_credentials.json",
            ".CONFIG/GCLOUD/APPLICATION_DEFAULT_CREDENTIALS.JSON",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), ADC_CUE)

    def test_generic_names_samples_and_near_misses_are_not_adc_cues(self):
        paths = (
            "application_default_credentials.json",
            ".config/application_default_credentials.json",
            "google/application_default_credentials.json",
            ".config/gcloud/other.json",
            ".config/gcloud/nested/application_default_credentials.json",
            "gcloud/application-default-credentials.json",
            "gcloud/application_default_credentials.jsonx",
            "gcloud/application_default_credentials.example.json",
            "gcloud/application_default_credentials.sample.json",
            "gcloud/application_default_credentials.json.example",
            "gcloud/application_default_credentials.json.sample",
            "gcloud/application_default_credentials.json.bak",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), ADC_CUE)

    def test_existing_cloud_and_credential_cues_remain_distinct(self):
        cases = {
            ".aws/credentials": "possible-aws-credentials filename",
            ".kube/config": "possible-kubeconfig filename",
            ".docker/config.json": "possible-docker-registry-config filename",
            ".netrc": "possible-credential-dotfile filename",
        }
        for path, expected_pattern in cases.items():
            with self.subTest(path=path):
                result = _classify(path.encode("utf-8"))
                self.assertIsNotNone(result)
                self.assertEqual(result[1], expected_pattern)
                self.assertNotEqual(result, ADC_CUE)


@unittest.skipUnless(shutil.which("git"), "Git is required for synthetic integration")
class GoogleCloudAdcGitTests(unittest.TestCase):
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

    def test_staged_git_index_survives_deleted_worktree_file(self):
        folder = self.root / ".config" / "gcloud"
        folder.mkdir(parents=True)
        path = folder / "application_default_credentials.json"
        path.write_text("SYNTHETIC_ADC_NOT_A_CREDENTIAL", encoding="utf-8")
        relative = ".config/gcloud/application_default_credentials.json"
        self.git("add", relative)
        path.unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["metadata"]["pattern"], ADC_CUE[1])
        self.assertEqual(
            finding["metadata"]["path_sha256"],
            hashlib.sha256(relative.encode("utf-8")).hexdigest(),
        )
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "possible"))
        self.assertNotIn(relative, json.dumps(finding))
        self.assertNotIn("SYNTHETIC_ADC_NOT_A_CREDENTIAL", json.dumps(finding))

    def test_cli_is_deterministic_redacted_and_staged_only_after_commit(self):
        folder = self.root / ".config" / "gcloud"
        folder.mkdir(parents=True)
        marker = "SYNTHETIC_ADC_NOT_A_CREDENTIAL"
        path = folder / "application_default_credentials.json"
        path.write_text(marker, encoding="utf-8")
        (folder / "application_default_credentials.example.json").write_text(
            "SAFE_EXAMPLE", encoding="utf-8"
        )
        self.git("add", ".config/gcloud/application_default_credentials.json",
                 ".config/gcloud/application_default_credentials.example.json")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [
            finding for finding in json.loads(output)["findings"]
            if finding["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], ADC_CUE[1])
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn("application_default_credentials.json", output + errors)
        self.assertEqual(self.invoke("staged")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic ADC metadata fixtures",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
