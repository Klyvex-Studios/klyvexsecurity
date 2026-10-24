"""Synthetic acceptance for exact GitHub CLI hosts.yml Git filename cues.

No real tokens or external hosts are accessed. Filename matches are advisory.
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


CUE = ("high", "possible-gh-cli-hosts filename")


class GhCliHostsFilenameTests(unittest.TestCase):
    def test_exact_gh_hosts_path_root_nested_and_case_variants(self):
        for name in (
            "gh/hosts.yml", ".config/gh/hosts.yml",
            "nested/.config/gh/hosts.yml", "GH/HOSTS.YML",
            "project/Gh/Hosts.Yml",
        ):
            with self.subTest(name=name):
                self.assertEqual(_classify(name.encode("utf-8")), CUE)

    def test_generic_hosts_samples_near_misses_not_gh_cli_cues(self):
        for name in (
            "hosts.yml", ".config/hosts.yml", "github/hosts.yml",
            "gh/hosts.yaml", "gh/host.yml", "gh/hosts.ymlx",
            "gh/hosts.yml.example", "gh/hosts.yml.sample",
            "gh/hosts.yml.template", "gh/hosts.yml.dist",
            "gh/hosts.yml.bak", ".config/gh/hosts.yml.example",
            ".config/gh/hosts.yml.sample", ".config/gh/hosts.ymlx",
            "gh/subdir/hosts.yml", "gh/hosts.json",
        ):
            with self.subTest(name=name):
                self.assertNotEqual(_classify(name.encode("utf-8")), CUE)

    def test_existing_credential_path_cues_unchanged(self):
        expected = {
            ".npmrc": "possible-credential-dotfile filename",
            ".pypirc": "possible-credential-dotfile filename",
            ".netrc": "possible-credential-dotfile filename",
            ".aws/credentials": "possible-aws-credentials filename",
            ".kube/config": "possible-kubeconfig filename",
            ".docker/config.json": "possible-docker-registry-config filename",
            "gcloud/application_default_credentials.json":
                "possible-gcloud-adc filename",
        }
        for name, pattern in expected.items():
            with self.subTest(name=name):
                self.assertEqual(_classify(name.encode("utf-8"))[1], pattern)


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class GhCliHostsGitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=True,
            capture_output=True,
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_not_worktree_and_findings_redacted(self):
        marker = "SYNTHETIC_GH_CLI_PLACEHOLDER_NOT_A_TOKEN"
        first = self.root / ".config" / "gh"
        second = self.root / "project" / "gh"
        first.mkdir(parents=True)
        second.mkdir(parents=True)
        (first / "hosts.yml").write_text(marker, encoding="utf-8")
        (second / "hosts.yml").write_text(marker, encoding="utf-8")
        self.git("add", "--", ".config/gh/hosts.yml", "project/gh/hosts.yml")
        (first / "hosts.yml").unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in findings},
            {hashlib.sha256(name.encode("utf-8")).hexdigest()
             for name in (".config/gh/hosts.yml", "project/gh/hosts.yml")},
        )
        self.assertTrue(all(
            (f["severity"], f["confidence"], f["metadata"]["pattern"]) ==
            ("high", "possible", CUE[1]) for f in findings
        ))
        output = json.dumps(findings, sort_keys=True)
        self.assertNotIn(marker, output)
        self.assertNotIn(".config/gh/hosts.yml", output)
        self.assertNotIn("project/gh/hosts.yml", output)

    def test_cli_determinism_and_post_commit_staged_exclusion(self):
        marker = "SYNTHETIC_HOSTS_YML_PLACEHOLDER_NOT_A_TOKEN"
        folder = self.root / ".config" / "gh"
        folder.mkdir(parents=True)
        (folder / "hosts.yml").write_text(marker, encoding="utf-8")
        (folder / "hosts.yml.example").write_text("SAFE_SAMPLE", encoding="utf-8")
        self.git("add", "--", ".config/gh/hosts.yml",
                 ".config/gh/hosts.yml.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], CUE[1])
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn(".config/gh/hosts.yml", output + errors)
        self.assertEqual(self.invoke("staged")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic GitHub CLI config filename")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
