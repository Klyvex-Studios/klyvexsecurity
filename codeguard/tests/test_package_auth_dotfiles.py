"""Synthetic Git-metadata acceptance for npm/PyPI credential-capable dotfiles.

All contents are placeholders. Filename-only matches do not prove exposure.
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


CUE = ("high", "possible-credential-dotfile filename")


class PackageManagerAuthFilenameTests(unittest.TestCase):
    def test_exact_npmrc_and_pypirc_at_root_and_nested(self):
        for name in (".npmrc", ".pypirc", "nested/.npmrc",
                     "nested/.pypirc", ".NPMRC", "project/.PyPiRc"):
            with self.subTest(name=name):
                self.assertEqual(_classify(name.encode("utf-8")), CUE)

    def test_samples_near_misses_and_generic_config_not_misclassified(self):
        for name in (
            "npmrc", "pypirc", ".npmrcx", ".pypircx", "npm.rc",
            ".npmrc.example", ".npmrc.sample", ".npmrc.template",
            ".npmrc.dist", ".pypirc.example", ".pypirc.sample",
            ".pypirc.template", ".pypirc.dist", "nested/pypirc",
            ".npmrc.local", "pip.conf", ".config/pip/pip.conf",
        ):
            with self.subTest(name=name):
                self.assertNotEqual(_classify(name.encode("utf-8")), CUE)
        # Generic backup handling may still report a .bak path, but the
        # exact credential-dotfile rule must not claim that it is .npmrc.
        self.assertNotEqual(_classify(b".npmrc.bak"), CUE)

    def test_existing_dotfile_and_cloud_cues_stay_unchanged(self):
        expected = {
            ".netrc": "possible-credential-dotfile filename",
            "_netrc": "possible-credential-dotfile filename",
            ".pgpass": "possible-credential-dotfile filename",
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
class PackageManagerAuthGitTests(unittest.TestCase):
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

    def test_staged_git_index_is_independent_of_worktree_and_redacted(self):
        marker = "SYNTHETIC_PACKAGE_AUTH_NOT_A_SECRET"
        (self.root / ".npmrc").write_text(marker, encoding="utf-8")
        nested = self.root / "nested"
        nested.mkdir()
        (nested / ".pypirc").write_text(marker, encoding="utf-8")
        self.git("add", "--", ".npmrc", "nested/.pypirc")
        (self.root / ".npmrc").unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in findings},
            {hashlib.sha256(name.encode("utf-8")).hexdigest()
             for name in (".npmrc", "nested/.pypirc")},
        )
        self.assertTrue(all(
            (f["severity"], f["confidence"], f["metadata"]["pattern"])
            == ("high", "possible", CUE[1]) for f in findings
        ))
        output = json.dumps(findings, sort_keys=True)
        self.assertNotIn(marker, output)
        self.assertNotIn("nested/.pypirc", output)
        self.assertNotIn('".npmrc"', output)

    def test_cli_determinism_and_committed_vs_staged_boundary(self):
        marker = "SYNTHETIC_NPMRC_CONTENT_NOT_A_TOKEN"
        (self.root / ".npmrc").write_text(marker, encoding="utf-8")
        (self.root / ".npmrc.example").write_text("SAFE_SAMPLE", encoding="utf-8")
        self.git("add", "--", ".npmrc", ".npmrc.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], CUE[1])
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn('".npmrc"', output + errors)
        self.assertEqual(self.invoke("staged")[0], EXIT_OK)
        self.git("-c", "user.name=Fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "-qm",
                 "synthetic package-manager auth filenames")
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True),
                                staged_only=True), [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
