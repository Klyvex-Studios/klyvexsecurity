"""Synthetic Git metadata tests for exact Kubernetes kubeconfig paths."""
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


class KubeconfigPathClassificationTests(unittest.TestCase):
    def test_exact_kubeconfig_root_nested_and_case_variants(self):
        for path in (
            ".kube/config", "app/.kube/config",
            ".KUBE/CONFIG", "nested/.Kube/Config",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("high", "possible-kubeconfig filename"),
                )

    def test_generic_config_sample_and_near_misses_are_excluded(self):
        safe = (
            "config", "kube/config", ".kube/config.yaml",
            ".kube/config.example", ".kube/config.sample",
            ".kube/config.template", ".kube/config.dist",
            ".kube/config.example.local", ".kube/config/other",
            ".kube/nested/config", "app-kube/config",
            ".kube/README.md", ".kube/configuration",
            ".kube/config.txt", ".kube_config",
        )
        for path in safe:
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        # Generic backup classification may still apply, but not kubeconfig.
        self.assertNotEqual(
            _classify(b".kube/config.bak"),
            ("high", "possible-kubeconfig filename"),
        )

    def test_existing_aws_and_credential_dotfile_cues_are_unchanged(self):
        self.assertEqual(
            _classify(b".aws/credentials"),
            ("high", "possible-aws-credentials filename"),
        )
        self.assertEqual(
            _classify(b"nested/.netrc"),
            ("high", "possible-credential-dotfile filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class KubeconfigPathGitTests(unittest.TestCase):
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

    def test_staged_index_path_survives_worktree_deletion(self):
        folder = self.root / ".kube"
        folder.mkdir()
        file = folder / "config"
        file.write_text("SYNTHETIC_NO_TOKENS", encoding="utf-8")
        self.git("add", ".kube/config")
        file.unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["metadata"]["pattern"], "possible-kubeconfig filename")
        self.assertEqual(
            finding["metadata"]["path_sha256"],
            hashlib.sha256(b".kube/config").hexdigest(),
        )
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "possible"))
        self.assertNotIn(".kube/config", json.dumps(finding))

    def test_cli_redaction_determinism_and_post_commit_staged_boundary(self):
        folder = self.root / ".kube"
        folder.mkdir()
        marker = "SYNTHETIC_KUBECONFIG_CONTENT_NOT_A_CREDENTIAL"
        (folder / "config").write_text(marker, encoding="utf-8")
        (folder / "config.example").write_text("SAFE_EXAMPLE", encoding="utf-8")
        self.git("add", ".kube/config", ".kube/config.example")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [
            finding for finding in json.loads(output)["findings"]
            if finding["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], "possible-kubeconfig filename")
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn(".kube/config", output + errors)
        self.assertEqual(self.invoke("staged")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic kubeconfig filename fixtures",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
