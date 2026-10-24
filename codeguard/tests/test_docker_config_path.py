"""Synthetic Git metadata tests for exact Docker registry configuration paths."""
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


class DockerConfigPathClassificationTests(unittest.TestCase):
    def test_exact_docker_config_root_nested_and_case_variants(self):
        for path in (
            ".docker/config.json", "app/.docker/config.json",
            ".DOCKER/CONFIG.JSON", "nested/.Docker/Config.Json",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("high", "possible-docker-registry-config filename"),
                )

    def test_generic_json_config_templates_and_near_misses_are_excluded(self):
        safe = (
            "config.json", "docker/config.json", ".docker/config.yaml",
            ".docker/config.example.json", ".docker/config.sample.json",
            ".docker/config.template.json", ".docker/config.dist.json",
            ".docker/config.json.example", ".docker/config.json.sample",
            ".docker/nested/config.json", "app-docker/config.json",
            ".docker/README.md", ".docker/configuration.json",
            ".docker/config.json.txt", ".docker_config.json",
        )
        for path in safe:
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        # Backups retain their existing generic classification, not Docker auth.
        self.assertNotEqual(
            _classify(b".docker/config.json.bak"),
            ("high", "possible-docker-registry-config filename"),
        )

    def test_existing_aws_kube_and_dotfile_cues_are_unchanged(self):
        self.assertEqual(
            _classify(b".aws/credentials"),
            ("high", "possible-aws-credentials filename"),
        )
        self.assertEqual(
            _classify(b".kube/config"),
            ("high", "possible-kubeconfig filename"),
        )
        self.assertEqual(
            _classify(b".pgpass"),
            ("high", "possible-credential-dotfile filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class DockerConfigPathGitTests(unittest.TestCase):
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
        folder = self.root / ".docker"
        folder.mkdir()
        file = folder / "config.json"
        file.write_text('{"auths": {"example.invalid": {}}}', encoding="utf-8")
        self.git("add", ".docker/config.json")
        file.unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(
            finding["metadata"]["pattern"], "possible-docker-registry-config filename"
        )
        self.assertEqual(
            finding["metadata"]["path_sha256"],
            hashlib.sha256(b".docker/config.json").hexdigest(),
        )
        self.assertEqual(
            (finding["severity"], finding["confidence"]), ("high", "possible")
        )
        self.assertNotIn(".docker/config.json", json.dumps(finding))

    def test_cli_redaction_determinism_and_post_commit_staged_boundary(self):
        folder = self.root / ".docker"
        folder.mkdir()
        marker = "SYNTHETIC_DOCKER_CONFIG_NO_REAL_CREDENTIALS"
        (folder / "config.json").write_text(marker, encoding="utf-8")
        (folder / "config.example.json").write_text("SAFE_TEMPLATE", encoding="utf-8")
        self.git("add", ".docker/config.json", ".docker/config.example.json")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [
            finding for finding in json.loads(output)["findings"]
            if finding["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["metadata"]["pattern"],
            "possible-docker-registry-config filename",
        )
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn(".docker/config.json", output + errors)
        self.assertEqual(self.invoke("staged")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic Docker config filename fixtures",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
