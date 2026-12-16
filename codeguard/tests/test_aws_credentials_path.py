"""Synthetic path-boundary checks for AWS shared-credentials Git filenames."""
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


class AwsCredentialsPathClassificationTests(unittest.TestCase):
    def test_exact_immediate_aws_parent_and_credentials_basename(self):
        candidates = (
            ".aws/credentials",
            "nested/.aws/credentials",
            ".AWS/CREDENTIALS",
            "app/.Aws/Credentials",
        )
        for path in candidates:
            with self.subTest(path=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("high", "possible-aws-credentials filename"),
                )

    def test_near_misses_and_sample_files_are_excluded(self):
        safe = (
            "credentials", "aws/credentials", ".aws/credential",
            ".aws/credentials.example", ".aws/credentials.sample",
            ".aws/credentials.template", ".aws/credentials.dist",
            ".aws/credentials.example.local",
            ".aws/credentials.txt", ".aws/credentials/other",
            ".aws/nested/credentials", ".aws/config", ".aws/README.md",
            "app-aws/credentials", ".aws_credentials",
        )
        for path in safe:
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))
        # The pre-existing generic .bak classifier may still report this
        # filename; it must not be misidentified as an AWS credentials file.
        self.assertNotEqual(
            _classify(b".aws/credentials.bak"),
            ("high", "possible-aws-credentials filename"),
        )

    def test_unrelated_exact_credential_dotfiles_keep_their_pattern(self):
        for path in (".netrc", "nested/.pgpass", "_netrc"):
            with self.subTest(path=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("high", "possible-credential-dotfile filename"),
                )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class AwsCredentialsPathGitTests(unittest.TestCase):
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

    def test_staged_git_metadata_survives_unstaged_worktree_deletion(self):
        folder = self.root / ".aws"
        folder.mkdir()
        file = folder / "credentials"
        file.write_text("SYNTHETIC_NO_CREDENTIALS", encoding="utf-8")
        self.git("add", ".aws/credentials")
        file.unlink()
        findings = run_git_path_checks(create_context(self.root, staged=True), staged_only=True)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["metadata"]["pattern"], "possible-aws-credentials filename")
        self.assertEqual(finding["metadata"]["path_sha256"],
                         hashlib.sha256(b".aws/credentials").hexdigest())
        self.assertEqual((finding["severity"], finding["confidence"]), ("high", "possible"))
        self.assertNotIn("credentials", json.dumps(finding["evidence"]))

    def test_cli_redaction_determinism_and_committed_staged_boundary(self):
        folder = self.root / ".aws"
        folder.mkdir()
        marker = "SYNTHETIC_CONTENT_NEVER_EMIT"
        (folder / "credentials").write_text(marker, encoding="utf-8")
        (folder / "config").write_text("SYNTHETIC_SAFE", encoding="utf-8")
        self.git("add", ".aws/credentials", ".aws/config")
        status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_OK, errors)
        findings = [
            finding for finding in json.loads(output)["findings"]
            if finding["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"],
                         "possible-aws-credentials filename")
        self.assertEqual(output, self.invoke("scan")[1])
        self.assertNotIn(marker, output + errors)
        self.assertNotIn(".aws/credentials", output + errors)
        self.assertNotIn(".aws/config", output + errors)
        self.assertEqual(self.invoke("staged")[0], EXIT_OK)

        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "synthetic AWS filename fixtures")
        self.assertEqual(run_git_path_checks(create_context(self.root, staged=True),
                                             staged_only=True), [])
        self.assertEqual(len(run_git_path_checks(create_context(self.root))), 1)


if __name__ == "__main__":
    unittest.main()
