"""Synthetic PKCS#8 .p8 Git filename checks; partial Issue #5 acceptance."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


class Pkcs8P8FilenameTests(unittest.TestCase):
    def test_suffixes_case_and_near_misses(self):
        positives = ("AuthKey_TESTONLY.p8", "nested/PROD.P8", "apns-key.p8")
        negatives = (".p8", "auth.p8x", "auth.p8.txt", "auth.p8.example",
                     "auth.p8.sample", "auth.p8.template", "auth.p8.dist",
                     "public.pem", "README.md")
        for path in positives:
            with self.subTest(positive=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("high", "possible-pkcs8-private-key filename"),
                )
        for path in negatives:
            with self.subTest(negative=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_staged_index_only_and_redacted_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "nested").mkdir()
            filename = "nested/AuthKey_SYNTHETIC.P8"
            marker = "SYNTHETIC_NOT_A_PRIVATE_KEY"
            path = root / filename
            path.write_text(marker, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", filename], check=True)
            path.unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(findings, run_git_path_checks(context))
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual((finding["severity"], finding["confidence"]),
                             ("high", "possible"))
            self.assertEqual(finding["metadata"]["path_sha256"],
                             hashlib.sha256(filename.encode()).hexdigest())
            self.assertEqual(finding["metadata"]["pattern"],
                             "possible-pkcs8-private-key filename")
            rendered = json.dumps(findings, sort_keys=True)
            self.assertNotIn(filename, rendered)
            self.assertNotIn(marker, rendered)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))

    def test_cli_determinism_and_default_high_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "AuthKey_FAKE.p8").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            (root / "AuthKey_FAKE.p8.example").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--",
                            "AuthKey_FAKE.p8", "AuthKey_FAKE.p8.example"], check=True)

            def invoke(command):
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    status = main([command, "--project", str(root), "--format", "json"])
                return status, output.getvalue(), errors.getvalue()

            for command, expected in (("scan", EXIT_OK), ("staged", EXIT_OK),
                                      ("ci", EXIT_POLICY)):
                with self.subTest(command=command):
                    status, output, errors = invoke(command)
                    self.assertEqual(status, expected)
                    matches = [finding for finding in json.loads(output)["findings"]
                               if finding["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(matches), 1)
                    self.assertEqual(matches[0]["severity"], "high")
                    self.assertNotIn("AuthKey_FAKE.p8", output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
                    self.assertEqual(output, invoke(command)[1])

            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
            )
            status, output, errors = invoke("ci")
            self.assertEqual(status, EXIT_OK)
            self.assertNotIn("AuthKey_FAKE.p8", output + errors)

    def test_committed_key_is_not_newly_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "AuthKey_FIXTURE.p8").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "AuthKey_FIXTURE.p8"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic p8 fixture"], check=True)
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["pattern"],
                             "possible-pkcs8-private-key filename")


if __name__ == "__main__":
    unittest.main()
