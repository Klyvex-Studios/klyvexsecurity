"""Synthetic Java/Android keystore Git-path cues; partial Issue #5 acceptance."""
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


class JavaKeystoreFilenameTests(unittest.TestCase):
    def test_extensions_case_and_sample_boundaries(self):
        positives = ("release.jks", "nested/PROD.JCEKS",
                     "android/upload.keystore", "debug.keystore")
        negatives = (".jks", ".jceks", ".keystore", "release.jkss",
                     "release.jks.txt", "release.jks.example",
                     "release.jceks.sample", "release.keystore.template",
                     "release.keystore.dist", "README.md")
        for path in positives:
            with self.subTest(positive=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("medium", "possible-java-keystore filename"),
                )
        for path in negatives:
            with self.subTest(negative=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_index_only_keystore_and_fixed_redacted_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "android").mkdir()
            filename = "android/RELEASE.JKS"
            marker = "SYNTHETIC_KEYSTORE_NEVER_EMIT"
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
                             ("medium", "possible"))
            self.assertEqual(finding["metadata"]["path_sha256"],
                             hashlib.sha256(filename.encode()).hexdigest())
            self.assertEqual(finding["metadata"]["pattern"],
                             "possible-java-keystore filename")
            rendered = json.dumps(findings, sort_keys=True)
            self.assertNotIn(filename, rendered)
            self.assertNotIn(marker, rendered)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))

    def test_cli_determinism_and_medium_threshold(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "release.jceks").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            (root / "release.jceks.sample").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--",
                            "release.jceks", "release.jceks.sample"], check=True)

            def invoke(command):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = main([command, "--project", str(root), "--format", "json"])
                return code, out.getvalue(), err.getvalue()

            for command in ("scan", "staged", "ci"):
                with self.subTest(command=command):
                    code, output, errors = invoke(command)
                    self.assertEqual(code, EXIT_OK)
                    findings = [f for f in json.loads(output)["findings"]
                                if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["severity"], "medium")
                    self.assertNotIn("release.jceks", output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
                    self.assertEqual(output, invoke(command)[1])

            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            code, output, errors = invoke("ci")
            self.assertEqual(code, EXIT_POLICY)
            self.assertNotIn("release.jceks", output + errors)
            self.assertEqual(output, invoke("ci")[1])

    def test_committed_keystore_not_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "release.keystore").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "release.keystore"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic keystore fixture"], check=True)
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["pattern"],
                             "possible-java-keystore filename")


if __name__ == "__main__":
    unittest.main()
