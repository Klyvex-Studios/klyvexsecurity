"""Synthetic compressed-log filename checks (partial Issue #5)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


@unittest.skipUnless(shutil.which("git"), "Git is required")
class CompressedLogFilenameTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_explicit_compressed_log_suffixes_and_case(self):
        for suffix in (".log.gz", ".log.xz", ".log.bz2",
                       ".log.zst", ".log.zstd", ".log.zip"):
            for name in ("access" + suffix, "nested/ACCESS" + suffix.upper()):
                with self.subTest(name=name):
                    self.assertEqual(
                        _classify(name.encode()), ("low", "compressed-log filename")
                    )

    def test_numeric_rotated_compressed_log_boundaries(self):
        for name in ("access.log.0.gz", "access.log.1.gz",
                     "nested/ACCESS.LOG.42.XZ", "audit.log.999.zip",
                     "events.log.12.zstd", "trace.log.7.bz2",
                     "error.log.3.zst"):
            with self.subTest(name=name):
                self.assertEqual(
                    _classify(name.encode()), ("low", "compressed-log filename")
                )
        for name in (".log.1.gz", "sample.log.1.gz",
                     "nested/fixture.log.2.xz", "mock.log.3.zst",
                     "access.log.01.gz", "access.log.1000.gz",
                     "access.log.-1.gz", "access.log.1.gzip",
                     "access.log.1.gz.tmp", "access.log.2026-10-26.gz"):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))

    def test_fixture_exclusions_and_suffix_boundaries(self):
        for suffix in (".log.gz", ".log.xz", ".log.bz2",
                       ".log.zst", ".log.zstd", ".log.zip"):
            for name in (suffix, "sample" + suffix, "nested/fixture" + suffix,
                         "example" + suffix, "synthetic" + suffix, "mock" + suffix):
                with self.subTest(name=name):
                    self.assertIsNone(_classify(name.encode()))
        for name in ("access.gz", "access.zip", "access.log.gzip",
                     "access.log.zipx", "access.log.zstd.old",
                     "access.logzst", "access.log.zip.tmp"):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))
        self.assertEqual(_classify(b"access.log"), ("low", "log filename"))
        # An explicit backup archive cue retains the existing medium severity.
        self.assertEqual(
            _classify(b"backup.log.zip"), ("medium", "potential-backup-archive filename")
        )

    def test_staged_index_and_deterministic_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = ("access.log.gz", "error.log.xz", "audit.log.bz2",
                     "trace.log.zst", "events.log.zstd", "request.log.zip",
                     "sample.log.gz", ".log.zip", "notes.gz", "log.zip",
                     "access.log.1.gz", "trace.log.2.xz",
                     "sample.log.1.gz", ".log.1.gz")
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            (root / "access.log.gz").unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 8)
            self.assertTrue(all(f["severity"] == "low" for f in findings))
            self.assertTrue(all(f["confidence"] == "possible" for f in findings))
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            for command in ("scan", "staged"):
                with self.subTest(command=command):
                    status, output, errors = self.invoke(root, command)
                    self.assertEqual(status, EXIT_OK)
                    matches = [f for f in json.loads(output)["findings"]
                               if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(matches), 8)
                    self.assertEqual(output, self.invoke(root, command)[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_threshold_and_committed_vs_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "access.log.1.gz").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", "access.log.1.gz")
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "low"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(root, "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit",
                     "-qm", "synthetic compressed log fixture")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True), []
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(tracked[0]["metadata"]["pattern"],
                             "compressed-log filename")


if __name__ == "__main__":
    unittest.main()
