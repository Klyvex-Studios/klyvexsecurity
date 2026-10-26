"""Synthetic Redis 7 multipart AOF filename checks (partial Issue #5)."""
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

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


CUE = ("medium", "possible-redis-multipart-aof filename")
REDIS_PATHS = (
    "redis/appendonly.aof.manifest",
    "redis/appendonly.aof.1.base.rdb",
    "redis/appendonly.aof.2.incr.aof",
)


class RedisMultipartAOFFilenameTests(unittest.TestCase):
    def test_manifest_base_incremental_segments_and_casefolding(self):
        for path in (
            "appendonly.aof.manifest", "appendonly.aof.1.base.rdb",
            "appendonly.aof.2.base.aof", "appendonly.aof.3.incr.aof",
            *REDIS_PATHS, "REDIS/APPENDONLY.AOF.MANIFEST",
            "REDIS/APPENDONLY.AOF.7.INCR.AOF",
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), CUE)

    def test_near_misses_samples_and_existing_classifications(self):
        for path in (
            "appendonly.aof.0.base.rdb", "appendonly.aof.01.base.rdb",
            "appendonly.aof.1000000.base.rdb", "appendonly.aof.1.incr.rdb",
            "appendonly.aof.1.base.db", "appendonly.aof.manifest.bak",
            "appendonly.aof.manifest.sample",
            "appendonly.aof.1.incr.aof.example",
            "custom.aof.1.incr.aof", "redis/other.rdb",
            "redis/appendonly.aof.1.incr.aof/notes.txt",
        ):
            with self.subTest(path=path):
                self.assertNotEqual(_classify(path.encode("utf-8")), CUE)
        self.assertEqual(
            _classify(b"redis/appendonly.aof"),
            ("medium", "possible-redis-persistence filename"),
        )
        self.assertEqual(
            _classify(b".bash_history"),
            ("medium", "possible-cli-history filename"),
        )
        self.assertEqual(
            _classify(b"PSReadLine/ConsoleHost_history.txt"),
            ("medium", "possible-powershell-history filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic integration")
class RedisMultipartAOFGitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        subprocess.run(
            ["git", "-C", str(self.root), *args], check=True, capture_output=True
        )

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def write_files(self):
        marker = "SYNTHETIC_REDIS_PLACEHOLDER_NO_REAL_USER_DATA"
        for name in (*REDIS_PATHS, "redis/other.rdb"):
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(marker, encoding="utf-8")
        return marker

    def test_staged_after_worktree_deletion_redaction_and_determinism(self):
        marker = self.write_files()
        self.git("add", "--", *REDIS_PATHS, "redis/other.rdb")
        (self.root / REDIS_PATHS[0]).unlink()
        findings = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual(
            findings,
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
        )
        self.assertEqual(
            {f["metadata"]["path_sha256"] for f in findings},
            {hashlib.sha256(p.encode()).hexdigest() for p in REDIS_PATHS},
        )
        self.assertTrue(all(
            (f["severity"], f["confidence"], f["metadata"]["pattern"])
            == ("medium", "possible", CUE[1]) for f in findings
        ))
        for command in ("scan", "staged"):
            status, output, errors = self.invoke(command)
            self.assertEqual(status, EXIT_OK, errors)
            selected = [
                f for f in json.loads(output)["findings"]
                if f["rule_id"] == "KLY-GIT-001"
            ]
            self.assertEqual(len(selected), 3)
            self.assertEqual(output, self.invoke(command)[1])
            for sensitive in (*REDIS_PATHS, "appendonly.aof.manifest",
                              "appendonly.aof.1.base.rdb", marker):
                self.assertNotIn(sensitive, output + errors)

    def test_ci_threshold_and_committed_vs_staged_separation(self):
        self.write_files()
        self.git("add", "--", *REDIS_PATHS)
        config = self.root / ".klyvex.toml"
        config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_POLICY)
        config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        self.assertEqual(self.invoke("ci")[0], EXIT_OK)
        self.git(
            "-c", "user.name=Fixture", "-c",
            "user.email=fixture@example.invalid", "commit", "-qm",
            "synthetic Redis multipart AOF fixture",
        )
        self.assertEqual(
            run_git_path_checks(create_context(self.root, staged=True), staged_only=True),
            [],
        )
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(tracked), 3)
        self.assertEqual({f["metadata"]["pattern"] for f in tracked}, {CUE[1]})


if __name__ == "__main__":
    unittest.main()
