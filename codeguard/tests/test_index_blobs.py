"""Synthetic regression tests for regular Git-index object inventory."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import create_context
from codeguard.scanners.index_blobs import regular_index_blobs


@unittest.skipUnless(shutil.which("git"), "Git is required")
class GitIndexInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args, input_data=None):
        return subprocess.run(["git", "-C", str(self.root), *args],
                              input=input_data, check=True, capture_output=True)

    def test_index_object_is_stable_when_worktree_changes(self):
        file = self.root / "config.py"
        file.write_text("SYNTHETIC_STAGE_A\n", encoding="utf-8")
        self.git("add", "config.py")
        original = regular_index_blobs(create_context(self.root, staged=True))
        self.assertEqual(len(original), 1)
        self.assertEqual(original[0].path, b"config.py")
        self.assertEqual(len(original[0].object_id), 40)
        file.write_text("SYNTHETIC_UNSTAGED_B\n", encoding="utf-8")
        self.assertEqual(regular_index_blobs(create_context(self.root, staged=True)), original)
        self.assertEqual(
            self.git("cat-file", "blob", original[0].object_id).stdout,
            b"SYNTHETIC_STAGE_A\n",
        )

    def test_staged_empty_does_not_fall_back_to_all_tracked(self):
        (self.root / "config.py").write_text("SYNTHETIC_ONLY\n", encoding="utf-8")
        self.git("add", "config.py")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "baseline")
        self.assertEqual(regular_index_blobs(create_context(self.root, staged=True), staged_only=True), ())
        self.assertEqual(len(regular_index_blobs(create_context(self.root))), 1)

    def test_symlink_is_not_treated_as_regular_blob(self):
        (self.root / "config.py").write_text("SYNTHETIC_ONLY\n", encoding="utf-8")
        try:
            (self.root / "config-link").symlink_to("config.py")
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is not available")
        self.git("add", "config.py", "config-link")
        paths = [entry.path for entry in regular_index_blobs(create_context(self.root))]
        self.assertEqual(paths, [b"config.py"])

    def test_unusual_filenames_are_parsed_without_splitting(self):
        names = ("a\tb.py", "z\nline.py", "accent-\u00e9.py")
        if os.name == "nt":
            from unittest.mock import patch

            oid = self.git("hash-object", "-w", "--stdin", input_data=b"fixture").stdout.strip()
            data = b"".join(b"100644 " + oid + b" 0\t" + name.encode() + b"\0"
                            for name in sorted(names))
            self.enterContext(patch("codeguard.scanners.index_blobs._read_index_output",
                                    return_value=data))
        else:
            for name in names:
                (self.root / name).write_text("SYNTHETIC_ONLY\n", encoding="utf-8")
            self.git("add", "--", *names)
        paths = [item.path for item in regular_index_blobs(create_context(self.root))]
        self.assertEqual(paths, sorted(name.encode("utf-8") for name in names))

    def test_executable_index_blob_is_included(self):
        (self.root / "script.sh").write_text("echo synthetic\n", encoding="utf-8")
        self.git("add", "script.sh")
        self.git("update-index", "--chmod=+x", "script.sh")
        entries = regular_index_blobs(create_context(self.root))
        self.assertEqual([item.path for item in entries], [b"script.sh"])

    def test_unmerged_index_stages_are_excluded(self):
        payload = self.git("hash-object", "-w", "--stdin", input_data=b"")
        # The empty synthetic blob is sufficient for Git-index metadata tests.
        oid = payload.stdout.decode("ascii").strip()
        self.git("update-index", "--add", "--index-info",
                 input_data=(f"100644 {oid} 1\tconflict.txt\n"
                             f"100644 {oid} 2\tconflict.txt\n").encode("ascii"))
        self.assertEqual(regular_index_blobs(create_context(self.root)), ())

    def test_submodule_gitlink_is_not_a_regular_blob(self):
        oid = self.git("hash-object", "-w", "--stdin", input_data=b"").stdout.decode("ascii").strip()
        self.git("update-index", "--add", "--cacheinfo",
                 f"160000,{oid},vendor/submodule")
        self.assertEqual(regular_index_blobs(create_context(self.root)), ())

    def test_inventory_output_limit_fails_closed(self):
        from unittest.mock import patch
        from codeguard.core import CodeGuardError

        (self.root / "synthetic.txt").write_text("fixture", encoding="utf-8")
        self.git("add", "synthetic.txt")
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 1):
            with self.assertRaisesRegex(CodeGuardError, "supported output limit") as raised:
                regular_index_blobs(create_context(self.root))
        self.assertNotIn("synthetic.txt", str(raised.exception))

    def test_inventory_record_limit_fails_closed(self):
        from unittest.mock import patch
        from codeguard.core import CodeGuardError

        for name in ("synthetic-a.txt", "synthetic-b.txt"):
            (self.root / name).write_text("fixture", encoding="utf-8")
        self.git("add", "synthetic-a.txt", "synthetic-b.txt")
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_RECORDS", 1):
            with self.assertRaisesRegex(CodeGuardError, "supported record limit") as raised:
                regular_index_blobs(create_context(self.root))
        self.assertNotIn("synthetic-a.txt", str(raised.exception))
        self.assertNotIn("synthetic-b.txt", str(raised.exception))

    def test_missing_nul_terminator_fails_closed(self):
        from unittest.mock import patch
        from codeguard.core import CodeGuardError

        record = b"100644 " + b"a" * 40 + b" 0\\tsecret.env".replace(b"\\t", b"\t")
        with patch("codeguard.scanners.index_blobs._read_index_output", return_value=record):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index object stream"):
                regular_index_blobs(create_context(self.root))

    def test_empty_nul_record_fails_closed(self):
        from unittest.mock import patch
        from codeguard.core import CodeGuardError

        record = b"100644 " + b"a" * 40 + b" 0\\tsecret.env".replace(b"\\t", b"\t")
        with patch("codeguard.scanners.index_blobs._read_index_output", return_value=record + b"\0\0"):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index object stream"):
                regular_index_blobs(create_context(self.root))

    def test_non_git_project_has_no_index_blobs(self):
        with tempfile.TemporaryDirectory() as other:
            self.assertEqual(regular_index_blobs(create_context(other)), ())


if __name__ == "__main__":
    unittest.main()
