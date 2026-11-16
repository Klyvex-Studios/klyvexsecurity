"""Real-Git smoke tests for the bounded index reader and unusual path bytes."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import ScanContext
from codeguard.scanners.index_blobs import _read_index_output, regular_index_blobs


@unittest.skipUnless(subprocess.run(["git", "--version"], capture_output=True).returncode == 0, "git required")
class IndexReaderRealGitTests(unittest.TestCase):
    def test_real_git_index_with_tabs_and_newlines(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", directory], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            names = ("normal.txt", "tab\tname.txt", "line\nname.txt")
            for name in names:
                (root / name).write_bytes(b"safe fixture\n")
            subprocess.run(["git", "-C", directory, "add", "--", "."], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            actual = _read_index_output(root)
            expected = subprocess.check_output(
                ["git", "-C", directory, "ls-files", "--stage", "-z"],
                stderr=subprocess.DEVNULL,
            )
            self.assertEqual(actual, expected)
            self.assertEqual(len(actual.split(b"\0")) - 1, len(names))
            self.assertIn(b"tab\tname.txt\0", actual)
            self.assertIn(b"line\nname.txt\0", actual)

    @unittest.skipUnless(os.name == "posix", "POSIX process group required")
    def test_real_git_index_reader_repeated_success(self):
        # Exercises the success-path group signal and child reap repeatedly.
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["git", "init", "-q", directory], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(8):
                self.assertEqual(_read_index_output(Path(directory)), b"")


    @unittest.skipUnless(os.name == "posix", "symlink fixture requires POSIX")
    def test_real_git_staged_selection_excludes_symlinks_and_preserves_raw_names(self):
        # Regression: staged filtering must compare exact path bytes and must
        # never expose a symlink object as a regular indexed blob.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", directory], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            names = ("normal.txt", "tab\\tname.txt", "line\\nname.txt")
            for name in names:
                (root / name).write_bytes(b"fixture")
            (root / "link.txt").symlink_to("normal.txt")
            subprocess.run(["git", "-C", directory, "add", "--", "."], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            context = ScanContext(root=root, git_root=root,
                                  staged_paths=("tab\\tname.txt", "link.txt"))
            staged = regular_index_blobs(context, staged_only=True)
            self.assertEqual([item.path for item in staged], [b"tab\\tname.txt"])
            self.assertRegex(staged[0].object_id, r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")
            all_blobs = regular_index_blobs(context)
            self.assertEqual(
                [item.path for item in all_blobs],
                sorted(name.encode() for name in names),
            )
            self.assertNotIn(b"link.txt", [item.path for item in all_blobs])


if __name__ == "__main__":
    unittest.main()
