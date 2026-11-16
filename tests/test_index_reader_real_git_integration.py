"""Real-Git smoke tests for the bounded index reader and unusual path bytes."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.scanners.index_blobs import _read_index_output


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


if __name__ == "__main__":
    unittest.main()
