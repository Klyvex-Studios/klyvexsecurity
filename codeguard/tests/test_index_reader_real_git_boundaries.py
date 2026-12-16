"""Integration regressions for the bounded Git-index reader with real Git children."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


@unittest.skipUnless(shutil.which("git"), "Git executable required")
class RealGitIndexReaderBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(
            ["git", "init", "-q", str(self.root)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def test_invalid_byte_ceiling_fails_before_git_spawn(self):
        # Negative caps cause read(-1) (unbounded); bool is not a byte count.
        for invalid in (-1, True, 1.5, "1024"):
            with self.subTest(invalid=invalid):
                with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", invalid):
                    with patch("codeguard.scanners.index_blobs.subprocess.Popen") as spawn:
                        with self.assertRaises(CodeGuardError) as caught:
                            _read_index_output(self.root)
                        spawn.assert_not_called()
                        self.assertNotIn(str(self.root), str(caught.exception))

    def test_event_constructor_failure_never_spawns_git(self):
        # Synchronization setup precedes Popen. A failed Event allocation
        # must fail closed without launching an unmanaged Git child.
        with patch("codeguard.scanners.index_blobs.threading.Event",
                   side_effect=RuntimeError("private synchronization details")):
            with patch("codeguard.scanners.index_blobs.subprocess.Popen") as spawn:
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(self.root)
        spawn.assert_not_called()
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("private synchronization details", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_empty_index_succeeds_with_zero_byte_cap(self):
        # A zero-byte Git index inventory must not be rejected as overflow.
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 0):
            self.assertEqual(_read_index_output(self.root), b"")

    def test_one_index_record_fails_closed_with_zero_byte_cap(self):
        # Use an actual index entry, not a mocked Popen status/pipe adapter.
        (self.root / "tracked.txt").write_text("fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", "tracked.txt"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 0):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        self.assertIn("supported output limit", str(caught.exception))
        self.assertNotIn("tracked.txt", str(caught.exception))

    def test_exact_git_inventory_byte_boundary(self):
        # Exercise the exact binary inventory size with a real Git child.
        (self.root / "tracked.txt").write_text("fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", "tracked.txt"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        expected = subprocess.check_output(
            ["git", "-C", str(self.root), "ls-files", "--stage", "-z"],
            stderr=subprocess.DEVNULL,
        )
        self.assertGreater(len(expected), 1)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected)):
            self.assertEqual(_read_index_output(self.root), expected)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected) - 1):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        self.assertIn("supported output limit", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_multibyte_filename_inventory_byte_boundary(self):
        # Git's -z output is byte-framed; character counts must not be used
        # for the inventory ceiling or disclose the staged filename.
        filename = "résumé-秘密.txt"
        (self.root / filename).write_text("fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", filename],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        expected = subprocess.check_output(
            ["git", "-C", str(self.root), "ls-files", "--stage", "-z"],
            stderr=subprocess.DEVNULL,
        )
        self.assertIn(filename.encode("utf-8"), expected)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected)):
            self.assertEqual(_read_index_output(self.root), expected)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected) - 1):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        self.assertIn("supported output limit", str(caught.exception))
        self.assertNotIn(filename, str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_tab_and_newline_filename_binary_framing(self):
        # The first TAB separates Git's metadata from the filename; later
        # TAB and newline bytes belong to the filename, not record delimiters.
        filename = "tab\tnewline\nsecret.txt"
        (self.root / filename).write_text("fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", filename],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        expected = subprocess.check_output(
            ["git", "-C", str(self.root), "ls-files", "--stage", "-z"],
            stderr=subprocess.DEVNULL,
        )
        self.assertIn(filename.encode("utf-8"), expected)
        self.assertEqual(expected.count(b"\0"), 1)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected)):
            self.assertEqual(_read_index_output(self.root), expected)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected) - 1):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        self.assertIn("supported output limit", str(caught.exception))
        self.assertNotIn(filename, str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_filename_with_leading_dash_and_backslash_is_byte_framed(self):
        # Git -z must preserve raw filenames even when shell-like escaping
        # or a leading option marker might otherwise confuse consumers.
        filename = "-option\\literal.txt"
        (self.root / filename).write_text("fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", filename],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        expected = subprocess.check_output(
            ["git", "-C", str(self.root), "ls-files", "--stage", "-z"],
            stderr=subprocess.DEVNULL,
        )
        self.assertIn(filename.encode("utf-8"), expected)
        self.assertEqual(expected.count(b"\0"), 1)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected)):
            self.assertEqual(_read_index_output(self.root), expected)
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected) - 1):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        self.assertNotIn(filename, str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_multiple_records_enforce_aggregate_byte_ceiling(self):
        # A limit large enough for either record individually must not
        # authorize their combined output. This is a real Git subprocess.
        filenames = ("first.txt", "second.txt")
        for filename in filenames:
            (self.root / filename).write_text("fixture", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(self.root), "add", "--", filename],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        expected = subprocess.check_output(
            ["git", "-C", str(self.root), "ls-files", "--stage", "-z"],
            stderr=subprocess.DEVNULL,
        )
        records = expected.split(b"\0")
        self.assertEqual(len(records), 3)
        self.assertEqual(records[-1], b"")
        one_record_limit = max(len(record) + 1 for record in records[:-1])
        self.assertLess(one_record_limit, len(expected))
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", one_record_limit):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        self.assertIn("supported output limit", str(caught.exception))
        for filename in filenames:
            self.assertNotIn(filename, str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", len(expected)):
            self.assertEqual(_read_index_output(self.root), expected)

    def test_false_and_additional_negative_caps_never_spawn_git(self):
        # False is not a valid integer byte ceiling, even though False == 0.
        for invalid in (-2, False):
            with self.subTest(invalid=invalid):
                with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", invalid):
                    with patch("codeguard.scanners.index_blobs.subprocess.Popen") as spawn:
                        with self.assertRaises(CodeGuardError) as caught:
                            _read_index_output(self.root)
                        spawn.assert_not_called()
                        self.assertNotIn(str(self.root), str(caught.exception))

    def test_oversized_real_git_inventory_reaps_child(self):
        # A real Git child that exceeds the inventory cap must be reaped
        # even though the bounded reader rejects its output.
        (self.root / "tracked.txt").write_text("fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", "tracked.txt"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        original_popen = subprocess.Popen
        launched = []

        def capture_popen(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            launched.append(child)
            return child

        with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 0):
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       side_effect=capture_popen):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(self.root)
        self.assertIn("supported output limit", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertEqual(len(launched), 1)
        self.assertIsNotNone(launched[0].poll(), "oversized Git child was not reaped")
        self.assertTrue(launched[0].stdout.closed)

    def test_thread_start_failure_reaps_real_git_child(self):
        # A failure after Popen but before the reader starts must still
        # terminate/reap the actual child and close its unread stdout pipe.
        original_popen = subprocess.Popen
        launched = []

        def capture_popen(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            launched.append(child)
            return child

        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=capture_popen):
            with patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("private thread startup details")):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(self.root)
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("private thread startup details", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(len(launched), 1)
        self.assertIsNotNone(launched[0].poll(), "Git child leaked after thread failure")
        self.assertTrue(launched[0].stdout.closed)

    def test_thread_constructor_failure_reaps_real_git_child(self):
        # Thread allocation may fail after Popen but before start(). The
        # protected cleanup must still reap the child and close its pipe.
        original_popen = subprocess.Popen
        launched = []

        def capture_popen(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            launched.append(child)
            return child

        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=capture_popen):
            with patch("codeguard.scanners.index_blobs.threading.Thread",
                       side_effect=RuntimeError("private thread constructor details")):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(self.root)
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertNotIn("private thread constructor details", str(caught.exception))
        self.assertEqual(len(launched), 1)
        self.assertIsNotNone(launched[0].poll(), "Git child leaked after constructor failure")
        self.assertTrue(launched[0].stdout.closed)

    def test_wait_failure_reaps_real_git_child(self):
        # Fail only the scanner's completion event, not Thread.start()'s
        # internal startup event, which also invokes Event.wait().
        import threading
        original_event = threading.Event
        original_wait = threading.Event.wait
        completion_event = []
        launched = []
        original_popen = subprocess.Popen

        def capture_event():
            event = original_event()
            if not completion_event:
                completion_event.append(event)
            return event

        def injected_wait(event, *args, **kwargs):
            if completion_event and event is completion_event[0]:
                raise RuntimeError("private event wait details")
            return original_wait(event, *args, **kwargs)

        def capture_popen(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            launched.append(child)
            return child

        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=capture_popen):
            with patch("codeguard.scanners.index_blobs.threading.Event",
                       side_effect=capture_event):
                with patch.object(original_event, "wait", new=injected_wait):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output(self.root)
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("private event wait details", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertEqual(len(launched), 1)
        self.assertIsNotNone(launched[0].poll(), "Git child leaked after wait failure")

    def test_git_spawn_failure_is_sanitized_without_retry(self):
        # A failed launcher must not disclose the repository path or attempt
        # a second child after a potentially unsafe subprocess failure.
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=OSError(f"cannot launch Git in {self.root}")) as spawn:
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root)
        spawn.assert_called_once()
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_non_repository_error_is_sanitized(self):
        # Exercise the real nonzero Git exit and verify that the failed
        # inventory does not leave its direct subprocess unreaped.
        original_popen = subprocess.Popen
        launched = []

        def capture_popen(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            launched.append(child)
            return child

        with patch("codeguard.scanners.index_blobs.subprocess.Popen", side_effect=capture_popen):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(self.root / "not-a-repository")
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertEqual(len(launched), 1)
        self.assertIsNotNone(launched[0].poll(), "failed Git child was not reaped")


if __name__ == "__main__":
    unittest.main()
