"""Failure injection for thread construction before the Git-index reader starts.

The subprocess has already been spawned when Thread(...) is constructed.
A constructor failure must terminate that child, avoid a racing pipe close,
and never disclose the underlying exception in a formatted traceback.
"""
import traceback
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class ReaderThreadConstructorCleanupTests(unittest.TestCase):
    def test_constructor_failure_terminates_child_without_exposing_details(self):
        for failure in (RuntimeError("PRIVATE_CONSTRUCTOR_MARKER"),
                        TypeError("PRIVATE_CONSTRUCTOR_MARKER")):
            with self.subTest(exception_type=type(failure).__name__):
                process = Mock()
                process.pid = None
                process.poll.return_value = None
                process.stdout = Mock()
                process.wait.return_value = 0
                with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                           return_value=process), patch(
                           "codeguard.scanners.index_blobs.threading.Thread",
                           side_effect=failure):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output("/synthetic/repository")
                self.assertEqual(str(caught.exception),
                                 "Unable to enumerate local Git-index objects.")
                self.assertTrue(caught.exception.__suppress_context__)
                self.assertIsNone(caught.exception.__cause__)
                self.assertNotIn("PRIVATE_CONSTRUCTOR_MARKER",
                                 "".join(traceback.format_exception(caught.exception)))
                process.kill.assert_called_once()
                process.wait.assert_called_once()
                process.stdout.close.assert_not_called()


if __name__ == "__main__":
    unittest.main()
