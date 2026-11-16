"""POSIX process-group signal failures must not escape Git-index cleanup."""
import os
import threading
import traceback
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


@unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
class IndexKillpgFailureTests(unittest.TestCase):
    def test_killpg_state_error_preserves_sanitized_failure_and_child_cleanup(self):
        for error_type in (RuntimeError, TypeError, ValueError):
            with self.subTest(error_type=error_type.__name__):
                process = Mock()
                process.pid = 123456  # Synthetic only; os.killpg is mocked.
                process.poll.return_value = None
                process.stdout = Mock()
                with patch(
                    "codeguard.scanners.index_blobs.subprocess.Popen",
                    return_value=process,
                ), patch.object(
                    threading.Thread, "start",
                    side_effect=RuntimeError("PRIVATE_THREAD_START"),
                ), patch(
                    "codeguard.scanners.index_blobs.os.killpg",
                    side_effect=error_type("PRIVATE_GROUP_SIGNAL"),
                ) as killpg:
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output("/synthetic/repository")
                self.assertEqual(
                    str(caught.exception),
                    "Unable to enumerate local Git-index objects.",
                )
                rendered = "".join(traceback.format_exception(caught.exception))
                self.assertNotIn("PRIVATE_GROUP_SIGNAL", rendered)
                self.assertNotIn("PRIVATE_THREAD_START", rendered)
                killpg.assert_called_once()
                process.kill.assert_called_once()
                process.wait.assert_called_once()


if __name__ == "__main__":
    unittest.main()
