import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.core import CodeGuardError, staged_paths_for


class StagedInventoryFailClosedTests(unittest.TestCase):
    def test_missing_nul_terminator_is_rejected(self):
        with patch("codeguard.core._bounded_staged_output", return_value=b".env.production"):
            with self.assertRaises(CodeGuardError) as caught:
                staged_paths_for(Path("."))
            self.assertEqual(str(caught.exception), "Malformed local staged-path inventory.")

    def test_empty_record_is_rejected(self):
        with patch("codeguard.core._bounded_staged_output", return_value=b".env.production\0\0README.md\0"):
            with self.assertRaises(CodeGuardError) as caught:
                staged_paths_for(Path("."))
            self.assertEqual(str(caught.exception), "Malformed local staged-path inventory.")

    def test_leading_empty_record_is_rejected(self):
        with patch("codeguard.core._bounded_staged_output", return_value=b"\0.env.production\0"):
            with self.assertRaises(CodeGuardError) as caught:
                staged_paths_for(Path("."))
            self.assertEqual(str(caught.exception), "Malformed local staged-path inventory.")


if __name__ == "__main__":
    unittest.main()
