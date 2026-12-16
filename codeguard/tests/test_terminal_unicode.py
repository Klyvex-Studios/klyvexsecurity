import unittest
from codeguard.cli import terminal_safe

class OutputSafetyTest(unittest.TestCase):
    def test_format_control(self):
        self.assertEqual(terminal_safe(chr(0x202e)), chr(92) + "u202e")

    def test_line_separator(self):
        self.assertEqual(terminal_safe(chr(0x2028)), chr(92) + "u2028")

    def test_ascii_control(self):
        self.assertEqual(terminal_safe(chr(10)), chr(92) + "x0a")
