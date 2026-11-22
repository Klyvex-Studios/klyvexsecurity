"""RFC 3339 timestamp regression coverage for CodeGuard findings."""

import unittest

from codeguard.core import validate_finding


class FindingTimestampTests(unittest.TestCase):
    def test_fractional_second_timestamps(self):
        for stamp in (
            "2026-10-11T12:34:56.123Z",
            "2026-10-11T12:34:56.123456+01:00",
            "2026-10-11T12:34:56.9-05:30",
        ):
            with self.subTest(timestamp=stamp):
                finding = {
                    "schema_version": "0.1.0",
                    "finding_id": "synthetic-timestamp-001",
                    "rule_id": "KLY-GIT-001",
                    "rule_version": "0.1.0",
                    "title": "Timestamp validation fixture",
                    "severity": "informational",
                    "confidence": "confirmed",
                    "scope": "codeguard",
                    "evidence": [{"type": "fixture", "summary": "Synthetic timestamp"}],
                    "created_at": stamp,
                }
                self.assertEqual(validate_finding(finding)["created_at"], stamp)


if __name__ == "__main__":
    unittest.main()
