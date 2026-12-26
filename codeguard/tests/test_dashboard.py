"""Contract tests for private, local HTML summaries."""
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from codeguard.cli import main, EXIT_POLICY
from codeguard.dashboard import advisory_note, render_dashboard


class DashboardTests(unittest.TestCase):
    def test_untrusted_values_never_appear_in_html(self):
        marker = "<script>private</script>"
        item = {"rule_id": marker, "severity": "critical", "location": marker,
                "title": marker, "evidence": [marker], "remediation": marker}
        page = render_dashboard({"mode": marker, "scanners": [marker], "findings": [item, item]})
        self.assertNotIn(marker, page)
        self.assertIn("default-src 'none'", page)
        self.assertIn("<b>2</b>Findings", page)
        self.assertIn("<td>Other</td><td>2</td>", page)
        self.assertIn("Dependency inventory was not run", page)
        self.assertIn("Git metadata unavailable", page)

    def test_ci_html_preserves_policy_exit_and_hides_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "private-client.js").write_text("const opts = {rejectUnauthorized: false};")
            output = io.StringIO()
            with redirect_stdout(output):
                status = main(["ci", "--project", tmp, "--format", "html"])
            self.assertEqual(status, EXIT_POLICY)
            self.assertIn("KLY-TLS-001", output.getvalue())
            self.assertNotIn(tmp, output.getvalue())
            self.assertNotIn("private-client.js", output.getvalue())

    def test_snapshot_refresh_and_expiry_notices(self):
        bundle = SimpleNamespace(generated_at="2026-01-01T00:00:00Z", status="ok", advisories=(1,))
        with patch("codeguard.scanners.dependency_inventory.load_advisory_bundle", return_value=bundle):
            self.assertNotIn("newer", advisory_note(datetime(2026, 1, 30, tzinfo=timezone.utc)))
            self.assertIn("newer", advisory_note(datetime(2026, 1, 31, tzinfo=timezone.utc)))
            bundle.status = "stale"
            self.assertIn("Expired", advisory_note(datetime(2026, 8, 1, tzinfo=timezone.utc)))
            bundle.status = "hash_mismatch"
            bundle.advisories = ()
            self.assertIn("unavailable", advisory_note(datetime(2026, 8, 1, tzinfo=timezone.utc)))
