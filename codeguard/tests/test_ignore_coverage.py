"""Synthetic local Git ignore policy regression tests."""
import subprocess
import contextlib
import io
import json
from codeguard.cli import EXIT_OK, main
import tempfile
import unittest
from pathlib import Path
from codeguard.core import create_context
from codeguard.scanners.ignore_coverage import run_ignore_coverage

class IgnoreCoverageTests(unittest.TestCase):
    def test_policy_probes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            result = run_ignore_coverage(create_context(root))
            self.assertEqual(result[0]["metadata"]["uncovered_probe_count"], 2)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            result = run_ignore_coverage(create_context(root))
            self.assertEqual(result[0]["metadata"]["uncovered_probe_count"], 1)
            (root / ".gitignore").write_text(".env*\n", encoding="utf-8")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_negation_and_determinism(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text(
                ".env*\n!.env.production\n", encoding="utf-8"
            )
            first = run_ignore_coverage(create_context(root))
            self.assertEqual(first[0]["metadata"]["uncovered_probe_count"], 1)
            self.assertEqual(first, run_ignore_coverage(create_context(root)))
            self.assertEqual(first[0]["confidence"], "possible")
            self.assertEqual(first[0]["severity"], "low")


    def test_personal_excludes_do_not_mask_missing_project_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            excludes = root / "personal-excludes"
            excludes.write_text(".env*\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "config", "--local",
                 "core.excludesFile", str(excludes)], check=True
            )
            finding = run_ignore_coverage(create_context(root))[0]
            self.assertEqual(finding["metadata"]["uncovered_probe_count"], 2)

    def test_repository_info_exclude_is_effective_locally(self):
        # Git's repository-local info/exclude participates in effective ignore
        # checks, even though it is not committed or portable to other clones.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".git" / "info" / "exclude").write_text(
                ".env*\\n".replace("\\n", "\n"), encoding="utf-8"
            )
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_cli_mode_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for mode in ("scan", "ci", "staged"):
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    status = main([mode, "--project", str(root), "--format", "json"])
                self.assertEqual(status, EXIT_OK)
                self.assertEqual(errors.getvalue(), "")
                document = json.loads(output.getvalue())
                ids = [item["rule_id"] for item in document["findings"]]
                self.assertEqual(ids, [] if mode == "staged" else ["KLY-GIT-002"])
                self.assertNotIn(".env.production", output.getvalue())
