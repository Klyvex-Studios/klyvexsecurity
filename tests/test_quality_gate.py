# SPDX-License-Identifier: MPL-2.0
"""Contract tests for the independent multi-language quality gate."""
import importlib.util
import io
from contextlib import redirect_stdout
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts/comprehensive_quality.py"
SPEC = importlib.util.spec_from_file_location("klyvex_quality", MODULE_PATH)
quality = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(quality)


class QualityGateContractTests(unittest.TestCase):
    def setUp(self):
        quality.RESULTS.clear()

    def test_filenames_skip_generated_dependency_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "scripts/check.py").write_text("pass\n")
            (root / "node_modules").mkdir()
            (root / "node_modules/ignored.py").write_text("pass\n")
            with patch.object(quality, "ROOT", root):
                selected = quality.files((".py",))
            self.assertEqual([p.name for p in selected], ["check.py"])

    def test_successful_subprocess_records_pass(self):
        with patch.object(quality.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["python", "-V"], 0, stdout="Python 3.x")):
            self.assertTrue(quality.command("sample", ["python", "-V"]))
        self.assertEqual(quality.RESULTS[0]["status"], "pass")

    def test_windows_npm_shim_is_resolved_without_shell(self):
        result = subprocess.CompletedProcess(["npm.cmd", "test"], 0, stdout="")
        with patch.object(quality.shutil, "which", return_value="C:/Node Tools/npm.cmd"), \
             patch.object(quality.subprocess, "run", return_value=result) as run:
            self.assertTrue(quality.command("node", ["npm", "test"]))
        self.assertEqual(run.call_args.args[0], ["C:/Node Tools/npm.cmd", "test"])
        self.assertFalse(run.call_args.kwargs.get("shell", False))

    def test_smoke_tests_use_the_checkout_interpreter(self):
        with patch.object(quality, "command", return_value=True) as command:
            quality.python_checks()
        calls = [call.args[1] for call in command.call_args_list if "smoke test" in call.args[0]]
        self.assertEqual([args[3] for args in calls], ["scan", "ci", "dev"])
        for args in calls:
            self.assertEqual(args[:3], [quality.sys.executable, "-m", "codeguard"])

    def test_failed_subprocess_records_fail(self):
        with patch.object(quality.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["false"], 3, stdout="test failed")), redirect_stdout(io.StringIO()):
            self.assertFalse(quality.command("synthetic fail", ["false"]))
        self.assertEqual(quality.RESULTS[0]["status"], "fail")

    def test_secret_name_detection_never_prints_credential_content(self):
        filenames = b"README.md\0.env.production\0"
        result = subprocess.CompletedProcess(["git", "ls-files"], 0, stdout=filenames)
        with patch.object(quality.subprocess, "run", return_value=result), redirect_stdout(io.StringIO()):
            quality.security_basics()
        self.assertEqual(quality.RESULTS[-1]["status"], "fail")
        self.assertNotIn(".env.production", json.dumps(quality.RESULTS))

    def test_no_sensitive_file_is_clean(self):
        result = subprocess.CompletedProcess(["git", "ls-files"], 0,
                                             stdout=b"README.md\0scripts/check.py\0")
        with patch.object(quality.subprocess, "run", return_value=result):
            quality.security_basics()
        self.assertEqual(quality.RESULTS[-1]["status"], "pass")


if __name__ == "__main__":
    unittest.main()
