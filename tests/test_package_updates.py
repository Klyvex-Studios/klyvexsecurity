# SPDX-License-Identifier: MPL-2.0
"""Cross-runtime packaging, update-manifest, and loopback update-endpoint tests."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import generate_update_manifest as manifest_gen

NODE_DIR = ROOT / "runtime" / "node"
NODE_CLI = NODE_DIR / "bin" / "klyvex-security.cjs"
PHP_CLI = ROOT / "runtime" / "php" / "bin" / "klyvex-security"
MANIFEST_PATH = ROOT / "updates" / "manifest.json"
MANIFEST_SCHEMA = ROOT / "specification" / "update-manifest.schema.json"


def _find_php() -> str | None:
    found = shutil.which("php")
    if found:
        return found
    xampp = Path(r"C:\xampp\php\php.exe")
    return str(xampp) if xampp.is_file() else None


class _ManifestServer:
    def __init__(self, routes: dict[str, tuple[int, dict | str]]):
        self.routes = routes
        self._server = None
        self._thread = None

    def __enter__(self) -> str:
        routes = self.routes

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, body = routes.get(self.path, (404, {"error": "not found"}))
                raw = (
                    json.dumps(body).encode("utf-8")
                    if isinstance(body, dict)
                    else str(body).encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format, *args):  # noqa: A002
                return

        self._server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{port}"

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


class PackageUpdateTests(unittest.TestCase):
    def test_update_manifest_in_sync_and_valid(self):
        self.assertTrue(MANIFEST_PATH.is_file(), "updates/manifest.json must exist")
        self.assertTrue(MANIFEST_SCHEMA.is_file(), "update-manifest.schema.json must exist")
        self.assertEqual(manifest_gen.main(["--check"]), 0)
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["packages"]["npm"]["name"], "klyvex-security")
        self.assertEqual(data["packages"]["composer"]["name"], "klyvex-studios/klyvex-security")
        self.assertEqual(data["packages"]["npm"]["version"], data["packages"]["composer"]["version"])
        self.assertTrue(data["endpoint"].startswith("https://"))
        self.assertEqual(len(data["intelligence"]["sha256"]), 64)

        try:
            import jsonschema

            schema = json.loads(MANIFEST_SCHEMA.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator(schema).validate(data)
        except ImportError:
            pass

    def test_root_and_runtime_composer_manifests_match(self):
        root_composer = json.loads((ROOT / "composer.json").read_text(encoding="utf-8"))
        sub_composer = json.loads((ROOT / "runtime" / "php" / "composer.json").read_text(encoding="utf-8"))
        self.assertEqual(root_composer["name"], "klyvex-studios/klyvex-security")
        self.assertEqual(root_composer["name"], sub_composer["name"])
        self.assertEqual(root_composer["version"], sub_composer["version"])
        self.assertEqual(root_composer["license"], "MPL-2.0")
        self.assertIn("runtime/php/bin/klyvex-security", root_composer["bin"])
        self.assertEqual(root_composer["autoload"]["psr-4"]["Klyvex\\Shield\\"], "runtime/php/src/")

    @unittest.skipUnless(shutil.which("node"), "Node.js is required")
    def test_node_cli_and_loopback_update_endpoint(self):
        payload = {
            "schema_version": "0.1.0",
            "release_tag": "v0.9.0",
            "release_notes_url": "https://github.com/Klyvex-Studios/klyvexsecurity/releases/tag/v0.9.0",
            "packages": {
                "npm": {"name": "klyvex-security", "version": "0.9.0"},
                "composer": {"name": "klyvex-studios/klyvex-security", "version": "0.9.0"},
            },
            "intelligence": {
                "version": "2026.12.25.1",
                "sha256": "c" * 64,
                "advisory_count": 15,
            },
        }
        with _ManifestServer({"/manifest.json": (200, payload)}) as base_url:
            proc = subprocess.run(
                [
                    "node",
                    str(NODE_CLI),
                    "check-update",
                    "--endpoint",
                    f"{base_url}/manifest.json",
                    "--allow-insecure-localhost",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            result = json.loads(proc.stdout)
            self.assertEqual(result["status"], "update_available")
            self.assertEqual(result["package"], "klyvex-security")
            self.assertEqual(result["latest_version"], "0.9.0")
            self.assertEqual(result["update_command"], "npm install klyvex-security@0.9.0")

    def test_php_cli_and_loopback_update_endpoint(self):
        php_bin = _find_php()
        if php_bin is None:
            self.skipTest("PHP CLI not available")

        payload = {
            "schema_version": "0.1.0",
            "release_tag": "v0.9.0",
            "release_notes_url": "https://github.com/Klyvex-Studios/klyvexsecurity/releases/tag/v0.9.0",
            "packages": {
                "npm": {"name": "klyvex-security", "version": "0.9.0"},
                "composer": {"name": "klyvex-studios/klyvex-security", "version": "0.9.0"},
            },
            "intelligence": {
                "version": "2026.12.25.1",
                "sha256": "c" * 64,
                "advisory_count": 15,
            },
        }
        selftest = subprocess.run(
            [php_bin, str(PHP_CLI), "selftest", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(json.loads(selftest.stdout)["ok"])

        with _ManifestServer({"/manifest.json": (200, payload)}) as base_url:
            proc = subprocess.run(
                [
                    php_bin,
                    str(PHP_CLI),
                    "check-update",
                    "--endpoint",
                    f"{base_url}/manifest.json",
                    "--allow-insecure-localhost",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            result = json.loads(proc.stdout)
            self.assertEqual(result["status"], "update_available")
            self.assertEqual(result["package"], "klyvex-studios/klyvex-security")
            self.assertEqual(result["latest_version"], "0.9.0")
            self.assertEqual(
                result["update_command"],
                "composer require klyvex-studios/klyvex-security:^0.9.0",
            )

            dry = subprocess.run(
                [
                    php_bin,
                    str(PHP_CLI),
                    "update",
                    "--endpoint",
                    f"{base_url}/manifest.json",
                    "--allow-insecure-localhost",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            dry_data = json.loads(dry.stdout)
            self.assertTrue(dry_data["dry_run"])
            self.assertEqual(dry_data["target_version"], "0.9.0")

    @unittest.skipUnless(shutil.which("npm") and shutil.which("node"), "npm and node required")
    def test_npm_pack_and_local_tarball_install_works(self):
        npm_bin = "npm.cmd" if os.name == "nt" else "npm"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pack = subprocess.run(
                [npm_bin, "pack", "--pack-destination", str(tmp_path)],
                cwd=NODE_DIR,
                capture_output=True,
                text=True,
                check=True,
            )
            tarballs = list(tmp_path.glob("klyvex-security-*.tgz"))
            self.assertEqual(len(tarballs), 1, f"Expected 1 tarball, got {pack.stdout}")

            consumer = tmp_path / "consumer"
            consumer.mkdir()
            (consumer / "package.json").write_text(
                json.dumps({"name": "klyvex-consumer-test", "private": True}),
                encoding="utf-8",
            )
            subprocess.run(
                [npm_bin, "install", "--no-audit", "--no-fund", str(tarballs[0])],
                cwd=consumer,
                capture_output=True,
                text=True,
                check=True,
            )
            smoke = subprocess.run(
                [
                    "node",
                    "-e",
                    (
                        "const k = require('klyvex-security');"
                        "const rt = new k.ShieldRuntime({application_id:'pkg_test',hmac_key:'1234567890123456'});"
                        "const r = rt.recordLoginFailure({source:'198.51.100.1',account:'u@test'});"
                        "if(!r.event || !k.UpdateClient) process.exit(1);"
                        "console.log(JSON.stringify({pkg:k.PACKAGE_NAME,ver:k.PACKAGE_VERSION,ev:r.event.event_type}));"
                    ),
                ],
                cwd=consumer,
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(smoke.stdout)
            self.assertEqual(data["pkg"], "klyvex-security")
            self.assertEqual(data["ev"], "auth.login_failure")


if __name__ == "__main__":
    unittest.main()
