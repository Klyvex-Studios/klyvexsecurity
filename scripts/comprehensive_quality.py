#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bounded, local-first CI validation for Klyvex's evolving Python, Node and PHP stack.

Never accepts a PR number, downloads code, or requires credentials. GitHub Actions
must checkout the exact candidate revision with a read-only token first.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "dist", "build", "__pycache__"}
FIXTURE_MARKERS = ("tests", "fixtures")
RESULTS: list[dict[str, object]] = []


def _is_fixture_path(path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    return len(parts) >= 2 and parts[0] == FIXTURE_MARKERS[0] and parts[1] == FIXTURE_MARKERS[1]


def files(suffixes: tuple[str, ...], folder: Path | None = None, *, include_fixtures: bool = True) -> list[Path]:
    folder = ROOT if folder is None else folder
    return sorted(
        p for p in folder.rglob("*")
        if p.is_file() and p.suffix in suffixes
        and not any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts)
        and (include_fixtures or not _is_fixture_path(p))
    )


def emit(name: str, status: str, details: str = "") -> None:
    safe = re.sub(r"[\r\n\x00-\x1f]+", " ", details)[:180]
    RESULTS.append({"name": name, "status": status, "details": safe})
    print(f"{status.upper():7} {name}: {safe}", flush=True)
    if status == "fail":
        print(f"::error title=Klyvex quality gate::{name} failed; inspect this run's logs", flush=True)


def command(name: str, argv: list[str], cwd: Path = ROOT, timeout: int = 240) -> bool:
    # Resolve Windows command shims (notably npm.cmd) without a shell.
    if argv[0] in {"npm", "composer"}:
        argv = [shutil.which(argv[0]) or argv[0], *argv[1:]]
    print(f"::group::{name}", flush=True)
    try:
        proc = subprocess.run(
            argv, cwd=cwd, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        emit(name, "fail", type(exc).__name__)
        print("::endgroup::", flush=True)
        return False
    if proc.returncode:
        # Avoid copying raw code, secrets or telemetry into PR comments.
        # The restricted CI log remains available to maintainers for diagnosis.
        print((proc.stdout or "")[-5000:], flush=True)
        emit(name, "fail", f"Exit code {proc.returncode}")
    else:
        emit(name, "pass")
    print("::endgroup::", flush=True)
    return proc.returncode == 0


def check_schema() -> None:
    if (ROOT / "scripts/validate_schemas.py").is_file():
        command("Shared JSON schemas and representative examples",
                [sys.executable, "scripts/validate_schemas.py"])
    else:
        emit("Shared JSON schema validation", "skip", "Validator not present")


def python_checks() -> None:
    sources = files((".py",))
    if not sources:
        emit("Python syntax", "skip", "No Python sources")
        return
    command("Python compileall", [sys.executable, "-m", "compileall", "-q",
                                  *[str(p.relative_to(ROOT)) for p in sources]],
            timeout=240)
    if shutil.which("ruff"):
        command("Python security-relevant static lint",
                ["ruff", "check", "--select", "E9,F63,F7,F82",
                 *[str(p.relative_to(ROOT)) for p in sources]], timeout=240)
    else:
        emit("Python security-relevant static lint", "fail", "Ruff is unavailable")
    if (ROOT / "pyproject.toml").is_file():
        command("Python installed dependency consistency",
                [sys.executable, "-m", "pip", "check"])
    tests = ROOT / "codeguard/tests"
    if tests.is_dir() and list(tests.rglob("test_*.py")):
        command("CodeGuard Python regression suite",
                [sys.executable, "-m", "unittest", "discover", "-s",
                 "codeguard/tests", "-p", "test_*.py", "-v"],
                # Git process startup dominates the full Windows integration suite.
                timeout=3600 if os.name == "nt" else 600)
    elif (ROOT / "codeguard/core.py").is_file():
        emit("CodeGuard regression coverage", "fail",
             "CodeGuard implementation exists without a discoverable test suite")
    else:
        emit("CodeGuard regression suite", "skip", "CodeGuard not implemented on this ref")
    tests = ROOT / "tests"
    if tests.is_dir() and list(tests.rglob("test_*.py")):
        command("Shared Python regression suite",
                [sys.executable, "-m", "unittest", "discover", "-s",
                 "tests", "-p", "test_*.py", "-v"], timeout=600)
    if (ROOT / "pyproject.toml").is_file() and (ROOT / "codeguard/core.py").is_file():
        for subcommand in ("scan", "ci"):
            command(f"CodeGuard {subcommand} JSON smoke test",
                    [sys.executable, "-m", "codeguard", subcommand, "--project", ".", "--format", "json"], timeout=240)
        command("CodeGuard dev --once JSON smoke test",
                [sys.executable, "-m", "codeguard", "dev", "--once", "--project", ".", "--format", "json"], timeout=240)


def node_checks() -> None:
    sources = files((".js", ".cjs", ".mjs"), include_fixtures=False)
    if sources and not shutil.which("node"):
        emit("Node syntax", "fail", "Node.js is unavailable")
        return
    for path in sources:
        rel = str(path.relative_to(ROOT))
        command(f"Node syntax {rel}", ["node", "--check", rel])
    packages = sorted(
        path for path in ROOT.rglob("package.json")
        if not any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts)
        and not _is_fixture_path(path)
    )
    if not packages:
        emit("Node package tests", "skip", "No Node package manifests")
        return
    for manifest in packages:
        folder = manifest.parent
        rel = str(folder.relative_to(ROOT))
        try:
            package = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            emit(f"Node package manifest {rel}", "fail", "Invalid package.json")
            continue
        has_deps = bool(package.get("dependencies") or package.get("devDependencies"))
        if has_deps:
            if not (folder / "package-lock.json").is_file():
                emit(f"Node lockfile {rel}", "fail", "Missing package-lock.json for reproducible audit")
                continue
            if not command(f"Node install {rel}",
                           ["npm", "ci", "--ignore-scripts", "--no-fund", "--no-audit"],
                           cwd=folder, timeout=600):
                continue
            command(f"Node production dependency advisory audit {rel}",
                    ["npm", "audit", "--omit=dev", "--audit-level=high"],
                    cwd=folder, timeout=300)
        test_script = package.get("scripts", {}).get("test")
        if test_script and "no test specified" not in test_script:
            command(f"Node unit tests {rel}", ["npm", "test", "--", "--runInBand"]
                    if ("jest" in test_script) else ["npm", "test"],
                    cwd=folder, timeout=600)
        else:
            emit(f"Node test coverage {rel}", "fail", "Node package has no runnable test script")


def php_checks() -> None:
    sources = files((".php",), include_fixtures=False)
    if not sources:
        emit("PHP syntax and tests", "skip", "No PHP source files")
        return
    php_bin = shutil.which("php")
    if not php_bin:
        emit("PHP syntax", "fail", "PHP CLI is unavailable")
        return
    for path in sources:
        command(f"PHP syntax {path.relative_to(ROOT)}",
                [php_bin, "-l", str(path.relative_to(ROOT))])
    ran_suite = False
    php_test_runner = ROOT / "runtime/php/tests/run_tests.php"
    if php_test_runner.is_file():
        command("PHP Shield Runtime unit tests",
                [php_bin, str(php_test_runner.relative_to(ROOT))], timeout=240)
        ran_suite = True
    composer = ROOT / "composer.json"
    if composer.is_file():
        try:
            composer_data = json.loads(composer.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            emit("PHP Composer manifest", "fail", "Invalid composer.json")
            return
        req = composer_data.get("require") or {}
        req_dev = composer_data.get("require-dev") or {}
        has_third_party_deps = any(
            not (k == "php" or k.startswith(("ext-", "lib-", "composer-")))
            for k in (*req.keys(), *req_dev.keys())
        )
        if has_third_party_deps:
            if not (ROOT / "composer.lock").is_file():
                emit("PHP dependencies", "fail", "Missing composer.lock")
            elif shutil.which("composer"):
                command("PHP dependency install", ["composer", "install",
                        "--no-plugins", "--no-scripts", "--no-interaction",
                        "--prefer-dist"], timeout=600)
                if (ROOT / "vendor/bin/phpunit").is_file():
                    command("PHP PHPUnit", [php_bin, "vendor/bin/phpunit"], timeout=600)
                    ran_suite = True
                elif not ran_suite:
                    emit("PHP unit coverage", "fail", "PHP implementation has no PHPUnit executable")
            else:
                emit("PHP dependencies", "fail", "Composer CLI is unavailable")
        else:
            emit("PHP Composer manifest", "pass", "Zero third-party PHP runtime dependencies")
    elif not ran_suite:
        emit("PHP unit coverage", "fail", "PHP implementation lacks Composer/test configuration")


def security_basics() -> None:
    result = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT,
                            capture_output=True, check=False)
    if result.returncode:
        emit("Tracked sensitive artifact check", "fail", "git ls-files failed")
        return
    unsafe = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        name = raw.decode("utf-8", errors="replace")
        path = Path(name)
        lower = path.name.lower()
        if (lower == ".env" or re.fullmatch(r"\.env\.(production|local|staging)", lower)
            or lower in {"id_rsa", "id_ed25519", "credentials.json"}
            or lower.endswith((".p12", ".pfx", ".key"))):
            if not any(part in {"fixtures", "safe", "vulnerable"} for part in path.parts):
                unsafe.append(name)
    if unsafe:
        emit("Tracked sensitive artifact check", "fail",
             f"{len(unsafe)} high-risk tracked filename(s); review git index")
    else:
        emit("Tracked sensitive artifact check", "pass")


def main() -> int:
    check_schema()
    python_checks()
    node_checks()
    php_checks()
    security_basics()
    report = {"revision": os.environ.get("GITHUB_SHA", "local"),
              "checks": RESULTS,
              "failed": sum(x["status"] == "fail" for x in RESULTS),
              "passed": sum(x["status"] == "pass" for x in RESULTS),
              "skipped": sum(x["status"] == "skip" for x in RESULTS)}
    destination = ROOT / "klyvex-quality-results.json"
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Quality gates: {report['passed']} passed, {report['failed']} failed, "
          f"{report['skipped']} not applicable. Details in {destination.name}.")
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
