#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Deterministic detection validation, false-positive review, and benchmark suite.

Validates CodeGuard static scanners (Git paths, ignore coverage, experimental
secret assignments, dependency inventory/advisories, and all 9 language-aware
rules) alongside the PHP Shield Runtime (KLY-RT-001 .. KLY-RT-005), including:

- Per-rule TP/FP/TN/FN, precision, recall, F1, rule_version, and graduation status.
- Runtime threshold tuning verification with explicit rule_version tracking.
- Wall-clock static scanner and runtime throughput benchmarks.
- Strict zero raw-secret / PII leakage verification across emitted outputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from codeguard.core import (  # noqa: E402
    CodeGuardError,
    ScanContext,
    ScannerRegistry,
    build_report,
    validate_finding,
)
from codeguard.scanners import appsec_sinks  # noqa: E402
from codeguard.scanners.dependency_inventory import (  # noqa: E402
    DEFAULT_ADVISORY_PATH,
    RULE_ADVISORY_STATUS,
    RULE_UNSUPPORTED_ECOSYSTEM,
    RULE_VULNERABLE_DEP,
    RULE_VERSION as DEP_RULE_VERSION,
    run_dependency_inventory,
    scanner as dependency_scanner,
)
from codeguard.scanners.git_paths import (  # noqa: E402
    run_git_path_checks,
    scanner as git_path_scanner,
)
from codeguard.scanners.ignore_coverage import (  # noqa: E402
    run_ignore_coverage,
    scanner as ignore_coverage_scanner,
)
from codeguard.scanners.language_rules import (  # noqa: E402
    RULE_CATALOG,
    _SourceFile,
    _check_code_001,
    scan_language_rules,
    scanner as language_rules_scanner,
    unsupported_framework_rules,
)
from codeguard.scanners.secret_assignments import run_secret_assignment_checks  # noqa: E402

SCHEMA_VERSION = "0.1.0"
FRESH_ADVISORY_NOW = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
STALE_ADVISORY_NOW = datetime(2027, 8, 1, 0, 0, 0, tzinfo=timezone.utc)

SAFE_LANG_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "safe" / "language_rules"
VULN_LANG_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "vulnerable" / "language_rules"
VALIDATION_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "validation"
DEP_FIXTURES = VALIDATION_FIXTURES / "dependencies"
LANG_FP_EDGE_FIXTURES = VALIDATION_FIXTURES / "language_rules_fp_edge_cases"
RUNTIME_SCENARIOS_PATH = VALIDATION_FIXTURES / "runtime_scenarios.json"
PHP_AUTOLOAD_PATH = REPO_ROOT / "runtime" / "php" / "autoload.php"
PHP_DEFAULT_RULES_PATH = REPO_ROOT / "runtime" / "php" / "rules" / "default_rules.json"

# Synthetic secrets/PII injected strictly into ephemeral test inputs to prove
# that neither findings nor validation reports leak raw sensitive values.
_SECRET_CANARIES: tuple[str, ...] = (
    "KLYVEX_CANARY_GIT_SECRET_9911223344",
    "KLYVEX_CANARY_ASSIGN_ENV_55667788",
    "KLYVEX_CANARY_ASSIGN_PY_55667788",
    "KLYVEX_CANARY_ASSIGN_TS_55667788",
    "KLYVEX_CANARY_CODE_SECRET_1122334455",
    "KLYVEX_CANARY_RT_PASSWORD_77889900",
    "sk_live_klyvexcanary0011223344",
    "klyvex_canary_bearer_token_99887766",
    "klyvex_canary_query_leak_4455",
    "203.0.113.77",
    "canary.victim@example.test",
    "raw-canary-session-id-4455",
)


@dataclass
class RuleAccumulator:
    rule_id: str
    rule_version: str
    surface: str
    category: str
    currently_enabled_by_default: bool
    graduation_status: str
    graduation_rationale: str
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    notes: list[str] | None = None

    def __post_init__(self) -> None:
        if self.notes is None:
            self.notes = []

    def record(self, *, expected_match: bool, actual_match: bool, note: str | None = None) -> None:
        if expected_match and actual_match:
            self.tp += 1
        elif expected_match and not actual_match:
            self.fn += 1
            if note:
                self.notes.append(f"FN: {note}")
        elif not expected_match and actual_match:
            self.fp += 1
            if note:
                self.notes.append(f"FP: {note}")
        else:
            self.tn += 1

    def to_dict(self) -> dict[str, Any]:
        precision = (
            round(self.tp / (self.tp + self.fp), 4)
            if (self.tp + self.fp) > 0
            else None
        )
        recall = (
            round(self.tp / (self.tp + self.fn), 4)
            if (self.tp + self.fn) > 0
            else None
        )
        if precision is not None and recall is not None and (precision + recall) > 0:
            f1_score: float | None = round(2 * precision * recall / (precision + recall), 4)
        else:
            f1_score = None
        return {
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "surface": self.surface,
            "category": self.category,
            "currently_enabled_by_default": self.currently_enabled_by_default,
            "cases_evaluated": self.tp + self.fp + self.tn + self.fn,
            "true_positives": self.tp,
            "false_positives": self.fp,
            "true_negatives": self.tn,
            "false_negatives": self.fn,
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "graduation_status": self.graduation_status,
            "graduation_rationale": self.graduation_rationale,
            "notes": list(self.notes or []),
        }


def locate_php() -> str | None:
    """Locate PHP CLI on PATH or standard Windows XAMPP location."""
    on_path = shutil.which("php")
    if on_path:
        return on_path
    xampp_php = Path(r"C:\xampp\php\php.exe")
    if xampp_php.is_file():
        return str(xampp_php)
    return None


def _run_git(repo: Path, *args: str, timeout: int = 90) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.autocrlf=false", "-c", "core.fsmonitor=false", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed with exit code {proc.returncode}")


def _init_git_repo(repo: Path) -> None:
    _run_git(repo, "init", "-q")


def _write_files(root: Path, mapping: dict[str, str]) -> None:
    for rel, content in mapping.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _validate_all_findings(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    return [validate_finding(item) for item in findings]


def _run_git_scanner_with_retry(fn, *args, attempts: int = 3):
    """Retry transient Git subprocess timeouts (e.g., Windows AV spikes) without weakening scanners."""
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            return fn(*args)
        except (CodeGuardError, RuntimeError) as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(0.25)
    assert last_exc is not None
    raise last_exc


def _evaluate_git_rules(raw_findings_audit: list[dict[str, object]]) -> list[RuleAccumulator]:
    """Validate KLY-GIT-001, KLY-GIT-002, and KLY-GIT-003 in ephemeral Git repos."""
    git_001 = RuleAccumulator(
        rule_id="KLY-GIT-001",
        rule_version="0.1.0",
        surface="codeguard",
        category="git-metadata",
        currently_enabled_by_default=True,
        graduation_status="default_on_ready",
        graduation_rationale=(
            "Deterministic metadata-only filename classification with explicit sample/fixture "
            "exclusions and zero raw path or secret disclosure."
        ),
    )
    git_002 = RuleAccumulator(
        rule_id="KLY-GIT-002",
        rule_version="0.1.0",
        surface="codeguard",
        category="git-ignore-policy",
        currently_enabled_by_default=True,
        graduation_status="default_on_ready",
        graduation_rationale=(
            "Deterministic fixed-probe Git ignore coverage check against tracked team .gitignore "
            "policy; fails closed without exposing local ignore patterns."
        ),
    )
    git_003 = RuleAccumulator(
        rule_id="KLY-GIT-003",
        rule_version="0.1.0-experimental",
        surface="codeguard",
        category="git-secret-assignments",
        currently_enabled_by_default=False,
        graduation_status="experimental_hold",
        graduation_rationale=(
            "Byte-level credential assignment heuristic lacks provider-specific token grammar and "
            "broad real-repository FP calibration; keep opt-in/default-off in v0.1."
        ),
    )

    # --- KLY-GIT-001: Safe and vulnerable synthetic tracked filenames ---
    safe_git_files = {
        ".env.example": "APP_ENV=local\nAPI_KEY=your_api_key_here\n",
        ".env.sample.local": "APP_DEBUG=true\n",
        "example_backup.sql.gz": "synthetic-placeholder",
        "sample_customers_export.csv": "id,name\n1,Example\n",
        "example.tfvars": "region = \"us-east-1\"\n",
        "README.md": "# Synthetic validation repo\n",
        "src/index.php": "<?php echo 'ok';\n",
        "package.json": "{\"name\":\"synth\",\"version\":\"1.0.0\"}\n",
        "fixtures/mock_backup.tar.gz": "synthetic-archive",
        "NuGet.Config": "<configuration />\n",
    }
    vuln_git_files = {
        ".env": "APP_SECRET=KLYVEX_CANARY_GIT_SECRET_9911223344\n",
        ".env.production": "DB_HOST=db.internal\n",
        "id_ed25519": "synthetic-ssh-key-placeholder",
        ".npmrc": "//registry.example.test/:_authToken=synthetic",
        "db_backup.sql.gz": "synthetic-dump",
        "customers_prod_export.csv": "id,email\n1,a@example.test\n",
        "prod.tfstate": "{\"version\":4}\n",
        ".aws/credentials": "[default]\naws_access_key_id=SYNTHETIC\n",
        ".kube/config": "apiVersion: v1\n",
        "tls_server.key": "synthetic-key-placeholder",
    }

    with tempfile.TemporaryDirectory() as tmp:
        safe_repo = Path(tmp) / "safe_git"
        safe_repo.mkdir()
        _init_git_repo(safe_repo)
        _write_files(safe_repo, safe_git_files)
        _run_git(safe_repo, "add", ".")
        safe_findings = _validate_all_findings(
            run_git_path_checks(ScanContext(root=safe_repo, git_root=safe_repo))
        )
        raw_findings_audit.extend(safe_findings)
        safe_hashes = {str(f["metadata"]["path_sha256"]) for f in safe_findings}
        for rel in sorted(safe_git_files):
            digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()
            git_001.record(
                expected_match=False,
                actual_match=(digest in safe_hashes),
                note=f"safe tracked path {rel}",
            )

        vuln_repo = Path(tmp) / "vuln_git"
        vuln_repo.mkdir()
        _init_git_repo(vuln_repo)
        _write_files(vuln_repo, vuln_git_files)
        _run_git(vuln_repo, "add", ".")
        vuln_findings = _validate_all_findings(
            run_git_path_checks(ScanContext(root=vuln_repo, git_root=vuln_repo))
        )
        raw_findings_audit.extend(vuln_findings)
        vuln_hashes = {str(f["metadata"]["path_sha256"]) for f in vuln_findings}
        for rel in sorted(vuln_git_files):
            digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()
            git_001.record(
                expected_match=True,
                actual_match=(digest in vuln_hashes),
                note=f"vulnerable tracked path {rel}",
            )

    # --- KLY-GIT-002: Ignore coverage safe and vulnerable cases ---
    ignore_cases: list[tuple[str, bool, dict[str, str], bool]] = [
        # (name, expected_match, files_to_write, track_gitignore)
        ("full_wildcard_gitignore", False, {".gitignore": ".env\n.env.*\n!.env.example\n"}, True),
        (
            "root_and_app_gitignore",
            False,
            {".gitignore": ".env\n.env.*\napp/.env\napp/.env.*\n"},
            True,
        ),
        ("no_gitignore", True, {"README.md": "empty\n"}, False),
        ("partial_only_root_env", True, {".gitignore": ".env\n"}, True),
        ("negated_env_production", True, {".gitignore": ".env\n.env.*\n!.env.production\n"}, True),
        ("untracked_gitignore", True, {".gitignore": ".env\n.env.*\n", "README.md": "hi\n"}, False),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        for case_name, expected_match, case_files, track_gitignore in ignore_cases:
            repo = Path(tmp) / case_name
            repo.mkdir()
            _init_git_repo(repo)
            _write_files(repo, case_files)
            if track_gitignore:
                _run_git(repo, "add", ".gitignore")
            elif "README.md" in case_files:
                _run_git(repo, "add", "README.md")
            findings = _validate_all_findings(
                _run_git_scanner_with_retry(
                    run_ignore_coverage,
                    ScanContext(root=repo, git_root=repo),
                )
            )
            raw_findings_audit.extend(findings)
            git_002.record(
                expected_match=expected_match,
                actual_match=any(f["rule_id"] == "KLY-GIT-002" for f in findings),
                note=case_name,
            )

    # --- KLY-GIT-003: Experimental secret assignments ---
    safe_assign_files = {
        ".env.example": "API_KEY=your_example_key_placeholder_12345\n",
        "docs_module.py": (
            '"""Documentation snippet:\n'
            'api_key = "not_a_real_live_token_123456"\n'
            '"""\n'
            "VALUE = 42\n"
        ),
        "ui_template.js": (
            "/*\n"
            'const api_key = "commented_out_token_1234567890";\n'
            "*/\n"
            "const doc = `\n"
            'api_key = "static_template_doc_1234567890"\n'
            "`;\n"
        ),
        "config.js": 'const api_key = "example_token_1234567890";\n',
    }
    vuln_assign_files = {
        ".env": "API_KEY=KLYVEX_CANARY_ASSIGN_ENV_55667788\n",
        "config.py": 'api_key: str = "KLYVEX_CANARY_ASSIGN_PY_55667788"\n',
        "client.ts": 'const secret_key: string = "KLYVEX_CANARY_ASSIGN_TS_55667788";\n',
    }
    with tempfile.TemporaryDirectory() as tmp:
        safe_repo = Path(tmp) / "safe_assign"
        safe_repo.mkdir()
        _init_git_repo(safe_repo)
        _write_files(safe_repo, safe_assign_files)
        _run_git(safe_repo, "add", ".")
        safe_findings = _validate_all_findings(
            run_secret_assignment_checks(ScanContext(root=safe_repo, git_root=safe_repo))
        )
        raw_findings_audit.extend(safe_findings)
        safe_hashes = {str(f["metadata"]["path_sha256"]) for f in safe_findings}
        for rel in sorted(safe_assign_files):
            digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()
            git_003.record(
                expected_match=False,
                actual_match=(digest in safe_hashes),
                note=f"safe assignment file {rel}",
            )

        vuln_repo = Path(tmp) / "vuln_assign"
        vuln_repo.mkdir()
        _init_git_repo(vuln_repo)
        _write_files(vuln_repo, vuln_assign_files)
        _run_git(vuln_repo, "add", ".")
        vuln_findings = _validate_all_findings(
            run_secret_assignment_checks(ScanContext(root=vuln_repo, git_root=vuln_repo))
        )
        raw_findings_audit.extend(vuln_findings)
        vuln_hashes = {str(f["metadata"]["path_sha256"]) for f in vuln_findings}
        for rel in sorted(vuln_assign_files):
            digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()
            git_003.record(
                expected_match=True,
                actual_match=(digest in vuln_hashes),
                note=f"vulnerable assignment file {rel}",
            )

    return [git_001, git_002, git_003]


def _evaluate_dependency_rules(raw_findings_audit: list[dict[str, object]]) -> list[RuleAccumulator]:
    """Validate KLY-DEP-001, KLY-DEP-002, and KLY-DEP-003 across npm/Packagist/PyPI."""
    dep_001 = RuleAccumulator(
        rule_id=RULE_VULNERABLE_DEP,
        rule_version=DEP_RULE_VERSION,
        surface="codeguard",
        category="dependency-vulnerability",
        currently_enabled_by_default=False,
        graduation_status="default_on_ready",
        graduation_rationale=(
            "Deterministic SemVer/PEP-440 matching against offline SHA-256-verifiable OSV/GHSA "
            "snapshots; zero network calls and explicit confirmed vs possible confidence tiers."
        ),
    )
    dep_002 = RuleAccumulator(
        rule_id=RULE_ADVISORY_STATUS,
        rule_version=DEP_RULE_VERSION,
        surface="codeguard",
        category="advisory-intelligence-status",
        currently_enabled_by_default=False,
        graduation_status="default_on_ready",
        graduation_rationale=(
            "Essential fail-safe guard ensuring stale, missing, hash-mismatched, or malformed "
            "advisory/manifest states are surfaced explicitly instead of reported as clean."
        ),
    )
    dep_003 = RuleAccumulator(
        rule_id=RULE_UNSUPPORTED_ECOSYSTEM,
        rule_version=DEP_RULE_VERSION,
        surface="codeguard",
        category="unsupported-dependency-ecosystem",
        currently_enabled_by_default=False,
        graduation_status="default_on_ready",
        graduation_rationale=(
            "Deterministic coverage-boundary disclosure preventing unsupported manifests "
            "(Go, Cargo, Maven, etc.) from being misinterpreted as clean."
        ),
    )

    # Safe dependency fixtures (expected 0 KLY-DEP-001, 0 KLY-DEP-002, 0 KLY-DEP-003)
    safe_fixture_expectations = {
        "safe_npm": ("express", "lodash", "semver"),
        "safe_packagist": ("guzzlehttp/guzzle", "twig/twig"),
        "safe_pypi": ("requests", "jinja2", "urllib3"),
    }
    for folder_name, safe_pkgs in safe_fixture_expectations.items():
        fixture_dir = DEP_FIXTURES / folder_name
        findings = _validate_all_findings(
            run_dependency_inventory(
                ScanContext(root=fixture_dir, git_root=None),
                advisory_path=DEFAULT_ADVISORY_PATH,
                now=FRESH_ADVISORY_NOW,
            )
        )
        raw_findings_audit.extend(findings)
        matched_pkgs = {
            str(f["metadata"]["normalized_package"])
            for f in findings
            if f["rule_id"] == RULE_VULNERABLE_DEP
        }
        for pkg in safe_pkgs:
            dep_001.record(
                expected_match=False,
                actual_match=(pkg in matched_pkgs),
                note=f"{folder_name}:{pkg}",
            )
        dep_002.record(
            expected_match=False,
            actual_match=any(f["rule_id"] == RULE_ADVISORY_STATUS for f in findings),
            note=f"{folder_name} fresh bundle status",
        )
        dep_003.record(
            expected_match=False,
            actual_match=any(f["rule_id"] == RULE_UNSUPPORTED_ECOSYSTEM for f in findings),
            note=f"{folder_name} supported ecosystem",
        )

    # Vulnerable dependency fixtures (every bundled advisory must match with confirmed confidence)
    vuln_fixture_expectations = {
        "vulnerable_npm": ("GHSA-35jh-r3h4-6jhm", "GHSA-c2qf-rxjj-qqgw", "GHSA-rv95-896h-c2vc"),
        "vulnerable_packagist": (
            "GHSA-q559-8m2m-g699",
            "GHSA-25mq-v84q-4j7r",
            "CVE-2022-39261",
        ),
        "vulnerable_pypi": ("GHSA-j8r2-6x86-q33q", "GHSA-h5c8-rqwp-cp95", "CVE-2023-45803"),
    }
    for folder_name, expected_advisories in vuln_fixture_expectations.items():
        fixture_dir = DEP_FIXTURES / folder_name
        findings = _validate_all_findings(
            run_dependency_inventory(
                ScanContext(root=fixture_dir, git_root=None),
                advisory_path=DEFAULT_ADVISORY_PATH,
                now=FRESH_ADVISORY_NOW,
            )
        )
        raw_findings_audit.extend(findings)
        found_adv_ids = {
            str(f["metadata"]["advisory_id"])
            for f in findings
            if f["rule_id"] == RULE_VULNERABLE_DEP and f["confidence"] == "confirmed"
        }
        for adv_id in expected_advisories:
            dep_001.record(
                expected_match=True,
                actual_match=(adv_id in found_adv_ids),
                note=f"{folder_name}:{adv_id}",
            )

    # KLY-DEP-002 fail-safe trigger scenarios
    # 1. Stale advisory TTL
    stale_findings = _validate_all_findings(
        run_dependency_inventory(
            ScanContext(root=DEP_FIXTURES / "safe_npm", git_root=None),
            advisory_path=DEFAULT_ADVISORY_PATH,
            now=STALE_ADVISORY_NOW,
        )
    )
    raw_findings_audit.extend(stale_findings)
    dep_002.record(
        expected_match=True,
        actual_match=any(
            f["rule_id"] == RULE_ADVISORY_STATUS and f["metadata"].get("advisory_status") == "stale"
            for f in stale_findings
        ),
        note="stale_advisory_ttl",
    )

    # 2. Hash mismatch
    hash_findings = _validate_all_findings(
        run_dependency_inventory(
            ScanContext(root=DEP_FIXTURES / "safe_npm", git_root=None),
            advisory_path=DEFAULT_ADVISORY_PATH,
            expected_sha256="0" * 64,
            now=FRESH_ADVISORY_NOW,
        )
    )
    raw_findings_audit.extend(hash_findings)
    dep_002.record(
        expected_match=True,
        actual_match=any(
            f["rule_id"] == RULE_ADVISORY_STATUS
            and f["metadata"].get("advisory_status") == "hash_mismatch"
            for f in hash_findings
        ),
        note="advisory_hash_mismatch",
    )

    # 3. Missing advisory file
    with tempfile.TemporaryDirectory() as tmp:
        missing_findings = _validate_all_findings(
            run_dependency_inventory(
                ScanContext(root=DEP_FIXTURES / "safe_npm", git_root=None),
                advisory_path=Path(tmp) / "does_not_exist.json",
                now=FRESH_ADVISORY_NOW,
            )
        )
        raw_findings_audit.extend(missing_findings)
        dep_002.record(
            expected_match=True,
            actual_match=any(
                f["rule_id"] == RULE_ADVISORY_STATUS
                and f["metadata"].get("advisory_status") == "missing"
                for f in missing_findings
            ),
            note="missing_advisory_bundle",
        )

        # 4. Malformed package.json
        bad_manifest_dir = Path(tmp) / "bad_manifest"
        bad_manifest_dir.mkdir()
        (bad_manifest_dir / "package.json").write_text("{malformed json", encoding="utf-8")
        parse_findings = _validate_all_findings(
            run_dependency_inventory(
                ScanContext(root=bad_manifest_dir, git_root=None),
                advisory_path=DEFAULT_ADVISORY_PATH,
                now=FRESH_ADVISORY_NOW,
            )
        )
        raw_findings_audit.extend(parse_findings)
        dep_002.record(
            expected_match=True,
            actual_match=any(
                f["rule_id"] == RULE_ADVISORY_STATUS
                and f["metadata"].get("advisory_status") == "manifest_parse_error"
                for f in parse_findings
            ),
            note="malformed_package_json",
        )

    # KLY-DEP-003 unsupported ecosystems (Go & Cargo)
    unsupported_findings = _validate_all_findings(
        run_dependency_inventory(
            ScanContext(root=DEP_FIXTURES / "unsupported_ecosystems", git_root=None),
            advisory_path=DEFAULT_ADVISORY_PATH,
            now=FRESH_ADVISORY_NOW,
        )
    )
    raw_findings_audit.extend(unsupported_findings)
    found_unsupported = {
        str(f["metadata"]["ecosystem"])
        for f in unsupported_findings
        if f["rule_id"] == RULE_UNSUPPORTED_ECOSYSTEM
    }
    for ecosystem in ("Go", "Cargo"):
        dep_003.record(
            expected_match=True,
            actual_match=(ecosystem in found_unsupported),
            note=f"unsupported_ecosystem:{ecosystem}",
        )

    return [dep_001, dep_002, dep_003]


def _evaluate_appsec_rules(raw_findings_audit: list[dict[str, object]]) -> list[RuleAccumulator]:
    """Run the shipped scanner against isolated trigger and control files."""
    cases = json.loads((VALIDATION_FIXTURES / "appsec_cases.json").read_text(encoding="utf-8"))
    metrics = []
    if set(cases) != set(appsec_sinks._SPECS):
        raise ValueError("AppSec validation fixtures must cover the shipped rule catalog")
    for rule_id, case in cases.items():
        filename = case["filename"]
        if Path(filename).name != filename or filename in {"", ".", ".."}:
            raise ValueError("Expected a single AppSec fixture filename")
        metric = RuleAccumulator(
            rule_id=rule_id, rule_version=appsec_sinks.RULE_VERSION,
            surface="codeguard", category="appsec", currently_enabled_by_default=True,
            graduation_status="default_on_ready",
            graduation_rationale="Default scanner with paired synthetic trigger and control.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for expected, source in ((True, case["trigger"]), (False, case["control"])):
                (root / filename).write_text(source, encoding="utf-8")
                findings = appsec_sinks.run_appsec_sinks(ScanContext(root=root, git_root=None))
                raw_findings_audit.extend(_validate_all_findings(findings))
                for finding in findings:
                    if finding["rule_id"] != rule_id:
                        raise ValueError(f"Unexpected rule in isolated {rule_id} validation case")
                metric.record(expected_match=expected, actual_match=bool(findings), note=filename)
        metrics.append(metric)
    return metrics


def _evaluate_language_rules(
    raw_findings_audit: list[dict[str, object]],
) -> tuple[list[RuleAccumulator], dict[str, Any]]:
    """Validate all 9 language- and framework-aware CodeGuard rules."""
    graduation_plan: dict[str, tuple[str, str]] = {
        "KLY-SESSION-001": (
            "default_on_ready",
            (
                "Inspects explicit static session cookie flags (Secure/HttpOnly/SameSite) with "
                "dev-path and dev-environment guards; zero whole-program ambiguity."
            ),
        ),
        "KLY-SESSION-002": (
            "experimental_hold",
            (
                "Bounded single-file login/logout inspection cannot observe cross-file custom "
                "auth wrappers; keep opt-in until validated on multi-repo Laravel/Express corpora."
            ),
        ),
        "KLY-FILE-001": (
            "experimental_hold",
            (
                "Upload validation and non-executable object-storage policies often live in "
                "separate services/infrastructure outside single-file visibility."
            ),
        ),
        "KLY-FILE-002": (
            "experimental_hold",
            (
                "Bounded short-path variable tracking without full AST/CFG taint analysis may "
                "miss indirect sanitization wrappers or multi-hop traversal flows."
            ),
        ),
        "KLY-SQL-001": (
            "experimental_hold",
            (
                "High signal on direct SQL interpolation, but bounded regex tracking lacks "
                "cross-module ORM/query-builder semantics; keep opt-in pending real-repo review."
            ),
        ),
        "KLY-XSS-001": (
            "experimental_hold",
            (
                "Bounded output sink checks do not model custom template escaping helpers or "
                "Content-Type headers across middleware; keep opt-in in v0.1."
            ),
        ),
        "KLY-CSRF-001": (
            "experimental_hold",
            (
                "Explicit Laravel/Express adapters only; custom token/header auth middleware in "
                "bespoke Express apps can cause FPs without broader framework calibration."
            ),
        ),
        "KLY-RATE-001": (
            "experimental_hold",
            (
                "Confidence is intentionally capped below confirmed because upstream WAFs, CDNs, "
                "and API gateways cannot be observed statically; keep opt-in/advisory."
            ),
        ),
        "KLY-CODE-001": (
            "experimental_hold",
            (
                "Requires strengthening signals to limit noise, but legitimate build scripts, "
                "compilers, and plugin systems still require broader FP validation."
            ),
        ),
    }

    rule_cases: dict[str, tuple[list[Path], list[Path]]] = {
        "KLY-SESSION-001": (
            [
                SAFE_LANG_FIXTURES / "kly_session_001_laravel",
                SAFE_LANG_FIXTURES / "kly_session_001_express",
                SAFE_LANG_FIXTURES / "kly_session_001_php",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "dev_config_exclusion",
            ],
            [
                VULN_LANG_FIXTURES / "kly_session_001_laravel",
                VULN_LANG_FIXTURES / "kly_session_001_express",
                VULN_LANG_FIXTURES / "kly_session_001_php",
            ],
        ),
        "KLY-SESSION-002": (
            [
                SAFE_LANG_FIXTURES / "kly_session_002_php",
                SAFE_LANG_FIXTURES / "kly_session_002_express",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
            ],
            [
                VULN_LANG_FIXTURES / "kly_session_002_php",
                VULN_LANG_FIXTURES / "kly_session_002_express",
            ],
        ),
        "KLY-FILE-001": (
            [
                SAFE_LANG_FIXTURES / "kly_file_001_php",
                SAFE_LANG_FIXTURES / "kly_file_001_express",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
            ],
            [
                VULN_LANG_FIXTURES / "kly_file_001_php",
                VULN_LANG_FIXTURES / "kly_file_001_express",
            ],
        ),
        "KLY-FILE-002": (
            [
                SAFE_LANG_FIXTURES / "kly_file_002_php",
                SAFE_LANG_FIXTURES / "kly_file_002_node",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
            ],
            [
                VULN_LANG_FIXTURES / "kly_file_002_php",
                VULN_LANG_FIXTURES / "kly_file_002_node",
            ],
        ),
        "KLY-SQL-001": (
            [
                SAFE_LANG_FIXTURES / "kly_sql_001_php",
                SAFE_LANG_FIXTURES / "kly_sql_001_node",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
            ],
            [
                VULN_LANG_FIXTURES / "kly_sql_001_php",
                VULN_LANG_FIXTURES / "kly_sql_001_node",
            ],
        ),
        "KLY-XSS-001": (
            [
                SAFE_LANG_FIXTURES / "kly_xss_001_php",
                SAFE_LANG_FIXTURES / "kly_xss_001_express",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
            ],
            [
                VULN_LANG_FIXTURES / "kly_xss_001_php",
                VULN_LANG_FIXTURES / "kly_xss_001_express",
            ],
        ),
        "KLY-CSRF-001": (
            [
                SAFE_LANG_FIXTURES / "kly_csrf_001_laravel",
                SAFE_LANG_FIXTURES / "kly_csrf_001_express",
                SAFE_LANG_FIXTURES / "kly_csrf_001_generic_php",
                SAFE_LANG_FIXTURES / "kly_csrf_001_generic_node",
            ],
            [
                VULN_LANG_FIXTURES / "kly_csrf_001_laravel",
                VULN_LANG_FIXTURES / "kly_csrf_001_express",
            ],
        ),
        "KLY-RATE-001": (
            [
                SAFE_LANG_FIXTURES / "kly_rate_001_laravel",
                SAFE_LANG_FIXTURES / "kly_rate_001_express",
                SAFE_LANG_FIXTURES / "kly_csrf_001_generic_php",
                SAFE_LANG_FIXTURES / "kly_csrf_001_generic_node",
            ],
            [
                VULN_LANG_FIXTURES / "kly_rate_001_laravel",
                VULN_LANG_FIXTURES / "kly_rate_001_express",
            ],
        ),
        "KLY-CODE-001": (
            [
                SAFE_LANG_FIXTURES / "kly_code_001_php",
                SAFE_LANG_FIXTURES / "kly_code_001_node",
                LANG_FP_EDGE_FIXTURES / "php_safe_edge_cases",
                LANG_FP_EDGE_FIXTURES / "node_safe_edge_cases",
            ],
            [
                VULN_LANG_FIXTURES / "kly_code_001_php",
                VULN_LANG_FIXTURES / "kly_code_001_node",
            ],
        ),
    }

    accumulators: list[RuleAccumulator] = []
    boundary_checks: dict[str, Any] = {
        "generic_php_unsupported_rules": sorted(
            unsupported_framework_rules(SAFE_LANG_FIXTURES / "kly_csrf_001_generic_php").keys()
        ),
        "generic_node_unsupported_rules": sorted(
            unsupported_framework_rules(SAFE_LANG_FIXTURES / "kly_csrf_001_generic_node").keys()
        ),
        "rate_001_never_confirmed": True,
        "code_001_in_memory_php_eval_checked": False,
    }

    for rule_id, meta in RULE_CATALOG.items():
        grad_status, grad_rationale = graduation_plan[rule_id]
        acc = RuleAccumulator(
            rule_id=rule_id,
            rule_version=meta.version,
            surface="codeguard",
            category=meta.category,
            currently_enabled_by_default=meta.enabled_by_default,
            graduation_status=grad_status,
            graduation_rationale=grad_rationale,
        )
        safe_dirs, vuln_dirs = rule_cases[rule_id]

        for fixture_dir in safe_dirs:
            findings = _validate_all_findings(
                scan_language_rules(ScanContext(root=fixture_dir, git_root=None), [rule_id])
            )
            raw_findings_audit.extend(findings)
            acc.record(
                expected_match=False,
                actual_match=bool(findings),
                note=f"safe:{fixture_dir.name}",
            )

        for fixture_dir in vuln_dirs:
            if rule_id == "KLY-CODE-001" and fixture_dir.name == "kly_code_001_php":
                php_files = list(fixture_dir.rglob("*.php")) if fixture_dir.is_dir() else []
                if php_files:
                    findings = _validate_all_findings(
                        scan_language_rules(ScanContext(root=fixture_dir, git_root=None), [rule_id])
                    )
                    raw_findings_audit.extend(findings)
                    acc.record(
                        expected_match=True,
                        actual_match=bool(findings),
                        note=f"vuln:{fixture_dir.name}",
                    )
                else:
                    # Graceful fallback when workstation AV quarantines on-disk PHP fixture
                    code = "<?php\n$payload = base64_decode($encoded);\neval($payload);\n"
                    src = _SourceFile(
                        rel_path="in_memory_eval.php",
                        language="php",
                        is_blade=False,
                        raw=code,
                        stripped=code,
                        lines=tuple(code.splitlines()),
                        stripped_lines=tuple(code.splitlines()),
                    )
                    findings = _validate_all_findings(_check_code_001([src], {}))
                    raw_findings_audit.extend(findings)
                    acc.record(
                        expected_match=True,
                        actual_match=bool(findings),
                        note="vuln:kly_code_001_php(in-memory-fallback)",
                    )
                # Always verify PHP eval+base64_decode in memory without writing AV-sensitive files
                eval_code = "<?php\n$decoded = base64_decode($input);\neval($decoded);\n"
                eval_src = _SourceFile(
                    rel_path="in_memory_obfuscated_eval.php",
                    language="php",
                    is_blade=False,
                    raw=eval_code,
                    stripped=eval_code,
                    lines=tuple(eval_code.splitlines()),
                    stripped_lines=tuple(eval_code.splitlines()),
                )
                eval_findings = _validate_all_findings(_check_code_001([eval_src], {}))
                raw_findings_audit.extend(eval_findings)
                acc.record(
                    expected_match=True,
                    actual_match=bool(eval_findings),
                    note="vuln:kly_code_001_php_eval_in_memory",
                )
                boundary_checks["code_001_in_memory_php_eval_checked"] = True
                continue

            findings = _validate_all_findings(
                scan_language_rules(ScanContext(root=fixture_dir, git_root=None), [rule_id])
            )
            raw_findings_audit.extend(findings)
            if rule_id == "KLY-RATE-001" and any(f["confidence"] == "confirmed" for f in findings):
                boundary_checks["rate_001_never_confirmed"] = False
            acc.record(
                expected_match=True,
                actual_match=bool(findings),
                note=f"vuln:{fixture_dir.name}",
            )

        accumulators.append(acc)

    # Secret-leakage canary check on KLY-XSS-001 with an adjacent secret literal
    with tempfile.TemporaryDirectory() as tmp:
        canary_dir = Path(tmp) / "xss_secret_canary"
        canary_dir.mkdir()
        (canary_dir / "render.php").write_text(
            "<?php\n$api_key = 'KLYVEX_CANARY_CODE_SECRET_1122334455';\necho $_GET['bio'];\n",
            encoding="utf-8",
        )
        canary_findings = _validate_all_findings(
            scan_language_rules(ScanContext(root=canary_dir, git_root=None), ["KLY-XSS-001"])
        )
        raw_findings_audit.extend(canary_findings)

    return accumulators, boundary_checks


_PHP_VALIDATION_HARNESS = r"""<?php
declare(strict_types=1);

$autoloadPath = $argv[1] ?? '';
$rulesPath = $argv[2] ?? '';
$scenariosPath = $argv[3] ?? '';
$runBenchmarks = (($argv[4] ?? '1') === '1');

require_once $autoloadPath;

use Klyvex\Shield\RuleLoader;
use Klyvex\Shield\ShieldRuntime;

const VALIDATION_HMAC_KEY = 'klyvex-validation-deterministic-hmac-key-32b';

$scenariosDoc = json_decode((string) file_get_contents($scenariosPath), true, 64, JSON_THROW_ON_ERROR);
$baseTs = (int) ($scenariosDoc['base_timestamp'] ?? 1791032400);
$loader = new RuleLoader();
$defaultRules = $loader->loadFile($rulesPath);

function expandEvents(array $scenario, int $baseTs): array
{
    $events = [];
    if (isset($scenario['events']) && is_array($scenario['events'])) {
        foreach ($scenario['events'] as $ev) {
            $payload = is_array($ev['payload'] ?? null) ? $ev['payload'] : [];
            $payload['occurred_at'] = $baseTs + (int) ($ev['offset_s'] ?? 0);
            $events[] = ['event_type' => (string) $ev['event_type'], 'payload' => $payload];
        }
    } elseif (isset($scenario['repeat_event']) && is_array($scenario['repeat_event'])) {
        $rep = $scenario['repeat_event'];
        $count = (int) ($rep['count'] ?? 0);
        $step = (int) ($rep['step_s'] ?? 1);
        $eventType = (string) ($rep['event_type'] ?? 'request.observed');
        $basePayload = is_array($rep['payload'] ?? null) ? $rep['payload'] : [];
        $distinctPrefix = isset($rep['distinct_resource_prefix']) ? (string) $rep['distinct_resource_prefix'] : null;
        for ($i = 0; $i < $count; $i++) {
            $payload = $basePayload;
            $payload['occurred_at'] = $baseTs + ($i * $step);
            if ($distinctPrefix !== null) {
                $payload['resource_id'] = $distinctPrefix . $i;
            }
            $events[] = ['event_type' => $eventType, 'payload' => $payload];
        }
    }
    return $events;
}

function runSequence(array $rules, array $events): array
{
    $rt = new ShieldRuntime([
        'application_id' => 'app_validation',
        'hmac_key' => VALIDATION_HMAC_KEY,
        'rules' => $rules,
    ]);
    $emittedEvents = [];
    foreach ($events as $ev) {
        $res = $rt->record($ev['event_type'], $ev['payload']);
        $emittedEvents[] = $res['event'];
    }
    return [
        'events' => $emittedEvents,
        'incidents' => $rt->getIncidents([], 100),
    ];
}

function buildRuleVariant(array $defaultRules, string $ruleId, array $spec): array
{
    $variant = [];
    foreach ($defaultRules as $rule) {
        if ((string) $rule['id'] === $ruleId) {
            if (isset($spec['rule_version'])) {
                $rule['version'] = (string) $spec['rule_version'];
            }
            if (isset($spec['threshold'])) {
                $rule['conditions']['threshold'] = (int) $spec['threshold'];
            }
            if (isset($spec['window_seconds'])) {
                $rule['conditions']['window_seconds'] = (int) $spec['window_seconds'];
            }
        }
        $variant[] = $rule;
    }
    return $variant;
}

// 1. Baseline scenarios
$baselineResults = [];
$allEmittedForLeakAudit = [];
foreach ($scenariosDoc['baseline_scenarios'] as $scenario) {
    $events = expandEvents($scenario, $baseTs);
    $run = runSequence($defaultRules, $events);
    $incidents = $run['incidents'];
    $allEmittedForLeakAudit[] = [
        'events' => $run['events'],
        'incidents' => $incidents,
    ];

    $matchedRuleIds = [];
    $ruleVersions = [];
    $classifications = [];
    $riskScores = [];
    $riskBands = [];
    $triggerModes = [];

    foreach ($incidents as $inc) {
        foreach (($inc['rule_ids'] ?? []) as $rid) {
            $matchedRuleIds[] = (string) $rid;
        }
        if (isset($inc['metadata']['rule_versions']) && is_array($inc['metadata']['rule_versions'])) {
            foreach ($inc['metadata']['rule_versions'] as $rid => $rv) {
                $ruleVersions[(string) $rid] = (string) $rv;
            }
        }
        $classifications[] = (string) ($inc['classification'] ?? '');
        $riskScores[] = $inc['risk']['score'] ?? 0;
        $riskBands[] = (string) ($inc['risk']['band'] ?? '');
        $triggerModes[] = (string) ($inc['metadata']['trigger_mode'] ?? '');
    }

    sort($matchedRuleIds);
    $baselineResults[] = [
        'id' => (string) $scenario['id'],
        'label' => (string) $scenario['label'],
        'rule_id' => (string) $scenario['rule_id'],
        'event_count' => count($events),
        'incident_count' => count($incidents),
        'matched_rule_ids' => array_values(array_unique($matchedRuleIds)),
        'rule_versions' => $ruleVersions,
        'classifications' => $classifications,
        'risk_scores' => $riskScores,
        'risk_bands' => $riskBands,
        'trigger_modes' => $triggerModes,
        'expected' => $scenario['expected'],
    ];
}

// 2. Threshold tuning & rule_version tracking
$tuningResults = [];
foreach ($scenariosDoc['threshold_tuning_scenarios'] as $tc) {
    $ruleId = (string) $tc['rule_id'];
    $baselineRules = buildRuleVariant($defaultRules, $ruleId, $tc['baseline']);
    $tunedRules = buildRuleVariant($defaultRules, $ruleId, $tc['tuned']);

    $benignEvents = expandEvents(['repeat_event' => $tc['benign_burst']], $baseTs);
    $attackEvents = expandEvents(['repeat_event' => $tc['attack_burst']], $baseTs + 1000);

    $baseBenign = runSequence($baselineRules, $benignEvents)['incidents'];
    $baseAttack = runSequence($baselineRules, $attackEvents)['incidents'];
    $tunedBenign = runSequence($tunedRules, $benignEvents)['incidents'];
    $tunedAttack = runSequence($tunedRules, $attackEvents)['incidents'];

    $baseAttackVersion = null;
    if (isset($baseAttack[0]['metadata']['rule_versions'][$ruleId])) {
        $baseAttackVersion = (string) $baseAttack[0]['metadata']['rule_versions'][$ruleId];
    }
    $tunedAttackVersion = null;
    if (isset($tunedAttack[0]['metadata']['rule_versions'][$ruleId])) {
        $tunedAttackVersion = (string) $tunedAttack[0]['metadata']['rule_versions'][$ruleId];
    }

    $verified = (
        count($baseBenign) >= 1
        && count($baseAttack) >= 1
        && count($tunedBenign) === 0
        && count($tunedAttack) >= 1
        && $baseAttackVersion === (string) $tc['baseline']['rule_version']
        && $tunedAttackVersion === (string) $tc['tuned']['rule_version']
    );

    $tuningResults[] = [
        'rule_id' => $ruleId,
        'rationale' => (string) $tc['rationale'],
        'baseline_config' => $tc['baseline'],
        'tuned_config' => $tc['tuned'],
        'baseline_benign_incidents' => count($baseBenign),
        'baseline_attack_incidents' => count($baseAttack),
        'baseline_recorded_rule_version' => $baseAttackVersion,
        'tuned_benign_incidents' => count($tunedBenign),
        'tuned_attack_incidents' => count($tunedAttack),
        'tuned_recorded_rule_version' => $tunedAttackVersion,
        'tuning_verified' => $verified,
    ];
}

// 3. Throughput benchmark
$benchmark = null;
if ($runBenchmarks) {
    $benchEvents = 2000;
    $benchRt = new ShieldRuntime([
        'application_id' => 'app_bench',
        'hmac_key' => VALIDATION_HMAC_KEY,
        'rules' => $defaultRules,
        'max_keys_per_rule' => 500,
        'max_events_per_bucket' => 50,
        'max_tracked_sessions' => 500,
    ]);
    $tStart = hrtime(true);
    for ($i = 0; $i < $benchEvents; $i++) {
        $src = '198.51.100.' . ($i % 50);
        $ts = $baseTs + intdiv($i, 10);
        $mod = $i % 10;
        if ($mod === 0) {
            $benchRt->recordLoginFailure(['source' => $src, 'account' => 'u' . ($i % 25), 'route' => '/login', 'method' => 'POST', 'status_code' => 401, 'occurred_at' => $ts]);
        } elseif ($mod === 1) {
            $benchRt->recordAuthorizationDenied(['source' => $src, 'account' => 'u' . ($i % 25), 'route' => '/api/admin', 'method' => 'GET', 'status_code' => 403, 'occurred_at' => $ts]);
        } elseif ($mod === 2) {
            $benchRt->recordSessionCreated(['source' => $src, 'session' => 'bench-s-' . ($i % 100), 'occurred_at' => $ts]);
        } elseif ($mod === 3) {
            $benchRt->recordRequestMalformed(['source' => $src, 'route' => '/api/submit', 'method' => 'POST', 'status_code' => 400, 'occurred_at' => $ts]);
        } else {
            $benchRt->recordRequestObserved(['source' => $src, 'route' => '/api/items', 'method' => 'GET', 'status_code' => 200, 'occurred_at' => $ts]);
        }
    }
    $elapsedNs = hrtime(true) - $tStart;
    $elapsedMs = max(0.001, $elapsedNs / 1_000_000.0);
    $benchmark = [
        'event_count' => $benchEvents,
        'elapsed_ms' => round($elapsedMs, 3),
        'events_per_sec' => round(($benchEvents / $elapsedMs) * 1000.0, 2),
        'ms_per_event' => round($elapsedMs / $benchEvents, 5),
        'incidents_created' => count($benchRt->getIncidents([], 500)),
        'correlation_stats' => $benchRt->getCorrelationStats(),
    ];
}

// Compute leak audit locally inside PHP and return only count + redacted summary.
$serializedAudit = json_encode($allEmittedForLeakAudit, JSON_THROW_ON_ERROR);
$phpCanaries = [
    'KLYVEX_CANARY_RT_PASSWORD_77889900',
    'sk_live_klyvexcanary0011223344',
    'klyvex_canary_bearer_token_99887766',
    'klyvex_canary_query_leak_4455',
    '203.0.113.77',
    'canary.victim@example.test',
    'raw-canary-session-id-4455',
];
$leaksFound = 0;
foreach ($phpCanaries as $canary) {
    if (str_contains($serializedAudit, $canary)) {
        $leaksFound++;
    }
}

echo json_encode([
    'php_version' => PHP_VERSION,
    'rules_loaded' => array_map(static fn (array $r): array => [
        'id' => (string) $r['id'],
        'version' => (string) $r['version'],
        'category' => (string) $r['category'],
        'enabled_by_default' => (bool) ($r['enabled_by_default'] ?? false),
    ], $defaultRules),
    'baseline_results' => $baselineResults,
    'tuning_results' => $tuningResults,
    'benchmark' => $benchmark,
    'privacy_audit' => [
        'canaries_checked' => count($phpCanaries),
        'leaks_detected' => $leaksFound,
        'passed' => ($leaksFound === 0),
    ],
], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
"""


def _evaluate_php_runtime(
    *,
    run_benchmarks: bool,
) -> tuple[list[RuleAccumulator], dict[str, Any]]:
    """Execute PHP Shield Runtime validation scenarios, threshold tuning, and throughput bench."""
    php_bin = locate_php()
    if php_bin is None:
        return [], {
            "status": "skipped",
            "reason": "PHP CLI not found on PATH or at C:\\xampp\\php\\php.exe",
            "php_version": None,
            "baseline_scenarios": [],
            "threshold_tuning": [],
            "benchmark": None,
            "privacy_audit": {"canaries_checked": 0, "leaks_detected": 0, "passed": True},
        }

    with tempfile.TemporaryDirectory() as tmp:
        harness_path = Path(tmp) / "validate_runtime.php"
        harness_path.write_text(_PHP_VALIDATION_HARNESS, encoding="utf-8")
        proc = subprocess.run(
            [
                php_bin,
                str(harness_path),
                str(PHP_AUTOLOAD_PATH),
                str(PHP_DEFAULT_RULES_PATH),
                str(RUNTIME_SCENARIOS_PATH),
                "1" if run_benchmarks else "0",
            ],
            cwd=REPO_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"PHP runtime validation harness failed (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout)[-600:]}"
            )

    payload = json.loads(proc.stdout)
    rules_by_id: dict[str, RuleAccumulator] = {}
    for meta in payload["rules_loaded"]:
        rid = str(meta["id"])
        rules_by_id[rid] = RuleAccumulator(
            rule_id=rid,
            rule_version=str(meta["version"]),
            surface="runtime-php",
            category=str(meta["category"]),
            currently_enabled_by_default=bool(meta["enabled_by_default"]),
            graduation_status="default_on_ready",
            graduation_rationale=(
                "Deterministic bounded sliding-window correlation with HMAC-SHA256 pseudonymization, "
                "fail-closed schema validation, and versioned threshold tuning."
            ),
        )

    scenario_summaries: list[dict[str, Any]] = []
    for item in payload["baseline_results"]:
        expected = item["expected"]
        expected_ids = set(expected.get("rule_ids", []))
        actual_ids = set(item["matched_rule_ids"])

        scenario_passed = (
            item["incident_count"] == expected["incident_count"]
            and actual_ids == expected_ids
        )
        if expected["incident_count"] > 0:
            exp_ver = expected.get("rule_version")
            if exp_ver is not None:
                for rid in expected_ids:
                    if item["rule_versions"].get(rid) != exp_ver:
                        scenario_passed = False
            if "classification" in expected and expected["classification"] not in item["classifications"]:
                scenario_passed = False
            if "risk_score" in expected and expected["risk_score"] not in item["risk_scores"]:
                scenario_passed = False
            if "risk_band" in expected and expected["risk_band"] not in item["risk_bands"]:
                scenario_passed = False
            if "trigger_mode" in expected and expected["trigger_mode"] not in item["trigger_modes"]:
                scenario_passed = False

        rule_versions_map = (
            dict(item["rule_versions"])
            if isinstance(item["rule_versions"], dict)
            else {}
        )
        scenario_summaries.append({
            "id": item["id"],
            "label": item["label"],
            "rule_id": item["rule_id"],
            "event_count": item["event_count"],
            "incident_count": item["incident_count"],
            "matched_rule_ids": item["matched_rule_ids"],
            "rule_versions": rule_versions_map,
            "risk_bands": item["risk_bands"],
            "passed": scenario_passed,
        })

        target_rule = str(item["rule_id"])
        if target_rule == "ALL":
            for rid, acc in rules_by_id.items():
                acc.record(
                    expected_match=(rid in expected_ids),
                    actual_match=(rid in actual_ids),
                    note=f"{item['id']}:{rid}",
                )
        elif target_rule in rules_by_id:
            expected_match = target_rule in expected_ids
            actual_match = (target_rule in actual_ids) and (scenario_passed if expected_match else True)
            rules_by_id[target_rule].record(
                expected_match=expected_match,
                actual_match=actual_match,
                note=item["id"],
            )

    runtime_report = {
        "status": "passed"
        if (
            all(s["passed"] for s in scenario_summaries)
            and all(t["tuning_verified"] for t in payload["tuning_results"])
            and payload["privacy_audit"]["passed"]
        )
        else "failed",
        "php_version": payload["php_version"],
        "baseline_scenarios": scenario_summaries,
        "threshold_tuning": payload["tuning_results"],
        "benchmark": payload["benchmark"],
        "privacy_audit": payload["privacy_audit"],
    }
    return [rules_by_id[k] for k in sorted(rules_by_id)], runtime_report


def _build_synthetic_benchmark_repo(repo_dir: Path, file_count: int) -> int:
    """Create a realistic synthetic PHP/Node/dependency Git repository for benchmarking."""
    _init_git_repo(repo_dir)
    created = 0

    base_files = {
        ".gitignore": ".env\n.env.*\nnode_modules/\nvendor/\n",
        "package.json": json.dumps({
            "name": "klyvex-bench-app",
            "version": "1.0.0",
            "dependencies": {"express": "^4.19.2", "lodash": "^4.17.21"},
        }),
        "package-lock.json": json.dumps({
            "name": "klyvex-bench-app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "klyvex-bench-app", "version": "1.0.0"},
                "node_modules/express": {"version": "4.19.2"},
                "node_modules/lodash": {"version": "4.17.21"},
            },
        }),
        "composer.json": json.dumps({
            "name": "klyvex/bench-app",
            "require": {"php": "^8.2", "laravel/framework": "^11.0", "twig/twig": "^3.4.3"},
        }),
        "requirements.txt": "requests==2.31.0\njinja2==3.1.3\n",
        "config/session.php": (
            "<?php\nreturn ['driver' => 'file', 'secure' => true, "
            "'http_only' => true, 'same_site' => 'lax'];\n"
        ),
    }
    _write_files(repo_dir, base_files)
    created += len(base_files)

    remaining = max(0, file_count - created)
    for idx in range(remaining):
        mod = idx % 3
        subdir = f"src/module_{idx // 20}"
        if mod == 0:
            rel = f"{subdir}/controller_{idx}.php"
            content = (
                f"<?php\ndeclare(strict_types=1);\n"
                f"function handle_{idx}(\\PDO $pdo, string $id): array {{\n"
                f"    $stmt = $pdo->prepare('SELECT id, title FROM items WHERE id = :id');\n"
                f"    $stmt->execute([':id' => $id]);\n"
                f"    return $stmt->fetchAll(\\PDO::FETCH_ASSOC);\n"
                f"}}\n"
            )
        elif mod == 1:
            rel = f"{subdir}/handler_{idx}.js"
            content = (
                f"const path = require('path');\n"
                f"function format_{idx}(req, res) {{\n"
                f"  const id = String(req.params.id || '');\n"
                f"  return res.json({{ id, base: path.basename(id) }});\n"
                f"}}\n"
                f"module.exports = {{ format_{idx} }};\n"
            )
        else:
            rel = f"{subdir}/view_{idx}.blade.php"
            content = f"<div class=\"card\">{{{{ $item_{idx}->title }}}}</div>\n"
        target = repo_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        created += 1

    _run_git(repo_dir, "add", ".")
    return created


def _run_codeguard_benchmarks() -> dict[str, Any]:
    """Measure real wall-clock scanner performance on small and medium synthetic repos."""
    profiles: dict[str, Any] = {}
    for label, target_files in (("small_repo", 20), ("medium_repo", 100)):
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / label
            repo_dir.mkdir()
            actual_files = _build_synthetic_benchmark_repo(repo_dir, target_files)
            ctx = ScanContext(root=repo_dir, git_root=repo_dir)

            per_scanner: dict[str, Any] = {}
            scanners = [
                ("git-path-metadata", git_path_scanner()),
                ("git-ignore-coverage", ignore_coverage_scanner()),
                (
                    "dependency-inventory",
                    dependency_scanner(DEFAULT_ADVISORY_PATH, now=FRESH_ADVISORY_NOW),
                ),
                ("language-rules", language_rules_scanner()),
            ]

            for name, sc in scanners:
                reg = ScannerRegistry()
                reg.register(sc)
                t0 = time.perf_counter()
                rep = _run_git_scanner_with_retry(build_report, "scan", ctx, reg)
                elapsed_ms = max(0.001, (time.perf_counter() - t0) * 1000.0)
                per_scanner[name] = {
                    "elapsed_ms": round(elapsed_ms, 3),
                    "files_per_sec": round((actual_files / elapsed_ms) * 1000.0, 2),
                    "ms_per_file": round(elapsed_ms / actual_files, 4),
                    "finding_count": int(rep["finding_count"]),
                }

            combined_reg = ScannerRegistry()
            for _, sc in scanners:
                combined_reg.register(sc)
            t0 = time.perf_counter()
            combined_rep = _run_git_scanner_with_retry(build_report, "scan", ctx, combined_reg)
            total_ms = max(0.001, (time.perf_counter() - t0) * 1000.0)

            profiles[label] = {
                "file_count": actual_files,
                "combined_elapsed_ms": round(total_ms, 3),
                "combined_files_per_sec": round((actual_files / total_ms) * 1000.0, 2),
                "combined_ms_per_file": round(total_ms / actual_files, 4),
                "combined_finding_count": int(combined_rep["finding_count"]),
                "per_scanner": per_scanner,
            }

    return profiles


def _audit_secret_leakage(
    raw_findings: list[dict[str, object]],
    report_payload: dict[str, Any],
    runtime_privacy_audit: dict[str, Any],
) -> dict[str, Any]:
    """Verify zero synthetic secret/PII canaries leak into findings or the validation report."""
    findings_blob = json.dumps(raw_findings, sort_keys=True, ensure_ascii=True)
    report_blob = json.dumps(report_payload, sort_keys=True, ensure_ascii=True)
    leaks = 0
    for canary in _SECRET_CANARIES:
        if canary in findings_blob or canary in report_blob:
            leaks += 1
    leaks += int(runtime_privacy_audit.get("leaks_detected", 0))
    return {
        "passed": leaks == 0,
        "canaries_checked": len(_SECRET_CANARIES),
        "leaks_detected": leaks,
    }


def run_validation_suite(*, run_benchmarks: bool = True) -> dict[str, Any]:
    """Execute the full CodeGuard + PHP Shield Runtime validation and benchmark suite."""
    raw_findings_audit: list[dict[str, object]] = []

    git_accs = _evaluate_git_rules(raw_findings_audit)
    dep_accs = _evaluate_dependency_rules(raw_findings_audit)
    lang_accs, lang_boundary_checks = _evaluate_language_rules(raw_findings_audit)
    rt_accs, runtime_report = _evaluate_php_runtime(run_benchmarks=run_benchmarks)

    appsec_accs = _evaluate_appsec_rules(raw_findings_audit)
    all_accs = [*git_accs, *dep_accs, *appsec_accs, *lang_accs, *rt_accs]
    rule_metrics = [acc.to_dict() for acc in all_accs]

    total_tp = sum(m["true_positives"] for m in rule_metrics)
    total_fp = sum(m["false_positives"] for m in rule_metrics)
    total_tn = sum(m["true_negatives"] for m in rule_metrics)
    total_fn = sum(m["false_negatives"] for m in rule_metrics)
    overall_precision = round(total_tp / (total_tp + total_fp), 4) if (total_tp + total_fp) else None
    overall_recall = round(total_tp / (total_tp + total_fn), 4) if (total_tp + total_fn) else None

    codeguard_benchmarks = _run_codeguard_benchmarks() if run_benchmarks else None

    default_on_rules = [m["rule_id"] for m in rule_metrics if m["graduation_status"] == "default_on_ready"]
    experimental_hold_rules = [
        m["rule_id"] for m in rule_metrics if m["graduation_status"] == "experimental_hold"
    ]

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "python_version": platform.python_version(),
            "php_version": runtime_report.get("php_version"),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "summary": {
            "rules_evaluated": len(rule_metrics),
            "cases_evaluated": total_tp + total_fp + total_tn + total_fn,
            "true_positives": total_tp,
            "false_positives": total_fp,
            "true_negatives": total_tn,
            "false_negatives": total_fn,
            "overall_precision": overall_precision,
            "overall_recall": overall_recall,
            "default_on_ready_rules": default_on_rules,
            "experimental_hold_rules": experimental_hold_rules,
            "runtime_status": runtime_report["status"],
        },
        "rule_metrics": rule_metrics,
        "coverage_boundary_checks": lang_boundary_checks,
        "runtime_validation": runtime_report,
        "benchmarks": {
            "codeguard": codeguard_benchmarks,
            "runtime_php": runtime_report.get("benchmark"),
        },
    }

    leak_audit = _audit_secret_leakage(
        raw_findings_audit,
        report,
        runtime_report.get("privacy_audit", {}),
    )
    report["secret_leakage_check"] = leak_audit

    runtime_ok = runtime_report["status"] in ("passed", "skipped")
    boundaries_ok = (
        lang_boundary_checks["rate_001_never_confirmed"]
        and lang_boundary_checks["generic_php_unsupported_rules"] == ["KLY-CSRF-001", "KLY-RATE-001"]
        and lang_boundary_checks["generic_node_unsupported_rules"] == ["KLY-CSRF-001", "KLY-RATE-001"]
    )
    report["overall_passed"] = (
        total_fp == 0
        and total_fn == 0
        and leak_audit["passed"]
        and runtime_ok
        and boundaries_ok
    )
    return report


def render_markdown(report: dict[str, Any]) -> str:
    """Render a concise deterministic Markdown summary of validation results."""
    summary = report["summary"]
    lines: list[str] = [
        "# Klyvex Shield Validation Suite Summary",
        "",
        f"- **Overall Status:** {'PASS' if report['overall_passed'] else 'FAIL'}",
        f"- **Rules Evaluated:** {summary['rules_evaluated']}",
        f"- **Cases Evaluated:** {summary['cases_evaluated']} "
        f"(TP={summary['true_positives']}, FP={summary['false_positives']}, "
        f"TN={summary['true_negatives']}, FN={summary['false_negatives']})",
        f"- **Overall Precision / Recall:** {summary['overall_precision']} / {summary['overall_recall']}",
        f"- **Runtime Validation Status:** {summary['runtime_status']}",
        f"- **Secret Leakage Check:** {'PASS' if report['secret_leakage_check']['passed'] else 'FAIL'} "
        f"({report['secret_leakage_check']['canaries_checked']} canaries checked, "
        f"{report['secret_leakage_check']['leaks_detected']} leaks)",
        "",
        "## Per-Rule Detection Metrics & Graduation",
        "",
        "| Rule ID | Version | Surface | TP | FP | TN | FN | Precision | Recall | Graduation |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for m in report["rule_metrics"]:
        lines.append(
            f"| `{m['rule_id']}` | `{m['rule_version']}` | {m['surface']} | "
            f"{m['true_positives']} | {m['false_positives']} | {m['true_negatives']} | "
            f"{m['false_negatives']} | {m['precision']} | {m['recall']} | `{m['graduation_status']}` |"
        )

    tuning = report["runtime_validation"].get("threshold_tuning") or []
    if tuning:
        lines.extend([
            "",
            "## Runtime Threshold Tuning & Rule-Version Tracking",
            "",
            "| Rule ID | Baseline (ver / thresh / win) | Tuned (ver / thresh / win) | Base Benign->Attack | Tuned Benign->Attack | Verified |",
            "|---|---|---|---|---|---|",
        ])
        for t in tuning:
            bc = t["baseline_config"]
            tc = t["tuned_config"]
            lines.append(
                f"| `{t['rule_id']}` | `{bc['rule_version']}` / {bc['threshold']} / {bc['window_seconds']}s | "
                f"`{tc['rule_version']}` / {tc['threshold']} / {tc['window_seconds']}s | "
                f"{t['baseline_benign_incidents']} -> {t['baseline_attack_incidents']} | "
                f"{t['tuned_benign_incidents']} -> {t['tuned_attack_incidents']} | "
                f"{'PASS' if t['tuning_verified'] else 'FAIL'} |"
            )

    cg_bench = (report.get("benchmarks") or {}).get("codeguard")
    if cg_bench:
        lines.extend([
            "",
            "## CodeGuard Static Scanner Benchmarks",
            "",
            "| Profile | Files | Combined (ms) | Throughput (files/s) |",
            "|---|---:|---:|---:|",
        ])
        for profile_name, data in cg_bench.items():
            lines.append(
                f"| `{profile_name}` | {data['file_count']} | {data['combined_elapsed_ms']} | "
                f"{data['combined_files_per_sec']} |"
            )

    rt_bench = (report.get("benchmarks") or {}).get("runtime_php")
    if rt_bench:
        lines.extend([
            "",
            "## PHP Shield Runtime Benchmark",
            "",
            f"- **Events processed:** {rt_bench['event_count']}",
            f"- **Elapsed:** {rt_bench['elapsed_ms']} ms",
            f"- **Throughput:** {rt_bench['events_per_sec']} events/sec ({rt_bench['ms_per_event']} ms/event)",
        ])

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_validation_suite",
        description="Run Klyvex Shield detection validation, FP/FN review, tuning, and benchmarks.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument(
        "--output",
        default=None,
        metavar="PATH",
        help="Optional output file path; prints to stdout if omitted.",
    )
    parser.add_argument(
        "--skip-benchmarks",
        action="store_true",
        help="Skip scanner and runtime throughput benchmarks for faster execution.",
    )
    args = parser.parse_args(argv)

    report = run_validation_suite(run_benchmarks=not args.skip_benchmarks)
    rendered = (
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        if args.format == "json"
        else render_markdown(report)
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 0 if report["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
