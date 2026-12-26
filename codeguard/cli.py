# SPDX-License-Identifier: MPL-2.0
"""Command-line entry point for the CodeGuard CLI skeleton."""

from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from typing import Sequence

from .core import (
    CodeGuardError, ScannerRegistry, build_report, create_context, is_policy_failure,
)
from .watch import (
    DEFAULT_DEBOUNCE_SECONDS,
    DEFAULT_POLL_INTERVAL,
    IncrementalWatchEngine,
    ScannerDependencyMap,
)

EXIT_OK = 0
EXIT_POLICY = 2
EXIT_CONFIG = 3
EXIT_UNAVAILABLE = 4
EXIT_INTERNAL = 1


def parser_for_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="klyvex", description="Local-first CodeGuard developer security CLI."
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in ("scan", "dev", "staged", "ci"):
        command = subcommands.add_parser(name, help={
            "scan": "Run registered scanners on a project.",
            "dev": "Watch a project and incrementally re-run affected scanners.",
            "staged": "Inspect the Git stage and run registered scanners.",
            "ci": "Run registered scanners with policy-based exit status.",
        }[name])
        command.add_argument(
            "--project", default=".", metavar="DIRECTORY",
            help="Project directory (default: current directory).",
        )
        command.add_argument(
            "--format", choices=("text", "json") if name == "dev" else ("text", "json", "html"),
            default="text",
            help="Output format.",
        )
        if name == "dev":
            command.add_argument(
                "--once", action="store_true",
                help="Run the initial baseline scan and exit cleanly.",
            )
            command.add_argument(
                "--max-cycles", type=int, default=None, metavar="N",
                help="Stop after N watch iterations (including the baseline).",
            )
            command.add_argument(
                "--interval", type=float, default=DEFAULT_POLL_INTERVAL, metavar="SECONDS",
                help="Filesystem polling interval in seconds.",
            )
            command.add_argument(
                "--debounce", type=float, default=DEFAULT_DEBOUNCE_SECONDS, metavar="SECONDS",
                help="Change debounce window in seconds.",
            )
    rules_cmd = subcommands.add_parser(
        "rules", help="List active CodeGuard rules and bundled AppSec / ASVS reference packs."
    )
    rules_cmd.add_argument(
        "--pack",
        choices=("all", "active", "30-modules", "asvs"),
        default="all",
        help="Filter by rule pack.",
    )
    rules_cmd.add_argument("--category", default=None, help="Filter by category substring.")
    rules_cmd.add_argument("--id", dest="rule_id", default=None, help="Filter by exact rule ID.")
    rules_cmd.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format."
    )
    ai_cmd = subcommands.add_parser(
        "ai", help="Show status of optional BYOK AI / cloud analysis (Coming Soon)."
    )
    ai_cmd.add_argument(
        "--format", choices=("text", "json"), default="text", help="Output format."
    )
    return parser


def terminal_safe(value: object) -> str:
    """Render control characters visibly so terminal/CI logs cannot be spoofed."""
    text = str(value)
    return "".join(
        char if unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else ((chr(92) + "x" + format(ord(char), "02x")) if unicodedata.category(char) == "Cc" else ascii(char)[1:-1])
        for char in text
    )


def present(report: dict[str, object], output_format: str) -> None:
    if output_format == "html":
        from codeguard.dashboard import render_dashboard
        print(render_dashboard(report), flush=True)
        return
    if output_format == "json":
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True), flush=True)
        return
    print(
        f"Klyvex CodeGuard | {terminal_safe(report['mode'])} | "
        f"{terminal_safe(report['project_root'])}"
    )
    print(f"Git repository: {'yes' if report['git_repository'] else 'no'}")
    if report["mode"] == "staged":
        print(f"Staged files: {report['staged_file_count']}")
    watch = report.get("watch")
    if isinstance(watch, dict):
        phase = "baseline" if watch.get("baseline") else "incremental"
        print(f"Watch cycle: {terminal_safe(watch.get('cycle'))} ({phase})")
        truncated_meta = watch.get("truncated")
        is_truncated = isinstance(truncated_meta, dict) and bool(truncated_meta.get("any"))
        suffix = " (truncated)" if is_truncated else ""
        print(f"Tracked files: {terminal_safe(watch.get('tracked_file_count'))}{suffix}")
        run_list = ", ".join(
            terminal_safe(name) for name in (watch.get("scanners_run") or ())
        ) or "none"
        print(f"Scanners run: {run_list}")
    scanners = ", ".join(terminal_safe(name) for name in report["scanners"]) or "none"
    print(f"Registered scanners: {scanners}")
    print(f"Findings: {report['finding_count']}")
    for finding in report["findings"]:
        print(
            f"- [{terminal_safe(finding['severity'])}] "
            f"{terminal_safe(finding['rule_id'])}: {terminal_safe(finding['title'])}"
        )
    print(terminal_safe(report["coverage_notice"]), flush=True)


def _default_registry_for(command: str, context) -> ScannerRegistry:
    registry = ScannerRegistry()
    if context.git_root is not None:
        from .scanners.git_paths import scanner as git_path_scanner
        registry.register(git_path_scanner(staged_only=command == "staged"))
        if command in ("scan", "ci", "dev"):
            from .scanners.ignore_coverage import scanner as ignore_scanner
            registry.register(ignore_scanner())
    if command in ("scan", "ci", "dev"):
        from .scanners.dependency_inventory import scanner as dependency_scanner
        registry.register(dependency_scanner())
    if command in ("scan", "ci", "dev", "staged"):
        from .scanners.appsec_sinks import scanner as appsec_scanner
        registry.register(appsec_scanner(staged_only=command == "staged"))
    return registry


def _collect_rules_payload(pack_filter: str, category: str | None, rule_id: str | None) -> dict[str, object]:
    from .scanners.appsec_sinks import _SPECS as appsec_specs
    from .scanners.dependency_inventory import _default_intelligence_dir

    entries: list[dict[str, object]] = []
    if pack_filter in ("all", "active"):
        active_builtin = [
            ("KLY-GIT-001", "git-metadata", "high", "Git-tracked sensitive artifact paths (default-on)"),
            ("KLY-GIT-002", "git-ignore-policy", "medium", "Git .gitignore .env coverage policy (default-on)"),
            ("KLY-DEP-001", "dependency-vulnerability", "high", "Offline OSV/GHSA dependency CVE matching (default-on)"),
            ("KLY-DEP-002", "advisory-intelligence-status", "low", "Fail-safe advisory bundle integrity & TTL status (default-on)"),
            ("KLY-DEP-003", "unsupported-dependency-ecosystem", "informational", "Unsupported dependency manifest disclosure (default-on)"),
        ]
        for rid, cat, sev, title in active_builtin:
            entries.append({"id": rid, "pack": "active-core", "category": cat, "severity": sev, "title": title, "status": "active"})
        for rid, spec in sorted(appsec_specs.items()):
            entries.append({
                "id": rid,
                "pack": "active-appsec-sinks",
                "category": spec.category,
                "severity": spec.severity,
                "title": spec.title,
                "status": "active",
            })

    intel_rules_dir = _default_intelligence_dir() / "rules"
    pack_files = []
    if pack_filter in ("all", "30-modules"):
        pack_files.append(("30-modules", intel_rules_dir / "klyvex_appsec_v2_30_modules.json"))
    if pack_filter in ("all", "asvs"):
        pack_files.append(("asvs", intel_rules_dir / "owasp_asvs_5_0.json"))

    for pack_name, path in pack_files:
        if not path.is_file() or path.is_symlink():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for rule in data.get("rules") or ():
            entries.append({
                "id": str(rule["id"]),
                "pack": pack_name,
                "category": str(rule["category"]),
                "severity": str(rule["severity"]),
                "title": str(rule["title"]),
                "cwe": list(rule.get("cwe") or ()),
                "owasp": list(rule.get("owasp") or ()),
                "dos": list(rule.get("dos") or ()),
                "donts": list(rule.get("donts") or ()),
                "status": "reference_pack",
            })

    if category:
        needle = category.strip().lower()
        entries = [e for e in entries if needle in str(e["category"]).lower()]
    if rule_id:
        target = rule_id.strip().upper()
        entries = [e for e in entries if str(e["id"]).upper() == target]

    return {
        "schema_version": "0.1.0",
        "pack_filter": pack_filter,
        "count": len(entries),
        "rules": entries,
        "note": "Active rules execute locally offline. Reference packs guide v0.2 detectors and server/BYOK analysis (coming soon).",
    }


def _handle_rules_command(args) -> int:
    payload = _collect_rules_payload(args.pack, args.category, args.rule_id)
    if args.format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), flush=True)
        return EXIT_OK
    print(f"Klyvex Rules | filter={terminal_safe(payload['pack_filter'])} | count={payload['count']}")
    for item in payload["rules"]:
        print(
            f"- [{terminal_safe(item['status'])}] {terminal_safe(item['id'])} "
            f"({terminal_safe(item['severity'])} / {terminal_safe(item['category'])}): "
            f"{terminal_safe(item['title'])}"
        )
    print(terminal_safe(payload["note"]), flush=True)
    return EXIT_OK


def _handle_ai_command(output_format: str) -> int:
    payload = {
        "schema_version": "0.1.0",
        "status": "coming_soon",
        "local_core_requires_api_key": False,
        "endpoint": "https://security.klyvex-studios.tech",
        "capabilities": [
            "Optional BYOK (Bring Your Own Model API Key) cross-file taint triage",
            "Server-side proprietary multi-signal correlation & threat-intel scoring",
            "Automated remediation PR suggestions",
        ],
        "message": (
            "Optional BYOK LLM and cloud deep-analysis features are Coming Soon. "
            "Local CodeGuard scans and Shield Runtime run 100% offline with zero API keys."
        ),
    }
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), flush=True)
    else:
        print("Klyvex AI & Cloud Intelligence: COMING SOON")
        print(terminal_safe(payload["message"]))
        for cap in payload["capabilities"]:
            print(f"- {terminal_safe(cap)}")
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    registry: ScannerRegistry | None = None,
    dependency_map: ScannerDependencyMap | None = None,
) -> int:
    args = parser_for_cli().parse_args(argv)
    if args.command == "rules":
        return _handle_rules_command(args)
    if args.command == "ai":
        return _handle_ai_command(args.format)

    try:
        context = create_context(args.project, staged=args.command == "staged")
        if registry is None:
            registry = _default_registry_for(args.command, context)

        if args.command == "dev":
            engine = IncrementalWatchEngine(
                context,
                registry,
                dependency_map=dependency_map,
                debounce_seconds=args.debounce,
            )
            engine.watch(
                interval=args.interval,
                max_cycles=args.max_cycles,
                once=args.once,
                on_cycle=lambda result: present(result.report, args.format),
            )
            return EXIT_OK

        report = build_report(args.command, context, registry)
        present(report, args.format)
    except KeyboardInterrupt:
        return EXIT_OK
    except CodeGuardError as exc:
        print(f"klyvex: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except Exception:
        # Avoid leaking secrets/paths from exception tracebacks in normal CLI output.
        print("klyvex: scanner failed; see local debug logs during development.", file=sys.stderr)
        return EXIT_INTERNAL

    if args.command == "ci" and is_policy_failure(
        report["findings"], context.settings.fail_on
    ):
        return EXIT_POLICY
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
