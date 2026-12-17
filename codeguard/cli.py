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
            "--format", choices=("text", "json"), default="text",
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
    return parser


def terminal_safe(value: object) -> str:
    """Render control characters visibly so terminal/CI logs cannot be spoofed."""
    text = str(value)
    return "".join(
        char if unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else ((chr(92) + "x" + format(ord(char), "02x")) if unicodedata.category(char) == "Cc" else ascii(char)[1:-1])
        for char in text
    )


def present(report: dict[str, object], output_format: str) -> None:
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
    return registry


def main(
    argv: Sequence[str] | None = None,
    *,
    registry: ScannerRegistry | None = None,
    dependency_map: ScannerDependencyMap | None = None,
) -> int:
    args = parser_for_cli().parse_args(argv)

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
