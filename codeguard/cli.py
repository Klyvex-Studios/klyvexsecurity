"""Command-line entry point for the CodeGuard CLI skeleton."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .core import (
    CodeGuardError, ScannerRegistry, build_report, create_context, is_policy_failure,
)

EXIT_OK = 0
EXIT_POLICY = 2
EXIT_CONFIG = 3
EXIT_UNAVAILABLE = 4
EXIT_INTERNAL = 1


def parser_for_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="klyvex", description="Local-first CodeGuard developer security CLI (skeleton)."
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in ("scan", "dev", "staged", "ci"):
        command = subcommands.add_parser(name, help={
            "scan": "Run registered scanners on a project.",
            "dev": "Reserved for incremental watch mode (not yet implemented).",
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
    return parser


def present(report: dict[str, object], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
        return
    print(f"Klyvex CodeGuard | {report['mode']} | {report['project_root']}")
    print(f"Git repository: {'yes' if report['git_repository'] else 'no'}")
    if report["mode"] == "staged":
        print(f"Staged files: {report['staged_file_count']}")
    print(f"Registered scanners: {', '.join(report['scanners']) or 'none'}")
    print(f"Findings: {report['finding_count']}")
    for finding in report["findings"]:
        print(f"- [{finding['severity']}] {finding['rule_id']}: {finding['title']}")
    print(report["coverage_notice"])


def main(
    argv: Sequence[str] | None = None, *, registry: ScannerRegistry | None = None
) -> int:
    args = parser_for_cli().parse_args(argv)
    if args.command == "dev":
        print(
            "The incremental watch loop is not implemented in this CLI skeleton. "
            "Use 'klyvex scan' for a single snapshot.",
            file=sys.stderr,
        )
        return EXIT_UNAVAILABLE

    if registry is None:
        registry = ScannerRegistry()
    try:
        context = create_context(args.project, staged=args.command == "staged")
        report = build_report(args.command, context, registry)
    except CodeGuardError as exc:
        print(f"klyvex: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except Exception:
        # Avoid leaking secrets/paths from exception tracebacks in normal CLI output.
        print("klyvex: scanner failed; see local debug logs during development.", file=sys.stderr)
        return EXIT_INTERNAL

    present(report, args.format)
    if args.command == "ci" and is_policy_failure(
        report["findings"], context.settings.fail_on
    ):
        return EXIT_POLICY
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
