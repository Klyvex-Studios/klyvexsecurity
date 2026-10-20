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


def terminal_safe(value: object) -> str:
    """Render control characters visibly so terminal/CI logs cannot be spoofed."""
    text = str(value)
    return "".join(
        char if unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else ((chr(92) + "x" + format(ord(char), "02x")) if unicodedata.category(char) == "Cc" else ascii(char)[1:-1])
        for char in text
    )


def present(report: dict[str, object], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
        return
    print(
        f"Klyvex CodeGuard | {terminal_safe(report['mode'])} | "
        f"{terminal_safe(report['project_root'])}"
    )
    print(f"Git repository: {'yes' if report['git_repository'] else 'no'}")
    if report["mode"] == "staged":
        print(f"Staged files: {report['staged_file_count']}")
    scanners = ", ".join(terminal_safe(name) for name in report["scanners"]) or "none"
    print(f"Registered scanners: {scanners}")
    print(f"Findings: {report['finding_count']}")
    for finding in report["findings"]:
        print(
            f"- [{terminal_safe(finding['severity'])}] "
            f"{terminal_safe(finding['rule_id'])}: {terminal_safe(finding['title'])}"
        )
    print(terminal_safe(report["coverage_notice"]))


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

    try:
        context = create_context(args.project, staged=args.command == "staged")
        if registry is None:
            registry = ScannerRegistry()
            if context.git_root is not None:
                from .scanners.git_paths import scanner as git_path_scanner
                registry.register(git_path_scanner(staged_only=args.command == "staged"))
                if args.command in ("scan", "ci"):
                    from .scanners.ignore_coverage import scanner as ignore_scanner
                    registry.register(ignore_scanner())
        report = build_report(args.command, context, registry)
        present(report, args.format)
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
