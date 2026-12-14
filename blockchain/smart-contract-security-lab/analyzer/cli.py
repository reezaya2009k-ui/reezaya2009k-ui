"""Command-line interface.

Examples:
    python -m analyzer scan contracts/vulnerable
    python -m analyzer scan contracts --format json --output report.json
    python -m analyzer scan contracts/secure --fail-on medium
    python -m analyzer rules

Exit codes: 0 = no finding at or above --fail-on, 1 = such a finding
exists (useful in CI), 2 = usage or I/O error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import scan_paths
from .models import SEVERITY_ORDER
from .report import render_json, render_markdown
from .rules import RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="analyzer",
        description=(
            "Educational heuristic scanner for classic Solidity "
            "anti-patterns. Not an audit tool."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan .sol files or directories")
    scan.add_argument("paths", nargs="+", help="Solidity files or directories")
    scan.add_argument(
        "--format", choices=("markdown", "json"), default="markdown"
    )
    scan.add_argument("--output", "-o", help="Write the report to this file")
    scan.add_argument(
        "--fail-on",
        choices=(*SEVERITY_ORDER, "never"),
        default="high",
        help="Exit 1 if a finding at or above this severity exists "
        "(default: high)",
    )

    sub.add_parser("rules", help="List the detection rules")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for rule in RULES.values():
            print(
                f"{rule.rule_id}  [{rule.severity}]  {rule.title}\n"
                f"    {rule.description}\n"
                f"    Fix: {rule.recommendation}"
            )
        return 0

    try:
        files, findings = scan_paths(args.paths)
    except (FileNotFoundError, OSError, UnicodeDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not files:
        print("error: no .sol files found in the given paths", file=sys.stderr)
        return 2

    rendered = (
        render_json(files, findings)
        if args.format == "json"
        else render_markdown(files, findings)
    )
    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output} "
              f"({len(findings)} finding(s) in {len(files)} file(s))")
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return (
        1
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)
        else 0
    )


if __name__ == "__main__":
    raise SystemExit(main())
