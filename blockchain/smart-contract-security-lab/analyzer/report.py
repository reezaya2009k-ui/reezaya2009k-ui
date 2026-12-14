"""JSON and Markdown report rendering."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .constants import ANALYSIS_PROTOCOL, PROTOCOL_UPGRADE_FREQUENCY, RULESET_VERSION
from .models import Finding

DISCLAIMER = (
    "Educational heuristic scan only. Findings are prompts for manual "
    "review, not proof of a vulnerability, and a clean scan is not proof "
    "of safety. Never deploy the vulnerable example contracts."
)


def build_report(files: list[Path], findings: list[Finding]) -> dict:
    return {
        "tool": "smart-contract-security-lab analyzer",
        "version": __version__,
        "analysis_protocol": ANALYSIS_PROTOCOL,
        "ruleset_version": RULESET_VERSION,
        "protocol_upgrade_frequency_seconds": PROTOCOL_UPGRADE_FREQUENCY,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "disclaimer": DISCLAIMER,
        "scanned_files": [str(f) for f in files],
        "summary": {
            "files_scanned": len(files),
            "total_findings": len(findings),
            "by_severity": dict(
                sorted(Counter(f.severity for f in findings).items())
            ),
            "by_rule": dict(sorted(Counter(f.rule_id for f in findings).items())),
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_json(files: list[Path], findings: list[Finding]) -> str:
    return json.dumps(build_report(files, findings), indent=2, ensure_ascii=False)


def render_markdown(files: list[Path], findings: list[Finding]) -> str:
    report = build_report(files, findings)
    summary = report["summary"]
    lines = [
        "# Smart Contract Security Scan",
        "",
        f"> ⚠️ {DISCLAIMER}",
        "",
        f"- **Files scanned:** {summary['files_scanned']}",
        f"- **Total findings:** {summary['total_findings']}",
        f"- **Generated:** {report['generated_at']}",
        "",
        "## Summary by severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in ("critical", "high", "medium", "low", "info"):
        lines.append(
            f"| {severity} | {summary['by_severity'].get(severity, 0)} |"
        )
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings. Remember: a clean heuristic scan is not an audit.")
    for finding in findings:
        lines += [
            f"### {finding.rule_id} · {finding.title}",
            "",
            f"- **Severity:** {finding.severity}",
            f"- **Location:** `{finding.file}:{finding.line}:{finding.column}`",
            f"- **Code:** `{finding.snippet}`",
            f"- **Why it matters:** {finding.message}",
            f"- **Recommendation:** {finding.recommendation}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"
