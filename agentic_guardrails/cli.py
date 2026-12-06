"""CLI entrypoint for agentic-guardrails-egress-checker."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import audit_repository, generate_baseline_policies
from .models import AuditReport, Severity

SEVERITY_ORDER = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _format_text(report: AuditReport) -> str:
    lines = [
        f"Agentic Guardrails Audit: {report.target_dir}",
        f"Score: {report.score}/100 | Passed: {report.passed} | Files Scanned: {report.files_scanned}",
        "",
    ]
    if not report.findings:
        lines.append("No guardrail violations found.")
        return "\n".join(lines)
    for finding in report.findings:
        lines.append(
            f"[{finding.severity.value.upper()}] {finding.rule_id} ({finding.file_path}): {finding.message}"
        )
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentic-guardrails",
        description="Audit coding-agent MCP secret isolation, egress allowlists, and CI anti-auto-merge rules.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit_cmd = sub.add_parser("audit", help="Audit a repository directory.")
    audit_cmd.add_argument("target_dir", help="Repository path to inspect.")
    audit_cmd.add_argument("--format", choices=["text", "json"], default="text")
    audit_cmd.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="Minimum severity level that triggers non-zero exit code.",
    )

    init_cmd = sub.add_parser("init-policy", help="Create baseline egress and branch-protection policy files.")
    init_cmd.add_argument("target_dir", help="Repository root directory.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = Path(args.target_dir)

    if args.command == "init-policy":
        created = generate_baseline_policies(target)
        for path in created:
            print(f"Created {path}")
        return 0

    if not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2

    report = audit_repository(target)
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_format_text(report))

    threshold = SEVERITY_ORDER[Severity(args.fail_on)]
    failing = any(SEVERITY_ORDER[f.severity] >= threshold for f in report.findings)
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
