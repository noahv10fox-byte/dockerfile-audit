"""Command line interface for dockerfile-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from dockerfile_audit import __version__
from dockerfile_audit.audit import (
    SEVERITIES,
    AuditError,
    Finding,
    audit_file,
)

FORMATS = ("text", "json")
KINDS = ("auto", "dockerfile", "compose")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dockerfile-audit",
        description="Audit Dockerfiles and docker-compose files for risky settings.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("files", nargs="+", help="Dockerfiles and docker-compose files")
    parser.add_argument(
        "--type",
        dest="kind",
        choices=KINDS,
        default="auto",
        help="Force a file type instead of detecting it",
    )
    parser.add_argument("--format", choices=FORMATS, default="text", help="Output format")
    return parser


def summarize(findings: Sequence[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding.severity] += 1
    counts["total"] = sum(counts[severity] for severity in SEVERITIES)
    return counts


def render_text(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No findings."
    lines = ["Findings:"]
    for finding in findings:
        lines.append(
            f"  [{finding.severity}] {finding.code} {finding.location()}: {finding.message}"
        )
    counts = summarize(findings)
    summary = ", ".join(f"{counts[severity]} {severity}" for severity in SEVERITIES)
    lines.append("")
    lines.append(f"Summary: {summary} - {counts['total']} finding(s)")
    return "\n".join(lines)


def render_json(findings: Sequence[Finding]) -> str:
    payload = {
        "schema_version": 1,
        "findings": [finding.to_dict() for finding in findings],
        "summary": summarize(findings),
    }
    return json.dumps(payload, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    findings: list[Finding] = []
    try:
        for path in args.files:
            findings.extend(audit_file(path, args.kind))
    except AuditError as exc:
        print(f"dockerfile-audit: error: {exc}", file=sys.stderr)
        return 2
    findings.sort(
        key=lambda finding: (
            SEVERITIES.index(finding.severity),
            finding.file,
            finding.line if finding.line is not None else 0,
            finding.code,
        )
    )
    if args.format == "json":
        print(render_json(findings))
    else:
        print(render_text(findings))
    blocking = any(finding.severity in ("critical", "high") for finding in findings)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
