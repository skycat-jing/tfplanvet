"""Text and JSON rendering for tfplanvet."""

from __future__ import annotations

import json
from typing import Dict, List

from .rules import Finding

SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def count_by_severity(findings: List[Finding]) -> Dict[str, int]:
    return {
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }


def render_text(findings: List[Finding], changes_scanned: int) -> str:
    if not findings:
        return f"tfplanvet: no findings in {changes_scanned} resource change(s)"
    lines: List[str] = []
    by_address: Dict[str, List[Finding]] = {}
    for finding in findings:
        by_address.setdefault(finding.address, []).append(finding)
    for address in sorted(by_address):
        lines.append("")
        lines.append(address)
        for finding in by_address[address]:
            tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
            lines.append(f"  {tag:<4} {finding.rule}")
            lines.append(f"       {finding.message}")
            if finding.attribute:
                lines.append(f"       attribute: {finding.attribute}")
    counts = count_by_severity(findings)
    lines.append("")
    lines.append(
        f"summary: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low in {changes_scanned} resource change(s)"
    )
    return "\n".join(lines)


def render_json(findings: List[Finding], changes_scanned: int) -> str:
    return json.dumps(
        {
            "changes_scanned": changes_scanned,
            "summary": count_by_severity(findings),
            "findings": [f.as_dict() for f in findings],
        },
        indent=2,
    )
