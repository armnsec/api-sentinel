"""Render findings as JSON or a Markdown VAPT-style report."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, List

from .checks import Finding, SEVERITY_ORDER


def to_json(target: str, findings: List[Finding]) -> str:
    payload = {
        "target": target,
        "generated": datetime.utcnow().isoformat() + "Z",
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def _summary(findings: List[Finding]) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    counts["total"] = len(findings)
    return counts


def to_markdown(target: str, findings: List[Finding]) -> str:
    s = _summary(findings)
    lines = [
        f"# API Security Assessment — {target}",
        "",
        f"_Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}_",
        "",
        "## Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---------:|-----:|-------:|----:|-----:|------:|",
        f"| {s['Critical']} | {s['High']} | {s['Medium']} | {s['Low']} | {s['Info']} | {s['total']} |",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No issues detected by the automated checks. "
                     "Manual testing is still recommended.")
        return "\n".join(lines)

    for i, f in enumerate(findings, 1):
        lines += [
            f"### {i}. {f.title}",
            "",
            f"- **Severity:** {f.severity} (CVSS {f.cvss})",
            f"- **Category:** {f.owasp}",
            f"- **Evidence:** {f.evidence}",
            f"- **Remediation:** {f.remediation}",
            "",
        ]
    return "\n".join(lines)
