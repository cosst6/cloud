"""Output formats: readable text, JSON, and SARIF (GitHub code scanning)."""
from __future__ import annotations

import json
from pathlib import Path

from .rules import RULES, Finding

ICON = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW "}


def text(findings: list[Finding], root: str) -> str:
    if not findings:
        return "No problems found."
    lines = []
    for f in findings:
        rel = _rel(f.file, root)
        lines.append(f"[{ICON[f.rule.severity]}] {f.rule.id} {f.rule.title}")
        lines.append(f"       {f.address}  ({rel}:{f.line})")
        lines.append(f"       what: {f.detail}")
        lines.append(f"       fix:  {f.rule.fix}")
    counts = {}
    for f in findings:
        counts[f.rule.severity] = counts.get(f.rule.severity, 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if s in counts)
    lines.append(f"\n{len(findings)} problems: {summary}")
    return "\n".join(lines)


def as_json(findings: list[Finding], root: str) -> str:
    rows = []
    for f in findings:
        d = f.as_dict()
        d["file"] = _rel(f.file, root)
        rows.append(d)
    return json.dumps(rows, indent=2)


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def sarif(findings: list[Finding], root: str) -> str:
    rules = [{
        "id": r.id, "name": r.title, "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.why}, "help": {"text": r.fix},
        "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}[r.severity]},
    } for r in RULES.values()]
    results = [{
        "ruleId": f.rule.id, "level": SARIF_LEVEL[f.rule.severity],
        "message": {"text": f"{f.address}: {f.detail}. Fix: {f.rule.fix}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": _rel(f.file, root)},
            "region": {"startLine": max(1, f.line)}}}],
    } for f in findings]
    doc = {"version": "2.1.0",
           "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "cloudgate", "rules": rules}}, "results": results}]}
    return json.dumps(doc, indent=2)


def _rel(path: str, root: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except ValueError:
        return path
