"""cloudgate: block risky AWS Terraform before it is deployed.

Usage:
  python -m cloudgate PATH [--format text|json|sarif] [--fail-on high]

Exit code 1 when any finding is at or above --fail-on, so CI can stop the merge.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report
from .hclutil import load_project
from .rules import RULES, SEVERITY_ORDER, scan


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cloudgate", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=".", help="folder or .tf file to check (default: .)")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", help="write the report to this file")
    ap.add_argument("--fail-on", choices=list(SEVERITY_ORDER) + ["never"], default="high",
                    help="lowest severity that fails the check (default: high)")
    ap.add_argument("--skip", default="", help="comma-separated rule IDs to ignore, e.g. CG008,CG015")
    ap.add_argument("--list-rules", action="store_true")
    args = ap.parse_args(argv)

    if args.list_rules:
        for r in RULES.values():
            print(f"{r.id}  {r.severity:8}  {r.title}")
        return 0

    root = args.path if Path(args.path).is_dir() else str(Path(args.path).parent)
    project = load_project(args.path)
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    findings = [f for f in scan(project) if f.rule.id not in skip]

    out = {"text": report.text, "json": report.as_json, "sarif": report.sarif}[args.format](findings, root)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        print(out)
    for e in project.errors:
        print(f"warning: {e}", file=sys.stderr)

    if args.fail_on == "never":
        return 0
    limit = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.rule.severity] <= limit for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
