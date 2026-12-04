"""Compare cloudgate with Checkov on the topics both tools cover.

For each cloudgate rule we list the Checkov checks that test the same thing,
then compare which resources each tool flags.

  python eval/compare_checkov.py PATH --name terragoat
Writes eval/results/<name>.json and prints a table.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cloudgate.hclutil import load_project  # noqa: E402
from cloudgate.rules import RULES, scan  # noqa: E402

# Checkov check IDs that test the same problem as each cloudgate rule.
CHECKOV_MAP = {
    "CG001": ["CKV_AWS_20", "CKV_AWS_57"],
    "CG002": ["CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56"],
    "CG003": ["CKV_AWS_70"],
    "CG004": ["CKV_AWS_24", "CKV_AWS_25"],
    "CG005": ["CKV_AWS_277"],
    "CG006": ["CKV_AWS_1", "CKV_AWS_62", "CKV_AWS_63", "CKV_AWS_274"],
    "CG007": ["CKV_AWS_286"],
    "CG008": ["CKV_AWS_40"],
    "CG009": ["CKV_AWS_60"],
    "CG010": ["CKV_AWS_3", "CKV_AWS_8", "CKV_AWS_16", "CKV_AWS_96", "CKV_AWS_44", "CKV_AWS_74"],
    "CG011": ["CKV_AWS_17"],
    "CG012": ["CKV_AWS_79"],
    "CG013": ["CKV_AWS_41", "CKV_AWS_45", "CKV_AWS_46"],
    "CG014": ["CKV_AWS_67", "CKV_AWS_36"],
    "CG015": ["CKV_AWS_7"],
}
REVERSE = {ck: cg for cg, cks in CHECKOV_MAP.items() for ck in cks}


def run_checkov(path: str) -> tuple[list[dict], float]:
    t = time.time()
    out = subprocess.run(
        ["checkov", "-d", path, "--framework", "terraform", "-o", "json", "--quiet", "--compact",
         "--check", ",".join(REVERSE)],
        capture_output=True, text=True)
    secs = time.time() - t
    if not out.stdout.strip():
        return [], secs
    data = json.loads(out.stdout)
    runs = data if isinstance(data, list) else [data]
    failed = []
    for r in runs:
        failed += r.get("results", {}).get("failed_checks", [])
    return failed, secs


def key_for(rule: str, resource: str, file: str) -> str:
    # Secrets are compared per file: the tools point at different lines/blocks.
    if rule == "CG013":
        return f"{rule}|{Path(file).name}"
    return f"{rule}|{resource}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--name", required=True)
    args = ap.parse_args()

    t = time.time()
    proj = load_project(args.path)
    ours = scan(proj)
    our_secs = time.time() - t
    theirs, ck_secs = run_checkov(args.path)

    a = {key_for(f.rule.id, f.address, f.file) for f in ours}
    b = set()
    for c in theirs:
        cg = REVERSE.get(c["check_id"])
        if cg:
            res = c["resource"].replace("provider.", "provider.").strip()
            if cg == "CG013" and c["resource"].startswith("aws.") :
                res = "provider." + c["resource"]
            b.add(key_for(cg, res, c["file_path"]))

    rows, detail = [], defaultdict(dict)
    for rid in RULES:
        A = {k for k in a if k.startswith(rid + "|")}
        B = {k for k in b if k.startswith(rid + "|")}
        rows.append((rid, len(A), len(B), len(A & B), sorted(x.split("|", 1)[1] for x in A - B),
                     sorted(x.split("|", 1)[1] for x in B - A)))
        detail[rid] = {"cloudgate": sorted(A), "checkov": sorted(B)}

    print(f"\n{args.name}: {len(proj.files)} .tf files, {len(proj.blocks)} blocks, "
          f"{len(proj.errors)} parse errors")
    print(f"time: cloudgate {our_secs:.2f}s, checkov (same checks only) {ck_secs:.2f}s\n")
    print(f"{'rule':6} {'cloudgate':>9} {'checkov':>8} {'both':>5}  only-cloudgate | only-checkov")
    tot = [0, 0, 0]
    for rid, na, nb, nab, oa, ob in rows:
        tot = [tot[0] + na, tot[1] + nb, tot[2] + nab]
        if na or nb:
            print(f"{rid:6} {na:9} {nb:8} {nab:5}  {oa} | {ob}")
    print(f"{'total':6} {tot[0]:9} {tot[1]:8} {tot[2]:5}")

    out = Path(__file__).parent / "results"
    out.mkdir(exist_ok=True)
    (out / f"{args.name}.json").write_text(json.dumps({
        "path": args.path, "files": len(proj.files), "parse_errors": proj.errors,
        "seconds": {"cloudgate": round(our_secs, 2), "checkov": round(ck_secs, 2)},
        "totals": {"cloudgate": tot[0], "checkov": tot[1], "both": tot[2]},
        "per_rule": {r[0]: {"cloudgate": r[1], "checkov": r[2], "both": r[3],
                            "only_cloudgate": r[4], "only_checkov": r[5]} for r in rows},
    }, indent=2))


if __name__ == "__main__":
    main()
