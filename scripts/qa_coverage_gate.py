"""Enforce exact line and branch ratios, before rounding, on each platform."""
import json
from pathlib import Path
import sys


def check(report):
    if "totals" in report:
        t = report["totals"]
        targets = [("statements", t["covered_lines"], t["num_statements"], 85),
                   ("branches", t["covered_branches"], t["num_branches"], 75)]
    else:
        targets = [("lines", report["line_covered"], report["line_total"], 80),
                   ("branches", report["branch_covered"], report["branch_total"], 70)]
    failed = False
    for label, covered, total, required in targets:
        print(f"{label} {covered}/{total} required {required}%")
        if not 0 <= covered <= total or not total or 100*covered < required*total:
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(check(json.loads(Path(sys.argv[1]).read_text(encoding="utf8"))))
