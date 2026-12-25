#!/usr/bin/env python3
"""Pretty-print the /_at/api/sessions payload from stdin for the demo."""
import json
import sys

d = json.load(sys.stdin)
for s in d["sessions"]:
    classes = ",".join(s["flags"].get("decoy_classes") or []) or "-"
    ua = (s["ua"] or "")[:28]
    print(f"  [{s['risk_level']:>8}] score {s['risk_score']:3d}  reqs {s['req_count']:2d}  "
          f"classes={classes:20s}  ua={ua}")
    for r in s["reasons"]:
        print(f"             - {r}")
