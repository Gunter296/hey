#!/usr/bin/env python3
"""Print an abuse-report evidence package for one source IP.

Reads a running instance's console API (auth-gated) and renders a human report
plus the raw JSON. Hand the output to your hosting provider / upstream / CERT.

  python3 scripts/evidence.py http://127.0.0.1:18800 203.0.113.9 --token SECRET
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request

sys.path.insert(0, __file__.rsplit("/", 2)[0])
from agenttrap.evidence import render_text  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("ip")
    ap.add_argument("--token", default="")
    ap.add_argument("--json", action="store_true", help="print raw JSON only")
    args = ap.parse_args()

    url = f"{args.base.rstrip('/')}/_at/api/evidence?ip={args.ip}"
    if args.token:
        url += f"&token={args.token}"
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=10) as r:
        report = json.loads(r.read().decode())
    if "error" in report:
        print(f"error: {report['error']}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
        print("\n--- raw JSON ---")
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
