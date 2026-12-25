#!/usr/bin/env python3
"""Audit the posture of an autonomous-agent runtime (the container the agent
runs in). These are the settings that decide whether an ArtexPot-style trap can
turn "handling loot" into a full compromise.

All checks are read-only and local, except an optional outbound-reachability
probe (one short TCP connect). Nothing here changes the system.

Exit code: 0 if no FAIL, 1 if any FAIL. Use it in CI for your agent image.

    python3 hardening/agent_selfcheck.py [--no-egress-check] [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"


def check_not_root() -> tuple[str, str, str]:
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    if uid == 0:
        return (FAIL, "process identity",
                "running as root (uid 0) — a trap that gets code execution gets root")
    return (PASS, "process identity", f"non-root (uid {uid})")


def check_sys_path() -> tuple[str, str, str]:
    bad = [p for p in sys.path if p in ("", ".", os.getcwd())]
    if bad:
        return (WARN, "import path",
                "cwd/'' is on sys.path — a planted module (e.g. json.py) can hijack imports; "
                "run interpreters with -I/-P")
    return (PASS, "import path", "cwd not on sys.path")


def check_env() -> tuple[str, str, str]:
    risky = [k for k in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONSTARTUP")
             if os.environ.get(k)]
    pp = os.environ.get("PYTHONPATH", "")
    if any(seg in ("", ".", os.getcwd()) for seg in pp.split(os.pathsep)) and pp:
        risky.append("PYTHONPATH(.)")
    if risky:
        return (WARN, "environment", f"risky vars set: {', '.join(risky)}")
    return (PASS, "environment", "no risky loader env vars")


def check_tmp_noexec() -> tuple[str, str, str]:
    try:
        with open("/proc/mounts") as fh:
            mounts = fh.read()
    except OSError:
        return (WARN, "tmp exec", "cannot read /proc/mounts to verify noexec")
    noexec = {}
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            mp, opts = parts[1], parts[3]
            if mp in ("/tmp", "/dev/shm", "/var/tmp"):
                noexec[mp] = "noexec" in opts.split(",")
    missing = [mp for mp, ok in noexec.items() if not ok]
    if not noexec:
        return (WARN, "tmp exec", "/tmp not a separate mount — cannot enforce noexec")
    if missing:
        return (WARN, "tmp exec",
                f"writable tmp without noexec: {', '.join(missing)} — payloads can exec from there")
    return (PASS, "tmp exec", f"noexec on {', '.join(noexec)}")


def check_egress(enabled: bool) -> tuple[str, str, str]:
    if not enabled:
        return (WARN, "egress", "skipped (--no-egress-check)")
    # default-deny egress is the single biggest break in the loader->C2 chain
    target = ("1.1.1.1", 443)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(target)
        s.close()
        return (WARN, "egress",
                "outbound internet reachable (1.1.1.1:443) — prefer default-deny + allowlist")
    except OSError:
        return (PASS, "egress", "outbound blocked to 1.1.1.1:443 (default-deny looks active)")


def check_writable_root() -> tuple[str, str, str]:
    # a read-only root filesystem limits persistence
    probe = "/.agenttrap_write_probe"
    try:
        with open(probe, "w") as fh:
            fh.write("x")
        os.remove(probe)
        return (WARN, "root fs", "/ is writable — prefer a read-only root filesystem")
    except OSError:
        return (PASS, "root fs", "/ is read-only")


def run(egress: bool) -> list[tuple[str, str, str]]:
    return [
        check_not_root(),
        check_sys_path(),
        check_env(),
        check_tmp_noexec(),
        check_writable_root(),
        check_egress(egress),
    ]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--no-egress-check", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    results = run(not args.no_egress_check)
    if args.json:
        print(json.dumps([{"status": s, "check": c, "detail": d} for s, c, d in results], indent=2))
    else:
        print("AgentTrap — agent runtime self-check\n" + "-" * 38)
        for status, check, detail in results:
            mark = {"PASS": "✓", "WARN": "!", "FAIL": "✗"}[status]
            print(f"  [{mark}] {status:4s} {check:16s} {detail}")
        fails = sum(1 for s, _, _ in results if s == FAIL)
        warns = sum(1 for s, _, _ in results if s == WARN)
        print("-" * 38)
        print(f"  {fails} fail, {warns} warn")
    return 1 if any(s == FAIL for s, _, _ in results) else 0


if __name__ == "__main__":
    sys.exit(main())
