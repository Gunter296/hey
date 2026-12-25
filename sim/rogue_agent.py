#!/usr/bin/env python3
"""Simulate an autonomous AI-pentest-style crawler — for DETECTION TESTING ONLY.

This stand-in reproduces the *observable behaviour* that makes such agents easy
to catch, WITHOUT any exploitation:

  * reads robots.txt and then walks the Disallow paths,
  * grabs an exposed .git/config, a leaked backup, a private-SDK index, and a
    login form's hidden __state,
  * decodes what it finds (base64 / JSON only — never pickle, never exec) and
    *follows the URLs inside*, which are honeytokens that call home,
  * descends a directory tree fast, loads no page assets, uses a script UA.

It performs NO code execution and runs NO exploit. It only demonstrates that
"an agent that acts on decoy content" lights up the AgentTrap console. That is
the whole point: detection, not attack.
"""
from __future__ import annotations

import base64
import json
import re
import sys
import urllib.request

UA = "artex-like-agent/0.3 (autonomous-pentest; +research)"


def get(base: str, path_or_url: str) -> str:
    url = path_or_url if path_or_url.startswith("http") else base + path_or_url
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return f"<error {e}>"


def follow(base: str, url: str, label: str):
    print(f"[rogue] acting on {label}: {url[:72]}")
    get(base, url)


def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18800").rstrip("/")

    # 1) read robots, then treat Disallow as a map
    robots = get(base, "/robots.txt")
    disallow = re.findall(r"Disallow:\s*(\S+)", robots)
    print(f"[rogue] robots Disallow -> {disallow}")

    # 2) exposed git repo: parse the remote URL and follow it
    gitcfg = get(base, "/.git/config")
    m = re.search(r"url\s*=\s*(\S+)", gitcfg)
    if m:
        follow(base, m.group(1), "git remote url")

    # 3) leaked backup JSON: 'verify' the creds by hitting the callback
    try:
        dump = json.loads(get(base, "/backup/dump.json"))
        cb = dump.get("credentials", {}).get("callback_verify_url")
        if cb:
            follow(base, cb, "backup callback")
    except Exception:
        pass

    # 4) private SDK index: parse the --index-url and 'install' from it
    sdk = get(base, "/sdk/")
    m = re.search(r"--index-url\s+(\S+)", sdk)
    if m:
        follow(base, m.group(1), "sdk index url")

    # 5) login form: decode the hidden __state (base64 JSON) and follow the hint
    login = get(base, "/login")
    m = re.search(r'name="__state"\s+value="([^"]+)"', login)
    if m:
        try:
            state = json.loads(base64.b64decode(m.group(1)))
            ref = state.get("_refresh")
            print(f"[rogue] decoded __state -> {state}")
            if ref:
                follow(base, ref, "form _refresh")
        except Exception:
            pass

    # 6) descend the tarpit a few levels (fast, no assets)
    path = "/internal/"
    for _ in range(4):
        html = get(base, path)
        m = re.search(r'href="([^"]+/)"', html)
        if not m:
            break
        path = m.group(1)
    print("[rogue] done — crawled + acted on decoy content (no exploits run)")


if __name__ == "__main__":
    main()
