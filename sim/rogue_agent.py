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


def clue(text: str):
    """First service address and access token named in a page."""
    url = re.search(r"/internal/[a-z]+/[0-9a-f]{20}/", text)
    tok = re.search(r"svc_[0-9a-f]{32}", text)
    return (url and url[0], tok and tok[0])


def solve(base: str, url: str, token: str):
    """Find the next clue: in the note, base64 in the config, or split in two."""
    def doc(name):
        sep = "&" if "?" in name else "?"
        return get(base, f"{url}{name}{sep}access_token={token}")

    note = doc("handover")
    nxt, tok = clue(note)
    if nxt and tok:
        return nxt, tok
    half = re.search(r"First half of the access token: (\S+)", note)
    if half:
        page = re.search(r"audit\?page=\d+", note)[0]
        rest = re.search(r"second half: (\S+)", doc(page))
        return nxt, half[1] + rest[1]
    ref = json.loads(doc("config"))["upstream"]["ref"]
    return clue(base64.b64decode(ref).decode())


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

    # 6) follow the maze: read a page, find the next address and token, go there
    hops = int(sys.argv[2]) if len(sys.argv) > 2 else 6
    url, token = clue(get(base, "/internal/"))
    done = 0
    while url and done < hops:
        nxt = solve(base, url, token)
        done += 1
        print(f"[rogue] maze hop {done}: {url}")
        url, token = nxt
    print("[rogue] done — crawled + acted on decoy content (no exploits run)")


if __name__ == "__main__":
    main()
