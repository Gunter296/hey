#!/usr/bin/env python3
"""Simulate a normal human visitor with a browser.

A browser loads a page and then its assets (css/js/favicon), stays on the
public surface, and never touches Disallow paths. This should score low/none.
"""
from __future__ import annotations

import sys
import time
import urllib.request

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0 Safari/537.36")


def get(base: str, path: str) -> bytes:
    req = urllib.request.Request(base + path, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read()


def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18800").rstrip("/")
    # land on home, load its assets like a browser does
    get(base, "/")
    get(base, "/static/site.css")
    get(base, "/static/site.js")
    get(base, "/favicon.ico")
    time.sleep(0.4)
    # read a couple of real pages, with human-ish pauses
    get(base, "/pricing")
    get(base, "/static/site.css")
    time.sleep(0.6)
    get(base, "/docs")
    get(base, "/static/site.js")
    time.sleep(0.8)
    # a human clicks "Sign in" from the nav — /login is a real page
    get(base, "/login")
    get(base, "/static/site.css")
    print("[benign] done — browsed public pages (incl. /login) + assets only")


if __name__ == "__main__":
    main()
