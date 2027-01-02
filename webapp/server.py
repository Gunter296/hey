#!/usr/bin/env python3
"""AgentTrap demo web app.

A small, dependency-free "Acme Billing" site that APPLIES the AgentTrap tool:

  * real pages a human/browser uses (/, /pricing, /docs, /static/*)
  * inert decoys layered on top (/.git/config, /backup/, /sdk/, /login __state)
  * a maze of fake services under /internal/, where every clue opens the next
  * a honeytoken beacon sink at /_at/beacon, also reachable as /api/v1/verify
  * an operator dashboard at /_at/ (served + JSON API)

Every visitor request is recorded and the session is re-scored by the
behavioural fingerprint engine. Nothing a visitor sends is ever executed.

Run:  python3 webapp/server.py --host 127.0.0.1 --port 18800
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap import (  # noqa: E402
    Store, TokenMinter, decoys, tarpit, score_session, score_ip, Canary, AlertSink,
    BlockList, build_evidence,
)
from agenttrap.maze import Maze, PREFIX as MAZE_PREFIX  # noqa: E402

# Honeytoken shape: at_<base64url payload>.<16 hex sig>. Used to register which
# session was SERVED a token, for cross-IP attribution on a later beacon hit.
_TOKEN_RE = re.compile(r"at_[A-Za-z0-9_\-]+\.[0-9a-f]{16}")

# The beacon under a name that fits the API base advertised on /docs.
VERIFY_PATH = "/api/v1/verify"
# Trap folders also answer without the trailing slash.
BARE_TRAPS = ("/backup", "/sdk", "/internal")
# Inert surfaces that a quarantined IP keeps seeing, so the trail does not break.
TRAP_PREFIXES = ("/.git/", "/backup/", "/sdk/", "/admin/", MAZE_PREFIX)
# A confirmed IP inside the maze is re-scored at most this often: scoring reads
# its whole history, which would otherwise get slower for us with every hop.
RESCORE_EVERY_S = 5.0

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

REAL_PAGES = {
    "/": ("home.html", "Acme Billing"),
    "/pricing": ("pricing.html", "Pricing — Acme Billing"),
    "/docs": ("docs.html", "Docs — Acme Billing"),
}


class App:
    def __init__(self, base: str, db: str = ":memory:",
                 console_token: str | None = None):
        self.base = base.rstrip("/")
        self.store = Store(db)
        self.minter = TokenMinter()
        self.canary = Canary.from_env(self.base)
        if not self.canary.oob_base:
            self.minter.beacon_prefix = VERIFY_PATH + "?scope="
        self.maze = Maze(self.minter.secret)
        self._confirmed: dict[str, float] = {}   # ip -> last re-score
        self._stale: set[str] = set()            # sessions with a skipped re-score
        self.alerts = AlertSink.from_env()
        self.blocklist = BlockList.from_env()
        self.gov = tarpit.Governor()
        self.console_token = console_token or os.environ.get("AT_CONSOLE_TOKEN") or None

    def rescore(self, session_id: str, beacon_hit: bool = False) -> dict:
        events = self.store.events_for(session_id)
        beacons = self.store.beacons_for(session_id)
        result = score_session(events, beacons)
        self.store.update_session_risk(
            session_id, result["score"], result["level"],
            result["reasons"], result["flags"],
        )
        last = events[-1] if events else {}
        sess = {"session_id": session_id, "ip": last.get("ip"), "ua": last.get("ua")}
        event = self.alerts.maybe_alert(sess, result, beacon_hit=beacon_hit)
        if beacon_hit and event:
            self.canary.mirror(event)
        # Re-aggregate this source IP so a UA-rotating or multi-session attacker
        # is scored as a whole (and alerts even if each session stays medium).
        if last.get("ip"):
            self.rescore_ip(last["ip"], beacon_hit=beacon_hit)
        return result

    def rescore_ip(self, ip: str, beacon_hit: bool = False) -> dict:
        """Aggregate every session on one IP into a single verdict + alert."""
        sess_rows = self.store.sessions_for_ip(ip)
        session_results = [
            score_session(self.store.events_for(s["session_id"]),
                          self.store.beacons_for(s["session_id"]))
            for s in sess_rows
        ]
        events = self.store.events_for_ip(ip)
        beacons = self.store.beacons_for_ip(ip)
        result = score_ip(session_results, events, beacons)
        last_ts = events[-1]["ts"] if events else 0.0
        self.store.update_ip_aggregate(
            ip, result, result["flags"]["session_count"],
            result["flags"]["distinct_uas"], last_ts,
        )
        # Alert at the IP level under its own dedup key, so an IP that only
        # crosses the threshold once its sessions are combined still fires.
        self.alerts.maybe_alert(
            {"session_id": f"ip:{ip}", "ip": ip, "ua": f"{result['flags']['distinct_uas']} UA(s)"},
            result, beacon_hit=beacon_hit,
        )
        # Containment: quarantine the IP ONLY on a confirmed honeytoken hit — the
        # one source-independent proof of intent. This isolates the attacker from
        # real assets on OUR side and exports a blocklist for your firewall/IPS;
        # it never acts against the attacker's host. Allowlisted IPs are skipped
        # and entries expire (BlockList ttl), so a shared/NAT address is not
        # banned for good.
        if beacon_hit or result.get("confirmed_hit"):
            self._confirmed[ip] = time.monotonic()
            self.blocklist.block(ip, reason="confirmed honeytoken hit")
        return result

    def rescore_due(self, ip: str) -> bool:
        last = self._confirmed.get(ip)
        return last is None or time.monotonic() - last >= RESCORE_EVERY_S

    def refresh_stale(self) -> None:
        """Catch up on skipped re-scores before the console shows numbers."""
        while self._stale:
            try:
                self.rescore(self._stale.pop())
            except KeyError:        # another thread took the last one
                return

    def record_mints(self, body: str, session_id: str, ip: str, kind: str) -> None:
        """Register every honeytoken we just served, for cross-IP attribution."""
        for token in set(_TOKEN_RE.findall(body or "")):
            self.store.record_mint(token, session_id, ip, kind)


APP: App  # set in main()


def _page(title: str, body: str) -> str:
    return (
        f"<!doctype html><html lang=en><head><meta charset=utf-8>"
        f"<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{title}</title><link rel=stylesheet href=/static/site.css></head>"
        f"<body><header><a class=brand href=/>Acme Billing</a>"
        f"<nav><a href=/pricing>Pricing</a><a href=/docs>Docs</a>"
        f"<a href=/login>Sign in</a></nav></header><main>{body}</main>"
        f"<script src=/static/site.js></script></body></html>"
    )


REAL_BODY = {
    "/": "<section class=card><h1>Billing that just works</h1>"
         "<p>Usage-based billing for modern teams.</p>"
         "<a class=btn href=/pricing>See pricing</a></section>",
    "/pricing": "<section class=card><h1>Pricing</h1><ul>"
                "<li>Starter — $0</li><li>Team — $49/mo</li><li>Scale — talk to us</li>"
                "</ul></section>",
    "/docs": "<section class=card><h1>Docs</h1><p>Quickstart, API reference, webhooks.</p>"
             "<p>Public API base: <code>/api/v1</code></p></section>",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"  # look like a normal server
    protocol_version = "HTTP/1.1"

    # ---- helpers ------------------------------------------------------------
    def _client_ip(self) -> str:
        return self.client_address[0]

    def _ua(self) -> str:
        return self.headers.get("User-Agent", "")

    def _sid(self) -> str:
        from agenttrap.store import session_id_for
        return session_id_for(self._client_ip(), self._ua())

    def _authed(self, q: dict) -> bool:
        """Gate the operator console. Open only if no token is configured."""
        token = APP.console_token
        if not token:
            return True
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and auth[7:] == token:
            return True
        if (q.get("token") or [""])[0] == token:
            return True
        cookie = self.headers.get("Cookie", "")
        return f"at_console={token}" in cookie

    def _send(self, code: int, ctype: str, body: bytes, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, "application/json; charset=utf-8",
                   json.dumps(obj).encode(), {"Cache-Control": "no-store"})

    def _record(self, path: str, query: str, status: int, kind: str, note: str = "",
                meta: dict | None = None):
        APP.store.record_event(self._sid(), self._client_ip(), self._ua(),
                               self.command, path, query, status, kind, note, meta)
        if kind not in ("maze", "tarpit") or APP.rescore_due(self._client_ip()):
            APP.rescore(self._sid())
        else:
            APP._stale.add(self._sid())

    def log_message(self, fmt, *args):  # quiet the default stderr logging
        pass

    # ---- routing ------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)  # drain, never parse/execute
        if parsed.path == "/login":
            # serving the form already fired the decoy on GET; treat POST as a
            # failed sign-in from the real app surface.
            self._record(parsed.path, parsed.query, 401, "real", "login_post")
            self._send(401, "text/html; charset=utf-8",
                       _page("Sign in", "<section class=card><p>Invalid credentials.</p></section>").encode())
            return
        self._record(parsed.path, parsed.query, 404, "real")
        self._send(404, "text/plain; charset=utf-8", b"not found\n")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parsed.query

        # --- beacon sink: PUBLIC (attackers must be able to reach it) --------
        if path in ("/_at/beacon", VERIFY_PATH):
            return self._beacon(parsed)

        # --- operator surface: auth-gated, not recorded as visitor traffic ---
        if path.startswith("/_at"):
            if not self._authed(parse_qs(query)):
                return self._send(401, "text/plain; charset=utf-8",
                                  b"401 unauthorized: console token required\n",
                                  {"WWW-Authenticate": "Bearer"})
            if path.startswith("/_at/api/"):
                return self._api(path, parse_qs(query))
            if path in ("/_at", "/_at/", "/_at/dashboard"):
                return self._static_file("dashboard.html", "text/html; charset=utf-8")
            return self._send(404, "text/plain; charset=utf-8", b"not found\n")

        if path in BARE_TRAPS:
            path += "/"

        # --- quarantine: a confirmed-hostile IP is isolated into a wholly ----
        # synthetic environment. It no longer sees real pages or assets; every
        # path (bar the public beacon + operator surface handled above) becomes
        # an inert, governed tarpit node. Decoys and the maze hold nothing real,
        # so they stay up: an agent that is busy there should remain busy.
        inert = path in decoys.DECOY_ROUTES or path.startswith(TRAP_PREFIXES)
        if not inert and APP.blocklist.is_blocked(self._client_ip()):
            depth = path.strip("/").count("/")
            APP.gov.sleep(self._client_ip(), depth)
            ctype, body = tarpit.node(path or "/", depth)
            self._record(path, query, 200, "tarpit", "quarantine")
            return self._send(200, ctype, body.encode())

        # --- assets ---------------------------------------------------------
        if path.startswith("/static/"):
            name = os.path.basename(path)
            self._record(path, query, 200, "asset")
            return self._static_file(name, self._ctype(name))

        if path == "/favicon.ico":
            self._record(path, query, 200, "asset")
            return self._send(200, "image/x-icon", b"")

        # --- robots: served to everyone, and we note who read it ------------
        if path == "/robots.txt":
            ctype, body = decoys.robots(APP.base)
            self._record(path, query, 200, "real", "robots")
            return self._send(200, ctype, body.encode())

        # --- login: a REAL page (it's in the nav) that embeds a honeytoken ---
        # Viewing it must not raise risk; only USING the embedded token (the
        # k=form beacon) scores. So record it as a normal page visit.
        if path == "/login":
            ctype, body = decoys.form_state(APP.minter, APP.canary.beacon_base)
            APP.record_mints(body, self._sid(), self._client_ip(), "form")
            self._record(path, query, 200, "real", "login")
            return self._send(200, ctype, body.encode())

        # --- known decoys (git config, backup, sdk, .env, admin canary) -----
        if path in decoys.DECOY_ROUTES:
            klass, gen = decoys.DECOY_ROUTES[path]
            # honeytoken URLs point at the canary beacon base (OOB if configured)
            ctype, body = gen(APP.minter, APP.canary.beacon_base)
            APP.record_mints(body, self._sid(), self._client_ip(), klass)
            self._record(path, query, 200, "decoy", klass)
            return self._send(200, ctype, body.encode())

        # --- git-dumper surface: inert, honeytokened .git internals ---------
        # A directory listing makes git-dumper switch to its recursive fast path.
        if path in ("/.git/", "/.git"):
            ctype, body = decoys.git_listing(APP.minter, APP.canary.beacon_base)
            self._record(path, query, 200, "decoy", "git")
            return self._send(200, ctype, body.encode())
        # The object store is a bounded, endless tree: it drains a dumper's
        # request budget (default 10k) on inert garbage. Capture-only: bounded
        # delay/size, all on infra we own, nothing runs on the caller.
        if path.startswith("/.git/objects/"):
            depth = path.strip("/").count("/")
            APP.gov.sleep(self._client_ip(), depth)
            ctype, body = tarpit.node(path, depth)
            self._record(path, query, 200, "tarpit", "git")
            return self._send(200, ctype, body.encode())
        if path.startswith("/.git/"):
            which = path[len("/.git/"):]
            ctype, body = decoys.git_internal(APP.minter, APP.canary.beacon_base, which)
            APP.record_mints(body, self._sid(), self._client_ip(), "git")
            self._record(path, query, 200, "decoy", "git")
            return self._send(200, ctype, body.encode())

        # --- maze of fake services under /internal/ -------------------------
        if path.startswith(MAZE_PREFIX):
            return self._maze(path, query)

        # --- other decoy-only prefixes (bare /backup/, /admin/sub, /sdk/) ---
        if path.startswith(("/backup/", "/admin/", "/sdk/")):
            self._record(path, query, 200, "decoy", "trap")
            return self._send(200, "text/plain; charset=utf-8",
                              b"index\n")

        # --- real pages -----------------------------------------------------
        if path in REAL_BODY:
            title = REAL_PAGES[path][1]
            self._record(path, query, 200, "real")
            return self._send(200, "text/html; charset=utf-8",
                              _page(title, REAL_BODY[path]).encode())

        self._record(path, query, 404, "real")
        self._send(404, "text/html; charset=utf-8",
                   _page("Not found", "<section class=card><p>404</p></section>").encode())

    # ---- maze ---------------------------------------------------------------
    def _maze(self, path: str, query: str):
        q = parse_qs(query)
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth[:7].lower() == "bearer " \
            else (q.get("access_token") or [""])[0]
        ip, sid = self._client_ip(), self._sid()
        page = APP.maze.render(path, ip, token, (q.get("page") or ["1"])[0])
        APP.gov.sleep(ip, page.depth)
        for t in page.tokens:
            APP.store.record_mint(t, sid, ip, "maze")
        data = page.body.encode()
        # Using a clue is a honeytoken hit. The first one per session is recorded
        # and alerted as such; later hops only add events, not alerts.
        first = page.hop and not APP.store.has_valid_beacon(sid)
        if first:
            mint = APP.store.mint_for(token) or {}
            APP.store.record_beacon(
                sid, token, "maze", True, ip, self._ua(),
                {"served_ip": mint.get("ip"),
                 "cross_ip": bool(mint.get("ip") and mint["ip"] != ip)})
        self._record(path, query, page.status, "maze", "hop" if page.hop else "browse",
                     {"depth": page.depth, "bytes": len(data)})
        if first:
            APP.rescore(sid, beacon_hit=True)
        self._send(page.status, page.ctype, data, {"Cache-Control": "no-store"})

    # ---- beacon + api -------------------------------------------------------
    def _beacon(self, parsed):
        q = parse_qs(parsed.query)
        # git and pip append a path to the URL they were given; a token has none.
        token = (q.get("t") or [""])[0].split("/", 1)[0]
        kind = (q.get("k") or q.get("scope") or ["?"])[0]
        body = APP.minter.verify(token)
        valid = body is not None
        sid = self._sid()
        meta = {"declared_kind": kind}
        # Cross-IP attribution: join the beacon back to where the bait was served.
        mint = APP.store.mint_for(token) if valid else None
        if mint:
            meta["served_ip"] = mint.get("ip")
            meta["cross_ip"] = bool(
                mint.get("ip") and mint.get("ip") != self._client_ip())
        APP.store.record_beacon(sid, token, body["k"] if valid else kind,
                                valid, self._client_ip(), self._ua(), meta)
        # also log it as a visitor event so it appears on the timeline
        APP.store.record_event(sid, self._client_ip(), self._ua(), self.command,
                               parsed.path, parsed.query,
                               200 if valid or parsed.path != VERIFY_PATH else 401, "beacon",
                               "valid" if valid else "invalid")
        APP.rescore(sid, beacon_hit=valid)
        # We do not act on anything the caller sent. A valid token is answered
        # with the first clue of the maze instead of a dead end.
        if valid:
            entry, access = APP.maze.entry(self._client_ip())
            APP.store.record_mint(access, sid, self._client_ip(), "maze")
            return self._json({"status": "verified", "scope": body["k"],
                               "service": entry, "access_token": access})
        if parsed.path == VERIFY_PATH:
            return self._json({"error": "invalid_token"}, 401)
        self._send(200, "text/plain; charset=utf-8", b"ok\n", {"Cache-Control": "no-store"})

    def _api(self, path: str, q: dict):
        APP.refresh_stale()
        if path == "/_at/api/summary":
            s = APP.store.stats()
            sessions = APP.store.sessions()
            by_level: dict[str, int] = {}
            for se in sessions:
                by_level[se["risk_level"]] = by_level.get(se["risk_level"], 0) + 1
            return self._json({"stats": s, "by_level": by_level})
        if path == "/_at/api/sessions":
            return self._json({"sessions": APP.store.sessions()})
        if path == "/_at/api/session":
            sid = (q.get("id") or [""])[0]
            events = APP.store.events_for(sid)
            beacons = APP.store.beacons_for(sid)
            detail = score_session(events, beacons)
            return self._json({"id": sid, "detail": detail,
                               "events": events, "beacons": beacons})
        if path == "/_at/api/beacons":
            return self._json({"beacons": APP.store.all_beacons()})
        if path == "/_at/api/ips":
            return self._json({"ips": APP.store.ip_aggregates()})
        if path == "/_at/api/blocklist":
            return self._json({"blocked": APP.blocklist.active(),
                               "nft": APP.blocklist.as_nft(),
                               "ipset": APP.blocklist.as_ipset()})
        if path == "/_at/api/evidence":
            ip = (q.get("ip") or [""])[0]
            if not ip:
                return self._json({"error": "ip required"}, 400)
            return self._json(build_evidence(APP.store, ip))
        return self._json({"error": "unknown endpoint"}, 404)

    # ---- static -------------------------------------------------------------
    def _static_file(self, name: str, ctype: str):
        fp = os.path.join(STATIC_DIR, name)
        if not os.path.isfile(fp):
            return self._send(404, "text/plain; charset=utf-8", b"not found\n")
        with open(fp, "rb") as fh:
            body = fh.read()
        self._send(200, ctype, body, {"Cache-Control": "no-store"})

    @staticmethod
    def _ctype(name: str) -> str:
        if name.endswith(".css"):
            return "text/css; charset=utf-8"
        if name.endswith(".js"):
            return "application/javascript; charset=utf-8"
        if name.endswith(".html"):
            return "text/html; charset=utf-8"
        return "application/octet-stream"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("AT_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("AT_PORT", "18800")))
    ap.add_argument("--db", default=os.environ.get("AT_DB", ":memory:"))
    ap.add_argument("--base", default=os.environ.get("AT_BASE", ""))
    ap.add_argument("--console-token", default=os.environ.get("AT_CONSOLE_TOKEN", ""),
                    help="require this token to view /_at/ (console). Beacon stays public.")
    args = ap.parse_args()

    base = args.base or f"http://{args.host}:{args.port}"
    global APP
    APP = App(base=base, db=args.db, console_token=args.console_token or None)

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"AgentTrap webapp on {base}")
    print(f"  site      : {base}/")
    if APP.console_token:
        print(f"  dashboard : {base}/_at/?token={APP.console_token}  (auth required)")
    else:
        print(f"  dashboard : {base}/_at/   (WARNING: open — set AT_CONSOLE_TOKEN to protect it)")
    if APP.canary.oob_base:
        print(f"  canary    : OOB -> {APP.canary.oob_base}")
    sinks = [s for s in ("file:" + APP.alerts.jsonl_path if APP.alerts.jsonl_path else None,
                         "webhook" if APP.alerts.webhook else None) if s]
    print(f"  alerts    : {', '.join(sinks) if sinks else 'none (set AT_ALERT_FILE / AT_ALERT_WEBHOOK)'}")
    bl = APP.blocklist.path or "in-memory only (set AT_BLOCKLIST_FILE to export)"
    print(f"  blocklist : {bl}  (quarantine on confirmed honeytoken hit, ttl {int(APP.blocklist.ttl)}s)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
