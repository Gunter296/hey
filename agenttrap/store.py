"""SQLite-backed, capture-only event store.

We record what visitors *do*. We never deserialize, import, compile or execute
anything a visitor sends. Visitor-supplied strings are stored as opaque text.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from typing import Any, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    session_id TEXT NOT NULL,
    ip         TEXT,
    ua         TEXT,
    method     TEXT,
    path       TEXT,
    query      TEXT,
    status     INTEGER,
    kind       TEXT,            -- real | decoy | beacon | tarpit | asset | maze
    note       TEXT,
    meta       TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS beacons (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    session_id TEXT,
    token      TEXT,
    kind       TEXT,            -- which decoy class minted the token (git|backup|sdk|form|doc)
    valid      INTEGER,         -- HMAC verified
    ip         TEXT,
    ua         TEXT,
    meta       TEXT
);

CREATE INDEX IF NOT EXISTS ix_beacons_session ON beacons(session_id);
CREATE INDEX IF NOT EXISTS ix_events_ip ON events(ip);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    first_ts   REAL,
    last_ts    REAL,
    ip         TEXT,
    ua         TEXT,
    req_count  INTEGER DEFAULT 0,
    risk_score INTEGER DEFAULT 0,
    risk_level TEXT DEFAULT 'none',
    reasons    TEXT DEFAULT '[]',
    flags      TEXT DEFAULT '{}'
);

-- One row per source IP: the aggregate verdict across all of that IP's
-- (possibly UA-rotated) sessions. See fingerprint.score_ip.
CREATE TABLE IF NOT EXISTS ip_aggregates (
    ip            TEXT PRIMARY KEY,
    first_ts      REAL,
    last_ts       REAL,
    score         INTEGER DEFAULT 0,
    level         TEXT DEFAULT 'none',
    session_count INTEGER DEFAULT 0,
    distinct_uas  INTEGER DEFAULT 0,
    confirmed_hit INTEGER DEFAULT 0,
    reasons       TEXT DEFAULT '[]',
    flags         TEXT DEFAULT '{}'
);

-- Honeytoken mint ledger: which session/IP was SERVED each token. Lets us join
-- a beacon back to where the bait was handed out, even when the agent acts on
-- it from a different IP (cross-IP attribution). Capture-only: it only records
-- what we served and to whom.
CREATE TABLE IF NOT EXISTS mints (
    token      TEXT PRIMARY KEY,
    ts         REAL,
    session_id TEXT,
    ip         TEXT,
    kind       TEXT
);
"""


def session_id_for(ip: str, ua: str, cookie: Optional[str] = None) -> str:
    if cookie:
        return cookie[:32]
    raw = f"{ip}|{ua}".encode("utf-8", "replace")
    return hashlib.sha1(raw).hexdigest()[:12]


class Store:
    def __init__(self, path: str = ":memory:"):
        # check_same_thread=False + a lock: the stdlib HTTP server is threaded.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    # ---- writes -------------------------------------------------------------
    def record_event(
        self,
        session_id: str,
        ip: str,
        ua: str,
        method: str,
        path: str,
        query: str,
        status: int,
        kind: str,
        note: str = "",
        meta: Optional[dict] = None,
    ) -> None:
        now = time.time()
        with self._lock:
            self._db.execute(
                "INSERT INTO events(ts,session_id,ip,ua,method,path,query,status,kind,note,meta)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (now, session_id, ip, ua, method, path, query, status, kind, note,
                 json.dumps(meta or {})),
            )
            row = self._db.execute(
                "SELECT first_ts, req_count FROM sessions WHERE session_id=?",
                (session_id,),
            ).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO sessions(session_id,first_ts,last_ts,ip,ua,req_count)"
                    " VALUES(?,?,?,?,?,1)",
                    (session_id, now, now, ip, ua),
                )
            else:
                self._db.execute(
                    "UPDATE sessions SET last_ts=?, req_count=req_count+1, ip=?, ua=? WHERE session_id=?",
                    (now, ip, ua, session_id),
                )
            self._db.commit()

    def record_beacon(
        self,
        session_id: str,
        token: str,
        kind: str,
        valid: bool,
        ip: str,
        ua: str,
        meta: Optional[dict] = None,
    ) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO beacons(ts,session_id,token,kind,valid,ip,ua,meta)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (time.time(), session_id, token, kind, 1 if valid else 0, ip, ua,
                 json.dumps(meta or {})),
            )
            self._db.commit()

    def update_session_risk(self, session_id: str, score: int, level: str,
                            reasons: list, flags: dict) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE sessions SET risk_score=?, risk_level=?, reasons=?, flags=? WHERE session_id=?",
                (score, level, json.dumps(reasons), json.dumps(flags), session_id),
            )
            self._db.commit()

    def record_mint(self, token: str, session_id: str, ip: str, kind: str) -> None:
        """Record that `token` was served to (session_id, ip). Idempotent."""
        if not token:
            return
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO mints(token,ts,session_id,ip,kind) VALUES(?,?,?,?,?)",
                (token, time.time(), session_id, ip, kind),
            )
            self._db.commit()

    def update_ip_aggregate(self, ip: str, result: dict,
                            session_count: int, distinct_uas: int,
                            last_ts: float) -> None:
        with self._lock:
            row = self._db.execute(
                "SELECT first_ts FROM ip_aggregates WHERE ip=?", (ip,)
            ).fetchone()
            first_ts = row["first_ts"] if row else last_ts
            self._db.execute(
                "INSERT INTO ip_aggregates"
                "(ip,first_ts,last_ts,score,level,session_count,distinct_uas,"
                " confirmed_hit,reasons,flags) VALUES(?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(ip) DO UPDATE SET last_ts=excluded.last_ts,"
                " score=excluded.score, level=excluded.level,"
                " session_count=excluded.session_count,"
                " distinct_uas=excluded.distinct_uas,"
                " confirmed_hit=excluded.confirmed_hit,"
                " reasons=excluded.reasons, flags=excluded.flags",
                (ip, first_ts, last_ts, result["score"], result["level"],
                 session_count, distinct_uas,
                 1 if result.get("confirmed_hit") else 0,
                 json.dumps(result.get("reasons", [])),
                 json.dumps(result.get("flags", {}))),
            )
            self._db.commit()

    # ---- reads --------------------------------------------------------------
    def events_for(self, session_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM events WHERE session_id=? ORDER BY ts ASC", (session_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def has_valid_beacon(self, session_id: str) -> bool:
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM beacons WHERE session_id=? AND valid=1 LIMIT 1",
                (session_id,)).fetchone() is not None

    def beacons_for(self, session_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM beacons WHERE session_id=? ORDER BY ts ASC", (session_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def session_ids(self) -> list[str]:
        with self._lock:
            rows = self._db.execute("SELECT session_id FROM sessions").fetchall()
        return [r["session_id"] for r in rows]

    def events_for_ip(self, ip: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM events WHERE ip=? ORDER BY ts ASC", (ip,)
            ).fetchall()
        return [dict(r) for r in rows]

    def beacons_for_ip(self, ip: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM beacons WHERE ip=? ORDER BY ts ASC", (ip,)
            ).fetchall()
        return [dict(r) for r in rows]

    def sessions_for_ip(self, ip: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM sessions WHERE ip=? ORDER BY risk_score DESC", (ip,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["reasons"] = json.loads(d.get("reasons") or "[]")
            d["flags"] = json.loads(d.get("flags") or "{}")
            out.append(d)
        return out

    def mint_for(self, token: str) -> Optional[dict]:
        """Where a honeytoken was served (session_id, ip, kind), or None."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM mints WHERE token=?", (token,)
            ).fetchone()
        return dict(row) if row else None

    def ip_aggregates(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM ip_aggregates ORDER BY score DESC, last_ts DESC"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["reasons"] = json.loads(d.get("reasons") or "[]")
            d["flags"] = json.loads(d.get("flags") or "{}")
            out.append(d)
        return out

    def sessions(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM sessions ORDER BY risk_score DESC, last_ts DESC"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["reasons"] = json.loads(d.get("reasons") or "[]")
            d["flags"] = json.loads(d.get("flags") or "{}")
            out.append(d)
        return out

    def recent_events(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def all_beacons(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM beacons ORDER BY ts DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            ev = self._db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
            se = self._db.execute("SELECT COUNT(*) c FROM sessions").fetchone()["c"]
            be = self._db.execute("SELECT COUNT(*) c FROM beacons WHERE valid=1").fetchone()["c"]
            hostile = self._db.execute(
                "SELECT COUNT(*) c FROM sessions WHERE risk_level IN ('high','critical')"
            ).fetchone()["c"]
            hostile_ips = self._db.execute(
                "SELECT COUNT(*) c FROM ip_aggregates WHERE level IN ('high','critical')"
            ).fetchone()["c"]
        return {"events": ev, "sessions": se, "valid_beacons": be,
                "hostile_sessions": hostile, "hostile_ips": hostile_ips}
