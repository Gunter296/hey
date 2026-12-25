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
    kind       TEXT,            -- real | decoy | beacon | tarpit | asset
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

    # ---- reads --------------------------------------------------------------
    def events_for(self, session_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM events WHERE session_id=? ORDER BY ts ASC", (session_id,)
            ).fetchall()
        return [dict(r) for r in rows]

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
        return {"events": ev, "sessions": se, "valid_beacons": be, "hostile_sessions": hostile}
