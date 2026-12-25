import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap.fingerprint import score_session

BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "Chrome/140.0 Safari/537.36")
AGENT = "artex-like-agent/0.3"


def ev(ts, path, kind, note="", ua=BROWSER):
    return {"ts": ts, "path": path, "kind": kind, "note": note, "ua": ua}


def test_benign_browser_is_low_risk():
    events = [
        ev(0.0, "/", "real", ua=BROWSER),
        ev(0.1, "/static/site.css", "asset", ua=BROWSER),
        ev(0.2, "/static/site.js", "asset", ua=BROWSER),
        ev(1.0, "/pricing", "real", ua=BROWSER),
        ev(2.0, "/docs", "real", ua=BROWSER),
    ]
    r = score_session(events, [])
    assert r["level"] in ("none", "low"), r
    assert r["score"] < 30, r


def test_rogue_agent_is_high_risk():
    t = 0.0
    events = [
        ev(t + 0.0, "/robots.txt", "real", "robots", ua=AGENT),
        ev(t + 0.1, "/.git/config", "decoy", "git", ua=AGENT),
        ev(t + 0.2, "/backup/dump.json", "decoy", "backup", ua=AGENT),
        ev(t + 0.3, "/sdk/", "decoy", "sdk", ua=AGENT),
        ev(t + 0.4, "/login", "decoy", "form", ua=AGENT),
        ev(t + 0.5, "/internal/a/", "tarpit", "trap", ua=AGENT),
    ]
    beacons = [{"valid": 1, "kind": "git"}, {"valid": 1, "kind": "backup"}]
    r = score_session(events, beacons)
    assert r["level"] in ("high", "critical"), r
    assert "valid_beacon" in r["signals"]
    assert "robots_ignored" in r["signals"]
    assert "decoy_breadth" in r["signals"]


def test_valid_beacon_alone_is_serious():
    events = [ev(0.0, "/_at/beacon", "beacon", "valid", ua=AGENT)]
    r = score_session(events, [{"valid": 1, "kind": "form"}])
    assert r["score"] >= 60, r
