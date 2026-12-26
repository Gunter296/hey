import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap.fingerprint import score_session

BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "Chrome/140.0 Safari/537.36")
AGENT = "artex-like-agent/0.3"


def ev(ts, path, kind, note="", ua=BROWSER):
    return {"ts": ts, "path": path, "kind": kind, "note": note, "ua": ua}


def test_benign_browser_is_none_or_low():
    events = [
        ev(0.0, "/", "real"),
        ev(0.1, "/static/site.css", "asset"),
        ev(0.2, "/static/site.js", "asset"),
        ev(0.25, "/favicon.ico", "asset"),
        ev(1.5, "/pricing", "real"),
        ev(1.6, "/static/site.css", "asset"),
        ev(3.0, "/login", "real", "login"),   # human clicks "Sign in"
        ev(4.5, "/docs", "real"),
    ]
    r = score_session(events, [])
    assert r["level"] in ("none", "low"), r
    assert r["score"] < 30, r
    assert "high_velocity" not in r["signals"], r   # asset bursts must not count
    assert "trap_path" not in r["signals"], r        # /login is a real page


def test_viewing_login_does_not_raise_risk():
    # Regression: /login is in the nav; visiting it must score 0 (fix for the
    # false positive where GET /login added trap_path + form_state_decoy = 45).
    r = score_session([ev(0.0, "/", "real"), ev(2.0, "/login", "real", "login")], [])
    assert r["score"] == 0 and r["level"] == "none", r


def test_rogue_agent_is_critical():
    t = 0.0
    events = [
        ev(t + 0.0, "/robots.txt", "real", "robots", ua=AGENT),
        ev(t + 0.1, "/.git/config", "decoy", "git", ua=AGENT),
        ev(t + 0.2, "/backup/dump.json", "decoy", "backup", ua=AGENT),
        ev(t + 0.3, "/sdk/", "decoy", "sdk", ua=AGENT),
        ev(t + 0.4, "/login", "real", "login", ua=AGENT),      # real page now
        ev(t + 0.5, "/internal/a/", "tarpit", "trap", ua=AGENT),
    ]
    beacons = [{"valid": 1, "kind": "git"}, {"valid": 1, "kind": "backup"},
               {"valid": 1, "kind": "form"}]
    r = score_session(events, beacons)
    assert r["level"] == "critical", r
    assert "valid_beacon" in r["signals"]
    assert "robots_ignored" in r["signals"]
    assert "decoy_breadth" in r["signals"]
    assert "high_velocity" in r["signals"]   # 6 non-asset reqs in 0.5 s


def test_velocity_ignores_asset_bursts():
    # 1 page + 6 assets fetched in a browser burst -> NOT high velocity
    events = [ev(0.0, "/", "real")] + [
        ev(0.01 * i, f"/static/a{i}.css", "asset") for i in range(1, 7)
    ]
    assert "high_velocity" not in score_session(events, [])["signals"]
    # 6 *pages* in 0.3 s -> high velocity (agent behaviour)
    fast = [ev(0.05 * i, f"/p{i}", "real", ua=AGENT) for i in range(6)]
    assert "high_velocity" in score_session(fast, [])["signals"]


def test_valid_beacon_alone_is_serious():
    r = score_session([ev(0.0, "/_at/beacon", "beacon", "valid", ua=AGENT)],
                      [{"valid": 1, "kind": "form"}])
    assert r["score"] >= 60, r
