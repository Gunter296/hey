import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap.fingerprint import score_session, score_ip

BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "Chrome/140.0 Safari/537.36")
BROWSER2 = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "Safari/605.1.15")
AGENT = "artex-like-agent/0.3"


def ev(ts, path, kind, note="", ua=BROWSER):
    return {"ts": ts, "path": path, "kind": kind, "note": note, "ua": ua}


def gi(ts, which, ua=AGENT):
    """A fetch of a .git internal (git-dumper behaviour)."""
    return ev(ts, f"/.git/{which}", "decoy", "git", ua=ua)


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


# ---- git-dumper detection (weakness #2: only /.git/config used to score) ----

def test_single_git_internal_scores_git_decoy_not_dump():
    # One probe is weak evidence: git_decoy fires, git_dump does not.
    r = score_session([gi(0.0, "HEAD")], [])
    assert "git_decoy" in r["signals"], r
    assert "git_dump" not in r["signals"], r


def test_all_git_internals_score_git_decoy():
    for w in ["HEAD", "index", "config", "packed-refs", "refs/heads/main",
              "logs/HEAD", "info/refs", "objects/ab/cdef"]:
        r = score_session([gi(0.0, w)], [])
        assert "git_decoy" in r["signals"], w


def test_git_dump_pattern_two_internals_is_high():
    # HEAD + index, NO config, NO beacon, browser-spoofed UA -> must still alert.
    r = score_session([gi(0.0, "HEAD", ua=BROWSER), gi(0.1, "index", ua=BROWSER)], [])
    assert "git_dump" in r["signals"], r
    assert r["score"] >= 55 and r["level"] in ("high", "critical"), r


def test_git_dumper_without_config_or_beacon_alerts():
    # Red-team B2: rebuild from HEAD+index+packed-refs+refs/*+logs/* ,
    # never request /.git/config, never follow the remote -> must reach high.
    evs = [gi(i * 0.1, w) for i, w in enumerate(
        ["HEAD", "index", "packed-refs", "refs/heads/main", "logs/HEAD"])]
    r = score_session(evs, [])
    assert "git_dump" in r["signals"], r
    assert "config" not in "".join(r["flags"].get("git_markers", [])), r
    assert r["level"] in ("high", "critical"), r


def test_objects_only_recovery_trips_git_dump():
    # An objects-heavy recovery that touches only /.git/objects/* still fires.
    evs = [gi(i * 0.1, f"objects/ab/{i:038d}") for i in range(3)]
    r = score_session(evs, [])
    assert "git_dump" in r["signals"], r


def test_benign_browser_never_trips_git():
    events = [ev(0.0, "/", "real"), ev(0.1, "/static/site.css", "asset"),
              ev(1.0, "/pricing", "real")]
    r = score_session(events, [])
    assert "git_decoy" not in r["signals"] and "git_dump" not in r["signals"], r


# ---- IP aggregation (weakness #1: session = sha1(ip|ua), UA rotation splits) --

def test_rotating_ua_recombines_into_git_dump():
    # Two sessions, one IP, each a single git internal under a different browser
    # UA. Per-session: only git_decoy (medium). At the IP level they recombine
    # into the git_dump pattern and alert.
    sa_ev = [gi(0.0, "HEAD", ua=BROWSER)]
    sb_ev = [gi(5.0, "index", ua=BROWSER2)]
    sa, sb = score_session(sa_ev, []), score_session(sb_ev, [])
    assert "git_dump" not in sa["signals"] and sa["level"] == "medium", sa
    r = score_ip([sa, sb], sa_ev + sb_ev, [])
    assert "git_dump" in r["signals"], r
    assert r["level"] in ("high", "critical"), r


def test_shared_ip_humans_stay_none():
    # FP guard: many benign browser sessions behind one NAT IP must NOT be
    # escalated by volume. No deception signal anywhere -> IP = best session.
    sessions, events = [], []
    for i in range(12):
        e = [ev(i * 0.02, "/", "real", ua=f"{BROWSER} n{i}")]
        sessions.append(score_session(e, []))
        events += e
    r = score_ip(sessions, events, [])
    assert r["level"] in ("none", "low"), r
    assert not r["confirmed_hit"], r


def test_confirmed_hit_escalates_whole_ip_but_not_siblings():
    benign_ev = [ev(0.0, "/", "real")]
    hit_ev = [ev(0.0, "/_at/beacon", "beacon", "valid", ua=AGENT)]
    benign = score_session(benign_ev, [])
    hit = score_session(hit_ev, [{"valid": 1, "kind": "git"}])
    r = score_ip([benign, hit], benign_ev + hit_ev, [{"valid": 1, "kind": "git"}])
    assert r["level"] == "critical" and r["confirmed_hit"], r
    # the co-NAT benign session keeps its own verdict
    assert benign["level"] == "none", benign
