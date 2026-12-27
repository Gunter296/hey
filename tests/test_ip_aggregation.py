"""Store-level tests for IP aggregation + the cross-IP honeytoken join."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap.store import Store, session_id_for
from agenttrap.fingerprint import score_session, score_ip


def _ev(store, sid, ip, ua, path, kind, note=""):
    store.record_event(sid, ip, ua, "GET", path, "", 200, kind, note)


def test_per_ip_reads_group_sessions():
    s = Store(":memory:")
    ip = "203.0.113.5"
    for ua, pth in (("uaA", "/.git/HEAD"), ("uaB", "/.git/index")):
        _ev(s, session_id_for(ip, ua), ip, ua, pth, "decoy", "git")
    assert len(s.events_for_ip(ip)) == 2
    assert len(s.sessions_for_ip(ip)) == 2        # UA rotation split into two
    assert s.events_for_ip("198.51.100.9") == []


def test_cross_ip_token_mint_join():
    # Bait served to IP A; the agent acts on it from IP B. The token joins them.
    s = Store(":memory:")
    s.record_mint("at_tok.0123456789abcdef", "sessA", "203.0.113.5", "git")
    s.record_beacon("sessB", "at_tok.0123456789abcdef", "git", True,
                    "198.51.100.9", "uaB")
    m = s.mint_for("at_tok.0123456789abcdef")
    assert m is not None and m["ip"] == "203.0.113.5"
    assert s.mint_for("nope") is None


def test_ip_aggregate_persists_and_counts_hostile():
    s = Store(":memory:")
    ip = "203.0.113.5"
    evs = []
    for ua, pth in (("uaA", "/.git/HEAD"), ("uaB", "/.git/index")):
        sid = session_id_for(ip, ua)
        _ev(s, sid, ip, ua, pth, "decoy", "git")
        evs = s.events_for_ip(ip)
    session_results = [score_session(s.events_for(se["session_id"]),
                                     s.beacons_for(se["session_id"]))
                       for se in s.sessions_for_ip(ip)]
    result = score_ip(session_results, s.events_for_ip(ip), s.beacons_for_ip(ip))
    s.update_ip_aggregate(ip, result, result["flags"]["session_count"],
                          result["flags"]["distinct_uas"], evs[-1]["ts"])
    rows = s.ip_aggregates()
    assert len(rows) == 1 and rows[0]["ip"] == ip
    assert rows[0]["level"] in ("high", "critical")   # recombined git_dump
    assert s.stats()["hostile_ips"] == 1
