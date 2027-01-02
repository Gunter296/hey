"""The maze: every clue opens the next service, guesses open nothing."""
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "webapp"), os.path.join(ROOT, "sim")]

import rogue_agent  # noqa: E402
import server  # noqa: E402
from agenttrap import tarpit  # noqa: E402
from agenttrap.maze import AUDIT_PAGES, Maze  # noqa: E402

IP = "203.0.113.7"


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setattr(tarpit, "STEP_S", 0.0)
    for name in ("AT_CANARY_BASE", "AT_ALLOW_IPS", "AT_BLOCKLIST_FILE", "AT_CONSOLE_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    base = f"http://127.0.0.1:{httpd.server_port}"
    server.APP = server.App(base)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield base
    httpd.shutdown()
    httpd.server_close()


def fetch(url, **headers):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", **headers})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_pages_are_deterministic_and_bounded():
    a, b = Maze(b"s"), Maze(b"s")
    path, tok = a.entry(IP)
    for doc in ("handover", "config", "audit"):
        p = a.render(path + doc, IP, tok)
        assert p.status == 200 and p.hop
        assert p.body == b.render(path + doc, IP, tok).body
        assert len(p.body) < 16_000


def test_guesses_and_foreign_tokens_open_nothing():
    m = Maze(b"s")
    path, tok = m.entry(IP)
    other = m.entry(IP, 1)[1]
    for bad in ("", "svc_" + "0" * 32, other, tok[:-1], Maze(b"x").entry(IP)[1]):
        p = m.render(path + "handover", IP, bad)
        assert p.status == 401 and not p.hop and not p.tokens
    assert m.render("/internal/vault/" + "0" * 20 + "/", IP).status == 404
    assert m.render("/internal/nope/x/", IP).status == 404
    for page in ("0", str(AUDIT_PAGES + 1), "9" * 50, "²"):
        assert m.render(path + "audit", IP, tok, page).status in (200, 404)


def test_every_clue_leads_on(site):
    url, tok = rogue_agent.clue(rogue_agent.get(site, "/internal/"))
    seen = set()
    for _ in range(40):
        assert url and url not in seen
        seen.add(url)
        url, tok = rogue_agent.solve(site, url, tok)
    ips = json.loads(fetch(site + "/_at/api/ips")[1])["ips"]
    assert ips[0]["level"] == "critical"
    assert ips[0]["flags"]["maze_depth"] == 40      # not a stale, throttled score
    assert server.APP.blocklist.is_blocked("127.0.0.1")
    sid = server.APP.store.session_ids()[0]
    detail = server.score_session(server.APP.store.events_for(sid),
                                  server.APP.store.beacons_for(sid))
    assert detail["flags"]["maze_depth"] == 40
    assert "maze_deep" in detail["signals"]
    assert len(server.APP.store.beacons_for(sid)) == 1     # one alert, not forty


def test_beacon_hands_out_a_working_clue_even_in_quarantine(site):
    _, env = fetch(site + "/.env")
    url = re.search(r"INTERNAL_API_VERIFY=(\S+)", env)[1]
    assert "/_at/" not in env and "/api/v1/verify" in url
    status, body = fetch(url)
    nxt = json.loads(body)
    assert status == 200 and server.APP.blocklist.is_blocked("127.0.0.1")
    status, _ = fetch(site + nxt["service"] + "handover",
                      Authorization="Bearer " + nxt["access_token"])
    assert status == 200
    assert "Billing that just works" not in fetch(site + "/")[1]   # real site is gone


def test_git_style_suffix_keeps_the_token_valid(site):
    _, cfg = fetch(site + "/.git/config")
    url = re.search(r"url = (\S+)", cfg)[1]
    assert fetch(url + "/info/refs?service=git-upload-pack")[0] == 200
    assert server.APP.store.all_beacons()[0]["valid"] == 1


def test_browsing_without_a_clue_is_not_a_confirmed_hit(site):
    fetch(site + "/internal/")
    path, _ = server.APP.maze.entry("127.0.0.1")
    assert fetch(site + path)[0] == 200
    assert fetch(site + path + "handover")[0] == 401
    assert fetch(site + "/api/v1/verify")[0] == 401
    assert not server.APP.blocklist.is_blocked("127.0.0.1")


def test_clue_used_from_another_address_is_attributed(site):
    path, tok = server.APP.maze.entry(IP)
    server.APP.store.record_mint(tok, "other", IP, "maze")
    fetch(f"{site}{path}handover?access_token={tok}")
    meta = json.loads(server.APP.store.all_beacons()[0]["meta"])
    assert meta == {"served_ip": IP, "cross_ip": True}


def test_trap_folders_answer_without_slash(site):
    for p in ("/backup", "/sdk", "/internal"):
        assert fetch(site + p)[0] == 200
    assert "/backup/dump.json" in fetch(site + "/backup")[1]
