"""Evidence package reflects captured behaviour for one IP."""
from agenttrap import Store, TokenMinter, build_evidence
from agenttrap.evidence import render_text


def _seed(store, minter):
    ip = "203.0.113.42"
    sid = "sess-a"
    # a git-dumper-ish session from one IP, then a confirmed honeytoken hit
    store.record_event(sid, ip, "agent/1.0", "GET", "/.git/config", "", 200, "decoy", "git")
    store.record_event(sid, ip, "agent/1.0", "GET", "/.git/HEAD", "", 200, "decoy", "git")
    tok = minter.mint("git", "ctx")
    store.record_mint(tok, sid, ip, "git")
    body = minter.verify(tok)
    store.record_beacon(sid, tok, body["k"], True, ip, "agent/1.0",
                        {"served_ip": ip, "cross_ip": False})
    return ip


def test_build_evidence_flags_confirmed_hit():
    store = Store(":memory:")
    minter = TokenMinter()
    ip = _seed(store, minter)
    rpt = build_evidence(store, ip)
    assert rpt["subject_ip"] == ip
    assert rpt["verdict"]["confirmed_hit"] is True
    assert rpt["verdict"]["level"] == "critical"
    assert rpt["confirmed_honeytoken_hits"]
    assert rpt["total_requests"] >= 2


def test_render_text_is_printable():
    store = Store(":memory:")
    minter = TokenMinter()
    ip = _seed(store, minter)
    text = render_text(build_evidence(store, ip))
    assert "Evidence Report" in text
    assert ip in text
    assert "No action was taken against the subject host." in text
