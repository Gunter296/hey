"""Static regression guard against the stored-XSS bug in the console.

Visitor-controlled fields (User-Agent, request path/method, beacon kind/token)
must never be interpolated into innerHTML unescaped. We can't run the browser in
CI, so we assert on the dashboard source: the esc() helper exists, and the known
unescaped interpolations are gone. A live browser check is in scripts/check_xss.js.
"""
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASH = os.path.join(HERE, "webapp", "static", "dashboard.html")


def _src():
    with open(DASH, encoding="utf-8") as fh:
        return fh.read()


def test_esc_helper_present():
    assert "function esc(" in _src()


def test_no_unescaped_untrusted_interpolation():
    src = _src()
    forbidden = [
        '${(se.ua||"").slice(0,30)}',   # User-Agent (the reported vector)
        "${e.path}",                     # request path
        "${e.method} ${e.path}",         # path in the timeline
        "${e.note}",                     # note
        "${e.kind}",                     # kind
        "${b.kind}",                     # beacon kind
        "${b.token.slice(0,24)}",        # beacon token
    ]
    present = [f for f in forbidden if f in src]
    assert not present, f"unescaped untrusted interpolation(s) still present: {present}"


def test_untrusted_fields_are_escaped():
    src = _src()
    for needed in ["esc((se.ua", "esc(e.path)", "esc(e.method)",
                   "esc(e.note)", "esc(b.kind)", "esc((b.token"]:
        assert needed in src, f"expected escaped interpolation missing: {needed}"
