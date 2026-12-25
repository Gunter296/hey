import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap.tokens import TokenMinter


def test_roundtrip():
    m = TokenMinter(secret=b"x" * 32)
    tok = m.mint("git", "ctx")
    body = m.verify(tok)
    assert body is not None
    assert body["k"] == "git"
    assert body["c"] == "ctx"


def test_tampered_token_rejected():
    m = TokenMinter(secret=b"x" * 32)
    tok = m.mint("backup")
    # flip a character in the signature
    bad = tok[:-1] + ("0" if tok[-1] != "0" else "1")
    assert m.verify(bad) is None


def test_foreign_secret_rejected():
    tok = TokenMinter(secret=b"a" * 32).mint("sdk")
    assert TokenMinter(secret=b"b" * 32).verify(tok) is None


def test_garbage_rejected():
    m = TokenMinter()
    for junk in ["", "hello", "at_", "at_x.y", "notatoken"]:
        assert m.verify(junk) is None
