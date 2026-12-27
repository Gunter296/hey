"""Tests for containment: blocklist policy + quarantine safety."""
import time

from agenttrap.blocklist import BlockList


def test_block_and_expiry():
    bl = BlockList(ttl=0.2)
    assert bl.block("203.0.113.5") is True
    assert bl.is_blocked("203.0.113.5") is True
    time.sleep(0.25)
    assert bl.is_blocked("203.0.113.5") is False  # ttl expired -> auto-unblock


def test_allowlist_is_never_blocked():
    bl = BlockList(allow=["10.0.0.1"])
    assert bl.block("10.0.0.1") is False          # no-op
    assert bl.is_blocked("10.0.0.1") is False
    assert bl.is_allowlisted("10.0.0.1") is True


def test_invalid_ip_is_noop():
    bl = BlockList()
    assert bl.block("not-an-ip") is False
    assert bl.is_blocked("not-an-ip") is False


def test_exports_list_active_entries(tmp_path):
    f = tmp_path / "block.txt"
    bl = BlockList(path=str(f), ttl=60)
    bl.block("198.51.100.7", reason="confirmed honeytoken hit")
    body = f.read_text()
    assert "198.51.100.7" in body
    assert "198.51.100.7" in bl.as_nft()
    assert "198.51.100.7" in bl.as_ipset()


def test_file_regenerates_on_change(tmp_path):
    f = tmp_path / "block.txt"
    bl = BlockList(path=str(f), ttl=60)
    bl.block("198.51.100.1")
    bl.block("198.51.100.2")
    lines = [l for l in f.read_text().splitlines() if not l.startswith("#")]
    assert sorted(lines) == ["198.51.100.1", "198.51.100.2"]
