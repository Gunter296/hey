import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agenttrap.alerts import AlertSink
from agenttrap.canary import Canary


def _sess(sid="s1"):
    return {"session_id": sid, "ip": "10.0.0.9", "ua": "artex-like-agent/0.3"}


def _detail(level, score):
    return {"level": level, "score": score, "signals": ["x"], "reasons": ["r"],
            "flags": {"decoy_classes": ["git"], "velocity_rps": 9.0}}


def test_below_threshold_does_not_alert():
    sink = AlertSink(min_level="high")
    assert sink.maybe_alert(_sess(), _detail("low", 15)) is None


def test_rising_level_alerts_once_then_dedups(tmp_path=None):
    with tempfile.TemporaryDirectory() as d:
        fp = os.path.join(d, "alerts.jsonl")
        sink = AlertSink(jsonl_path=fp, min_level="high")
        assert sink.maybe_alert(_sess(), _detail("high", 70)) is not None
        # same level again -> no new alert
        assert sink.maybe_alert(_sess(), _detail("high", 72)) is None
        # escalation -> alert again
        assert sink.maybe_alert(_sess(), _detail("critical", 100)) is not None
        lines = open(fp).read().strip().splitlines()
        assert len(lines) == 2
        ev = json.loads(lines[0])
        assert ev["agenttrap"]["level"] == "high"
        assert ev["event"]["provider"] == "agenttrap"


def test_beacon_hit_always_alerts_even_if_low():
    sink = AlertSink(min_level="critical")
    ev = sink.maybe_alert(_sess("s2"), _detail("low", 10), beacon_hit=True)
    assert ev is not None
    assert ev["agenttrap"]["beacon_hit"] is True


def test_canary_oob_base_used_when_set():
    c = Canary(local_base="http://localhost:1", oob_base="https://x.canary.example")
    assert c.beacon_base == "https://x.canary.example"
    assert c.token_url("git", "at_tok").startswith("https://x.canary.example/_at/beacon")


def test_canary_falls_back_to_local():
    c = Canary(local_base="http://localhost:18800")
    assert c.beacon_base == "http://localhost:18800"
