"""Alerting / SIEM integration.

Emits structured alerts when a session becomes interesting, in a shape a SIEM
can ingest directly (Elastic Common Schema-ish JSON). Two sinks, either or both:

  * a JSONL file your SIEM tails (AT_ALERT_FILE), and
  * an HTTP webhook (AT_ALERT_WEBHOOK), e.g. a Splunk HEC / generic collector.

De-duplication: a session only re-alerts when its risk level rises, so a noisy
crawler does not flood the channel. A confirmed honeytoken hit always alerts.

The webhook POST is best-effort with a short timeout and never blocks or breaks
request handling. No secrets are added to the payload.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from typing import Optional

_LEVEL_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class AlertSink:
    def __init__(self, jsonl_path: Optional[str] = None,
                 webhook: Optional[str] = None,
                 min_level: str = "high"):
        self.jsonl_path = jsonl_path or None
        self.webhook = webhook or None
        self.min_rank = _LEVEL_RANK.get(min_level, 3)
        self._last_rank: dict[str, int] = {}
        self._lock = threading.Lock()

    def maybe_alert(self, session: dict, detail: dict,
                    beacon_hit: bool = False) -> Optional[dict]:
        """Decide whether this session state warrants an alert; emit if so."""
        sid = session["session_id"]
        level = detail["level"]
        rank = _LEVEL_RANK.get(level, 0)
        with self._lock:
            prev = self._last_rank.get(sid, -1)
            # alert when level rises past threshold, or on any confirmed hit
            trigger = (rank >= self.min_rank and rank > prev) or beacon_hit
            if not trigger:
                return None
            self._last_rank[sid] = max(prev, rank)
        event = self._build(session, detail, beacon_hit)
        self._emit(event)
        return event

    def _build(self, session: dict, detail: dict, beacon_hit: bool) -> dict:
        return {
            "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": {
                "kind": "alert",
                "category": ["intrusion_detection"],
                "type": ["info"],
                "provider": "agenttrap",
                "reason": "confirmed honeytoken hit" if beacon_hit else "risk level raised",
            },
            "source": {"ip": session.get("ip")},
            "user_agent": {"original": session.get("ua")},
            "agenttrap": {
                "session_id": session["session_id"],
                "score": detail["score"],
                "level": detail["level"],
                "signals": detail.get("signals", []),
                "reasons": detail.get("reasons", []),
                "decoy_classes": detail.get("flags", {}).get("decoy_classes", []),
                "velocity_rps": detail.get("flags", {}).get("velocity_rps"),
                "beacon_hit": beacon_hit,
            },
            "message": (f"AgentTrap: session {session['session_id']} -> {detail['level']} "
                        f"(score {detail['score']})"),
        }

    def _emit(self, event: dict) -> None:
        line = json.dumps(event)
        if self.jsonl_path:
            try:
                with open(self.jsonl_path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except Exception:
                pass
        if self.webhook:
            try:
                req = urllib.request.Request(
                    self.webhook, data=line.encode(),
                    headers={"Content-Type": "application/json",
                             "User-Agent": "agenttrap-alert"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=2.0).read(0)
            except Exception:
                pass

    @classmethod
    def from_env(cls) -> "AlertSink":
        return cls(
            jsonl_path=os.environ.get("AT_ALERT_FILE"),
            webhook=os.environ.get("AT_ALERT_WEBHOOK"),
            min_level=os.environ.get("AT_ALERT_MIN_LEVEL", "high"),
        )
