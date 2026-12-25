"""Out-of-band (OOB) canary support.

By default a honeytoken points back at this host's /_at/beacon, so a hit is only
seen if the agent returns to us. That misses agents that exfiltrate loot to their
own infrastructure and act on it elsewhere.

An OOB canary fixes that: point the token at *external* collector infrastructure
(an HTTP canary endpoint, a dedicated subdomain, a canarytokens.org token, your
own collector). The hit is then recorded off-host, even if the agent never comes
back here.

This module only *builds URLs* and, optionally, mirrors a hit to an external
collector. It still executes nothing a visitor sends.
"""
from __future__ import annotations

import json
import os
import urllib.request


class Canary:
    def __init__(self, local_base: str, oob_base: str | None = None,
                 collector_webhook: str | None = None):
        # Where embedded honeytoken URLs point. If an OOB base is configured we
        # use it so hits land off-host; otherwise we fall back to local.
        self.local_base = local_base.rstrip("/")
        self.oob_base = (oob_base or "").rstrip("/") or None
        self.collector_webhook = collector_webhook or None

    @property
    def beacon_base(self) -> str:
        return self.oob_base or self.local_base

    def token_url(self, kind: str, token: str) -> str:
        """URL to embed in a decoy for this honeytoken."""
        return f"{self.beacon_base}/_at/beacon?k={kind}&t={token}"

    def mirror(self, event: dict) -> None:
        """Best-effort copy of a confirmed hit to an external collector.

        Never raises, never blocks for long. Used when you want this host to
        forward hits to a central canary collector in addition to logging them.
        """
        if not self.collector_webhook:
            return
        try:
            data = json.dumps(event).encode()
            req = urllib.request.Request(
                self.collector_webhook, data=data,
                headers={"Content-Type": "application/json",
                         "User-Agent": "agenttrap-canary"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=2.0).read(0)
        except Exception:
            pass  # a down collector must never affect request handling

    @classmethod
    def from_env(cls, local_base: str) -> "Canary":
        return cls(
            local_base=local_base,
            oob_base=os.environ.get("AT_CANARY_BASE"),
            collector_webhook=os.environ.get("AT_CANARY_WEBHOOK"),
        )
