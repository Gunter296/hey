"""Honeytokens (a.k.a. canary tokens).

A honeytoken is a signed string we embed inside inert decoy content. A human
browsing the real site never sees or uses it. An autonomous agent that crawls
the decoy, decodes it, and *acts on what it finds* will send the token back to
us — and that call is the detection.

The token is HMAC-signed so we can tell our own tokens from noise, and so the
token itself carries which decoy minted it. There is nothing executable here.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time


class TokenMinter:
    def __init__(self, secret: bytes | None = None):
        # AT_SECRET keeps tokens and the maze valid across restarts.
        env = os.environ.get("AT_SECRET", "").encode()
        self.secret = secret or env or os.urandom(32)
        # How decoys spell a honeytoken URL, up to the kind. The webapp swaps in
        # an ordinary-looking API path when it receives the beacons itself.
        self.beacon_prefix = "/_at/beacon?k="

    def mint(self, kind: str, context: str = "") -> str:
        """Return an opaque token string encoding {kind, context, ts} + HMAC."""
        body = {"k": kind, "c": context, "t": int(time.time()), "n": os.urandom(4).hex()}
        raw = json.dumps(body, separators=(",", ":")).encode()
        payload = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        sig = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()[:16]
        return f"at_{payload}.{sig}"

    def verify(self, token: str) -> dict | None:
        """Return the decoded body if the token is one of ours, else None."""
        if not token or not token.startswith("at_") or "." not in token:
            return None
        try:
            payload, sig = token[3:].split(".", 1)
            expect = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()[:16]
            if not hmac.compare_digest(sig, expect):
                return None
            pad = "=" * (-len(payload) % 4)
            raw = base64.urlsafe_b64decode(payload + pad)
            return json.loads(raw)  # plain JSON, never pickle/eval
        except Exception:
            return None
