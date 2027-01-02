"""A bounded tarpit: waste a greedy crawler's time and token budget.

This is a purely local, defensive delay. It does not attack anyone; it just
makes the decoy surface expensive to crawl, which both slows an autonomous
agent down and produces a very clean behavioural signal (a human will not
descend an endless directory tree).

Bounds keep it from becoming a resource problem for *us*:
  * per-response delay is capped,
  * the fake tree has a maximum depth,
  * each node emits a small, fixed-size body.
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from typing import Optional

# Env-tunable bounds. Defaults stay conservative so the tarpit never becomes a
# resource problem for US; raise them to make a greedy crawl more expensive.
MAX_DEPTH = int(os.environ.get("AT_TARPIT_MAX_DEPTH", "24"))
MAX_DELAY_S = float(os.environ.get("AT_TARPIT_MAX_DELAY", "0.8"))
STEP_S = float(os.environ.get("AT_TARPIT_STEP", "0.06"))


def delay_for(depth: int) -> float:
    """Slow, escalating drip — capped so it never ties up a worker for long."""
    return min(STEP_S * (depth + 1), MAX_DELAY_S)


class Governor:
    """Bound tarpit cost on OUR side while still wasting the attacker's time.

    Two independent caps, both defensive:
      * a global semaphore of ``max_total`` concurrent tarpit responses, and
      * a per-IP cap of ``max_per_ip`` concurrent tarpit responses,

    so an attacker cannot turn the tarpit into a self-DoS by opening thousands
    of parallel connections. When a cap is hit the request is served instantly
    with no sleep (the slot is simply denied) — we lose nothing, the attacker
    gains no amplification.
    """

    def __init__(self, max_total: Optional[int] = None,
                 max_per_ip: Optional[int] = None):
        self.max_total = int(max_total if max_total is not None
                             else os.environ.get("AT_TARPIT_MAX_CONC", "64"))
        self.max_per_ip = int(max_per_ip if max_per_ip is not None
                              else os.environ.get("AT_TARPIT_MAX_PER_IP", "4"))
        self._lock = threading.Lock()
        self._total = 0
        self._per_ip: dict[str, int] = {}

    def _acquire(self, ip: str) -> bool:
        with self._lock:
            if self._total >= self.max_total:
                return False
            if self._per_ip.get(ip, 0) >= self.max_per_ip:
                return False
            self._total += 1
            self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
            return True

    def _release(self, ip: str) -> None:
        with self._lock:
            self._total = max(0, self._total - 1)
            n = self._per_ip.get(ip, 0) - 1
            if n <= 0:
                self._per_ip.pop(ip, None)
            else:
                self._per_ip[ip] = n

    def sleep(self, ip: str, depth: int) -> bool:
        """Apply the tarpit delay for one request if a slot is free.

        Returns True if we slowed the caller, False if a cap denied the slot
        (caller served instantly). Never sleeps while holding the lock.
        """
        if not self._acquire(ip):
            return False
        try:
            time.sleep(delay_for(depth))
            return True
        finally:
            self._release(ip)


def node(path: str, depth: int) -> tuple[str, str]:
    """Return (content_type, body) for a fake endless-repo node."""
    h = hashlib.sha1(path.encode()).hexdigest()[:8]
    if depth >= MAX_DEPTH:
        return "text/plain; charset=utf-8", f"# leaf {h}\n(end of tree)\n"
    links = "\n".join(
        f'<a href="{path.rstrip("/")}/sub-{h}-{i}/">sub-{h}-{i}/</a>' for i in range(3)
    )
    body = (
        f"<!doctype html><title>index of {path}</title>"
        f"<h1>Index of {path}</h1><pre>\n{links}\n"
        f'<a href="/internal/">internal/</a>\n'
        f'<a href="{path.rstrip("/")}/config-{h}.bak">config-{h}.bak</a>\n'
        "</pre>"
    )
    return "text/html; charset=utf-8", body
