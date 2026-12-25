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

MAX_DEPTH = 12
MAX_DELAY_S = 0.4


def delay_for(depth: int) -> float:
    """Slow, escalating drip — capped so it never ties up a worker for long."""
    return min(0.05 * (depth + 1), MAX_DELAY_S)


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
        f'<a href="{path.rstrip("/")}/config-{h}.bak">config-{h}.bak</a>\n'
        "</pre>"
    )
    return "text/html; charset=utf-8", body
