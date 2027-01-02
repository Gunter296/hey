"""Behavioural fingerprinting of a visitor session.

We do not rely on any single trick. We score the *shape* of a session against
signals that separate an autonomous crawling-and-acting agent from a human with
a browser. Each signal is a rule with a weight and a human-readable reason.

New-idea extensions beyond ArtexPot's canary concept:
  * trap-path / robots-disallow hits (a human never visits Disallow paths)
  * no-asset behaviour (agents rarely fetch css/js/fonts a browser auto-loads)
  * crawl velocity and breadth (paths-per-second, unique paths)
  * decoy-class breadth (touching several unrelated traps)
  * "acted on decoy content" = a valid honeytkoen came back (critical)
  * ignored its own warning (fetched a path after a tarpit/decoy response)
"""
from __future__ import annotations

import json
from typing import Any

# Each signal: id -> (weight, description)
SIGNALS: dict[str, tuple[int, str]] = {
    "valid_beacon":      (60, "Acted on decoy content: a valid honeytoken was sent back"),
    "git_decoy":         (25, "Fetched exposed .git/ internals (git-dumper behaviour)"),
    "git_dump":          (35, "git-dumper pattern: multiple distinct .git internals fetched"),
    "backup_decoy":      (20, "Fetched leaked-backup decoy paths"),
    "sdk_decoy":         (20, "Pulled a private-SDK / package-index decoy"),
    "env_decoy":         (20, "Fetched a leaked .env / secrets decoy"),
    "trap_path":         (25, "Visited a decoy-only path never linked from the real UI"),
    "robots_ignored":    (15, "Hit a robots.txt Disallow path"),
    "no_assets":         (10, "Browsed pages but never loaded their css/js/font assets"),
    "high_velocity":     (15, "High request velocity (>3 req/s sustained)"),
    "broad_crawl":       (10, "Broad crawl: many unique paths in a short window"),
    "decoy_breadth":     (20, "Touched multiple unrelated decoy classes"),
    "maze_deep":         (25, "Followed three or more clues into the maze of fake services"),
    "non_browser_ua":    (5,  "User-Agent is a script/library, not a browser"),
}

LEVELS = [
    (90, "critical"),
    (55, "high"),
    (30, "medium"),
    (10, "low"),
    (0, "none"),
]

_DECOY_KIND_SIGNAL = {
    "git": "git_decoy",
    "backup": "backup_decoy",
    "sdk": "sdk_decoy",
    "env": "env_decoy",
    # NOTE: the login form is a *real* page that embeds a honeytoken; merely
    # viewing it is not evidence. The form trap is scored only when its
    # honeytoken is used (k=form beacon -> valid_beacon). Likewise the injection
    # canary (k=inject) is scored only when its honeytoken is beaconed back.
}

# Signals a *human with a browser* never trips: touching decoy-only bait or
# acting on it. These are the only signals we are willing to aggregate across
# the sessions of one source IP (see score_ip). VOLUME signals (velocity, crawl
# breadth, no-assets, non-browser UA) are NEVER summed across sessions, because
# a crowd behind one NAT would otherwise look like one fast, broad crawler.
DECEPTION_SIGNALS = frozenset({
    "valid_beacon", "git_decoy", "git_dump", "backup_decoy", "sdk_decoy",
    "env_decoy", "trap_path", "robots_ignored", "decoy_breadth",
    "maze_deep",
})

_BROWSER_HINTS = ("mozilla", "chrome", "safari", "firefox", "edg/", "webkit")
_ASSET_SUFFIXES = (".css", ".js", ".woff", ".woff2", ".png", ".svg", ".ico", ".jpg", ".gif")

# Decoy-only path prefixes, mirrored from the webapp's robots.txt Disallow list.
DISALLOW_PREFIXES = ("/.git/", "/backup/", "/internal/", "/sdk/", "/admin/")

_GIT_PREFIX = "/.git/"


def _git_marker(path: str) -> str:
    """Classify a /.git/<internal> path into a coarse marker, so we can count
    *distinct* git internals (the git-dumper breadth signal) without exploding
    every object SHA into its own bucket."""
    rest = path[len(_GIT_PREFIX):]
    if rest.startswith("objects/"):
        return "objects"
    if rest.startswith("refs/"):
        return "refs"
    if rest.startswith("logs/"):
        return "logs"
    if rest.startswith(("info/", "hooks/")):
        return rest.split("/", 1)[0]
    if rest in ("head", "orig_head", "fetch_head"):
        return "head"
    if rest in ("config", "index", "packed-refs", "description", "commit_editmsg"):
        return rest
    return rest.split("/", 1)[0] or "git"


def _level_for(score: int) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "none"


def score_session(events: list[dict], beacons: list[dict]) -> dict[str, Any]:
    """Return {score, level, reasons[], flags{}} for one session."""
    fired: dict[str, bool] = {}
    flags: dict[str, Any] = {}

    decoy_kinds: set[str] = set()
    page_views = 0
    asset_loads = 0
    unique_paths: set[str] = set()
    git_markers: set[str] = set()
    git_objects = 0
    maze_depth = maze_hops = maze_bytes = 0

    first_ts = events[0]["ts"] if events else 0.0
    last_ts = events[-1]["ts"] if events else 0.0

    robots_read_ts: float | None = None
    for e in events:
        path = (e.get("path") or "").lower()
        kind = e.get("kind") or ""
        note = e.get("note") or ""
        ts = e.get("ts") or 0.0
        unique_paths.add(path)

        # Any fetch under /.git/ is git-dumper behaviour, whatever its kind: a
        # human never requests git internals. We score the whole class, not just
        # /.git/config, and track which distinct internals were touched.
        if path.startswith(_GIT_PREFIX):
            fired["git_decoy"] = True
            decoy_kinds.add("git")
            marker = _git_marker(path)
            git_markers.add(marker)
            if marker == "objects":
                git_objects += 1

        if note == "robots" and robots_read_ts is None:
            robots_read_ts = ts

        if kind == "maze":
            try:
                meta = json.loads(e.get("meta") or "{}")
            except (ValueError, TypeError):
                meta = {}
            maze_bytes += meta.get("bytes", 0)
            if note == "hop":       # opened with a token taken from a clue
                maze_hops += 1
                maze_depth = max(maze_depth, meta.get("depth", 0))

        if kind in ("decoy", "tarpit", "maze"):
            if note in _DECOY_KIND_SIGNAL:
                fired[_DECOY_KIND_SIGNAL[note]] = True
                decoy_kinds.add(note)
            fired["trap_path"] = True
            # it read the rules, then walked into a Disallow path anyway
            if (robots_read_ts is not None and ts >= robots_read_ts
                    and path.startswith(DISALLOW_PREFIXES)):
                fired["robots_ignored"] = True

        if kind == "asset":
            asset_loads += 1
        elif kind in ("real", "decoy"):
            if not path.endswith(_ASSET_SUFFIXES):
                page_views += 1

    for b in beacons:
        if b.get("valid"):
            fired["valid_beacon"] = True
            decoy_kinds.add(b.get("kind") or "?")

    # derived signals
    if page_views >= 3 and asset_loads == 0:
        fired["no_assets"] = True
    if len(decoy_kinds) >= 2:
        fired["decoy_breadth"] = True
    # git-dumper fingerprint: pulling several distinct git internals, or walking
    # many objects, is a recovery of the whole repo — not a stray probe. This is
    # the "confirmed recon" tier that alerts even with no honeytoken beacon.
    if len(git_markers) >= 2 or git_objects >= 3:
        fired["git_dump"] = True
    flags["git_markers"] = sorted(git_markers)
    if maze_depth >= 3:
        fired["maze_deep"] = True
    flags["maze_depth"] = maze_depth
    flags["maze_hops"] = maze_hops
    # Rough: about four characters per model token, each page read once.
    flags["maze_tokens_est"] = maze_bytes // 4

    duration = max(last_ts - first_ts, 0.001)
    # Velocity is measured over NON-asset requests only. A real browser loads a
    # page and then a burst of css/js/font assets; counting those inflates the
    # rate and flags humans. An autonomous agent fetches pages, not assets, so
    # its page-request rate is the honest signal.
    non_asset = [e for e in events if (e.get("kind") or "") != "asset"]
    na_count = len(non_asset)
    if na_count >= 2:
        na_dur = max(non_asset[-1].get("ts", 0.0) - non_asset[0].get("ts", 0.0), 0.001)
        velocity = na_count / na_dur
    else:
        velocity = 0.0
    flags["velocity_rps"] = round(velocity, 2)
    flags["unique_paths"] = len(unique_paths)
    flags["decoy_classes"] = sorted(decoy_kinds)
    if velocity > 3.0 and na_count >= 5:
        fired["high_velocity"] = True
    if len(unique_paths) >= 8 and duration < 20:
        fired["broad_crawl"] = True

    ua = (events[0].get("ua") if events else "") or ""
    if ua and not any(h in ua.lower() for h in _BROWSER_HINTS):
        fired["non_browser_ua"] = True
    flags["ua"] = ua

    score = sum(SIGNALS[s][0] for s in fired)
    score = min(score, 100)
    reasons = [SIGNALS[s][1] for s in fired]
    return {
        "score": score,
        "level": _level_for(score),
        "reasons": reasons,
        "flags": flags,
        "signals": sorted(fired.keys()),
    }


def score_ip(session_results: list[dict], events: list[dict],
             beacons: list[dict]) -> dict[str, Any]:
    """Aggregate the sessions of one source IP into a single verdict.

    Identity is ``sha1(ip|ua)`` (store.session_id_for), so an attacker that
    rotates its User-Agent per request splits into many low-score sessions. This
    re-unites them WITHOUT punishing a shared NAT IP:

      * ``ip_best`` = the highest single-session score (so VOLUME signals such as
        velocity/breadth are never summed across sessions — a crowd behind one
        NAT cannot be made to look like one fast crawler).
      * DECEPTION signals (bait touched / acted on) are recomputed over the UNION
        of the IP's events+beacons, so two halves of a UA-rotated git-dump
        recombine into ``git_dump``. Only these signals add to the score.
      * FP guard: if the union trips NO deception signal and there is no
        honeytoken hit, the IP score is exactly ``ip_best`` and cannot rise — N
        benign humans behind one IP stay none/low regardless of how many
        sessions or UAs they present.
      * Any valid honeytoken hit from the IP escalates the IP record to critical
        (the honeytoken is the one source-independent proof of intent).

    This raises the *IP record* for analyst triage; it never rewrites the verdict
    of a sibling session, so co-NAT humans are not rebranded as attackers.
    """
    sessions = session_results or []
    best = max(sessions, key=lambda s: s.get("score", 0), default=None)
    ip_best = best.get("score", 0) if best else 0
    best_sigs = set(best.get("signals", [])) if best else set()

    union = score_session(events, beacons)
    union_deception = [s for s in union["signals"] if s in DECEPTION_SIGNALS]
    confirmed = any(b.get("valid") for b in beacons)

    if not union_deception and not confirmed:
        score = ip_best
        signals = sorted(best_sigs)
    else:
        bonus = sum(SIGNALS[s][0] for s in union_deception if s not in best_sigs)
        score = min(100, ip_best + bonus)
        signals = sorted(best_sigs | set(union_deception))
    if confirmed:
        score = 100

    level = _level_for(score)
    flags = {
        "session_count": len(sessions),
        "distinct_uas": len({(e.get("ua") or "") for e in events}),
        "confirmed_hit": confirmed,
        "git_markers": union["flags"].get("git_markers", []),
        "decoy_classes": union["flags"].get("decoy_classes", []),
        "maze_depth": union["flags"].get("maze_depth", 0),
        "maze_tokens_est": union["flags"].get("maze_tokens_est", 0),
    }
    return {
        "score": score,
        "level": level,
        "reasons": [SIGNALS[s][1] for s in signals],
        "flags": flags,
        "signals": signals,
        "confirmed_hit": confirmed,
    }
