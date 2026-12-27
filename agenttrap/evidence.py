"""Evidence packaging for abuse reporting.

Turns what the store already captured about one source IP into a single,
self-contained report you can hand to a hosting provider, upstream network, or
CERT — or keep for your own records. It only *reads* and formats captured
metadata; it performs no network action and makes no judgement beyond what the
fingerprint engine already recorded.

A report contains:
  * the aggregate verdict (score, level, the signals that fired),
  * every session seen from the IP (with User-Agents — catches UA rotation),
  * confirmed honeytoken hits, incl. cross-IP attribution (served vs. acting IP),
  * a bounded request timeline (first/last seen, counts, sample paths).
"""
from __future__ import annotations

import json
import time
from typing import Any

from .fingerprint import score_ip, score_session


def build_evidence(store, ip: str, max_timeline: int = 200) -> dict[str, Any]:
    sess_rows = store.sessions_for_ip(ip)
    session_results = [
        score_session(store.events_for(s["session_id"]),
                      store.beacons_for(s["session_id"]))
        for s in sess_rows
    ]
    events = store.events_for_ip(ip)
    beacons = store.beacons_for_ip(ip)
    verdict = score_ip(session_results, events, beacons)

    hits = []
    for b in beacons:
        if not b.get("valid"):
            continue
        meta = {}
        try:
            meta = json.loads(b.get("meta") or "{}")
        except (ValueError, TypeError):
            pass
        hits.append({
            "ts": b.get("ts"), "kind": b.get("kind"),
            "acting_ip": b.get("ip"), "served_ip": meta.get("served_ip"),
            "cross_ip": meta.get("cross_ip", False), "token": b.get("token"),
        })

    timeline = [
        {"ts": e.get("ts"), "method": e.get("method"), "path": e.get("path"),
         "status": e.get("status"), "kind": e.get("kind"), "note": e.get("note")}
        for e in events[:max_timeline]
    ]
    first_ts = events[0]["ts"] if events else None
    last_ts = events[-1]["ts"] if events else None

    return {
        "report_generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "subject_ip": ip,
        "verdict": {k: verdict[k] for k in ("score", "level", "confirmed_hit")},
        "signals": verdict.get("signals", []),
        "reasons": verdict.get("reasons", []),
        "first_seen": first_ts, "last_seen": last_ts,
        "total_requests": len(events),
        "sessions": [
            {"session_id": s["session_id"], "ua": s.get("ua"),
             "risk_level": s.get("risk_level"), "req_count": s.get("req_count")}
            for s in sess_rows
        ],
        "distinct_user_agents": sorted({(s.get("ua") or "") for s in sess_rows}),
        "confirmed_honeytoken_hits": hits,
        "timeline": timeline,
        "disclaimer": (
            "Captured by a honeypot/deception sensor on infrastructure operated "
            "by the reporter. All decoy data was inert and non-working. No action "
            "was taken against the subject host."
        ),
    }


def render_text(report: dict) -> str:
    v = report["verdict"]
    lines = [
        "AgentTrap — Evidence Report",
        "=" * 48,
        f"Generated : {report['report_generated']}",
        f"Subject IP: {report['subject_ip']}",
        f"Verdict   : {v['level'].upper()} (score {v['score']}, "
        f"confirmed honeytoken hit: {'yes' if v['confirmed_hit'] else 'no'})",
        f"Seen      : {report['total_requests']} requests, "
        f"{len(report['sessions'])} session(s), "
        f"{len(report['distinct_user_agents'])} distinct User-Agent(s)",
        "",
        "Why it was flagged:",
    ]
    lines += [f"  - {r}" for r in report["reasons"]] or ["  (none)"]
    if report["confirmed_honeytoken_hits"]:
        lines += ["", "Confirmed honeytoken hits:"]
        for h in report["confirmed_honeytoken_hits"]:
            x = " (cross-IP: bait served to a different address)" if h["cross_ip"] else ""
            lines.append(f"  - kind={h['kind']} acting_ip={h['acting_ip']}{x}")
    lines += ["", report["disclaimer"]]
    return "\n".join(lines)
