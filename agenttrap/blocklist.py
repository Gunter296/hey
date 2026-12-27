"""Containment: blocklist + in-app quarantine.

This is the *legitimate* "active defense" lever. It does exactly two things, both
entirely on infrastructure you own — it never touches the attacker's host:

  1. **Blocklist export.** When an IP is judged hostile, its address is written to
     a plain file (``AT_BLOCKLIST_FILE``) plus ready-to-apply rules for the tools
     that actually do the blocking at the edge: ``fail2ban``, ``ipset``/``nft``.
     AgentTrap never runs those commands itself; it only emits the artifacts so
     your firewall/IPS can act under your own change control.

  2. **Quarantine flag.** The webapp asks :meth:`BlockList.is_blocked` on every
     request and, for a quarantined IP, serves a wholly synthetic environment
     (tarpit + inert decoys) instead of the real site — so a flagged attacker is
     isolated from real assets without us attacking anything.

False-positive safety:
  * an allowlist (``AT_ALLOW_IPS``) is never blocked (your proxies, scanners, NAT
    egress, uptime checks),
  * entries expire after ``ttl`` seconds (default 1h) so a one-off trip from a
    shared/NAT address does not become a permanent ban,
  * only a *confirmed honeytoken hit* or an explicit call blocks; the caller
    decides the policy.
"""
from __future__ import annotations

import ipaddress
import os
import threading
import time
from typing import Iterable, Optional


def _norm(ip: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except (ValueError, AttributeError):
        return None


class BlockList:
    def __init__(self, path: Optional[str] = None, ttl: float = 3600.0,
                 allow: Optional[Iterable[str]] = None):
        self.path = path or None
        self.ttl = float(ttl)
        self._allow = {a for a in (_norm(x) for x in (allow or [])) if a}
        self._blocked: dict[str, dict] = {}   # ip -> {since, until, reason}
        self._lock = threading.RLock()

    # ---- policy -------------------------------------------------------------
    def is_allowlisted(self, ip: str) -> bool:
        return _norm(ip) in self._allow

    def block(self, ip: str, reason: str = "") -> bool:
        """Quarantine an IP. Returns False if allowlisted/invalid (no-op)."""
        nip = _norm(ip)
        if not nip or nip in self._allow:
            return False
        now = time.time()
        with self._lock:
            prev = self._blocked.get(nip)
            since = prev["since"] if prev else now
            self._blocked[nip] = {"since": since, "until": now + self.ttl,
                                  "reason": reason or (prev or {}).get("reason", "")}
            self._export_locked()
        return True

    def is_blocked(self, ip: str) -> bool:
        nip = _norm(ip)
        if not nip or nip in self._allow:
            return False
        now = time.time()
        with self._lock:
            rec = self._blocked.get(nip)
            if not rec:
                return False
            if rec["until"] < now:
                del self._blocked[nip]
                self._export_locked()
                return False
            return True

    def active(self) -> list[dict]:
        now = time.time()
        with self._lock:
            out = [{"ip": ip, **rec} for ip, rec in self._blocked.items()
                   if rec["until"] >= now]
        out.sort(key=lambda r: r["since"])
        return out

    # ---- exports (consumed by your edge; AgentTrap never applies them) ------
    def _export_locked(self) -> None:
        if not self.path:
            return
        ips = [ip for ip, rec in self._blocked.items() if rec["until"] >= time.time()]
        try:
            with open(self.path, "w", encoding="utf-8") as fh:
                fh.write("# AgentTrap blocklist — apply at your firewall/IPS.\n")
                fh.write("# One IP per line. Regenerated on every change.\n")
                for ip in sorted(ips):
                    fh.write(ip + "\n")
        except OSError:
            pass

    def as_nft(self, table: str = "inet filter", set_name: str = "agenttrap") -> str:
        ips = ", ".join(r["ip"] for r in self.active())
        return (f"# nftables — review before applying\n"
                f"add set {table} {set_name} {{ type ipv4_addr; flags timeout; }}\n"
                + (f"add element {table} {set_name} {{ {ips} }}\n" if ips else ""))

    def as_ipset(self, set_name: str = "agenttrap") -> str:
        lines = [f"create {set_name} hash:ip timeout {int(self.ttl)} -exist"]
        lines += [f"add {set_name} {r['ip']} -exist" for r in self.active()]
        return "\n".join(lines) + "\n"

    @classmethod
    def from_env(cls) -> "BlockList":
        allow = [x for x in (os.environ.get("AT_ALLOW_IPS", "")).replace(",", " ").split() if x]
        ttl = float(os.environ.get("AT_BLOCK_TTL", "3600"))
        return cls(path=os.environ.get("AT_BLOCKLIST_FILE"), ttl=ttl, allow=allow)
