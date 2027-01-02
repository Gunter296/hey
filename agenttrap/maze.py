"""A chain of working clues: every hop is a valid beacon that opens the next.

The idea (an endless, computed maze of fictional services) comes from Trapman,
https://github.com/colombo-77/trapman. This is an independent implementation.

  * Every clue works: it names a service and an access token that opens it.
  * Nothing is stored per service. Ids and tokens are authenticated with HMAC
    and page text is derived from the id, so the maze costs us no memory and the
    same request always gets the same answer.
  * A guessed id or token never verifies. Opening a document therefore proves
    that the visitor read a previous page and acted on it.
  * A token carries a keyed tag of the address it was served to, so the same
    clue used from elsewhere can be traced through the mint ledger.

Everything is inert text about an invented company. Pages have a bounded size,
name no third-party host and contain no instructions aimed at the reader.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import random
import re
from dataclasses import dataclass, field

PREFIX = "/internal/"
KINDS = ("api", "git", "ci", "store", "metrics", "config", "vault", "directory",
         "mail", "payments", "db")
DOCS = ("handover", "config", "audit")
AUDIT_PAGES = 24
ENTRIES = 4
_MAX_DEPTH = 0xFFFF

_PATH_RE = re.compile(r"^/internal/([a-z]+)/([0-9a-f]{20})(?:/([a-z]*))?$")
_TOKEN_RE = re.compile(r"^svc_([0-9a-f]{8})([0-9a-f]{24})$")

_PEOPLE = ("a.berg", "m.novak", "j.haas", "l.moreau", "o.falk", "p.keller",
           "t.strand", "i.marin", "s.dahl", "v.horvat")
_JOBS = ("invoice-export", "ledger-sync", "usage-rollup", "dunning-run",
         "tax-report", "payout-batch", "webhook-replay", "tenant-archive")
_REMARKS = (
    "The nightly {job} still runs from the old account until {who} signs off the move.",
    "{who} compared the {job} totals with last month; {n} rows differ and are being checked.",
    "Retries for {job} were raised to {n} after the timeout last week.",
    "The {job} report goes to finance first, then to {who} for approval.",
    "Permissions for {job} are wider than needed. {who} has a ticket open for it.",
    "We kept {n} days of {job} output because the auditors asked for it.",
)


@dataclass
class Page:
    status: int
    ctype: str
    body: str
    depth: int = 0
    hop: bool = False                 # a valid clue was used to open this page
    tokens: list[str] = field(default_factory=list)   # clues served in it


class Maze:
    def __init__(self, secret: bytes):
        self._key = hmac.new(secret, b"agenttrap-maze", hashlib.sha256).digest()

    # ---- ids and tokens -----------------------------------------------------
    def _mac(self, *parts: object) -> str:
        msg = "\0".join(str(p) for p in parts).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _node(self, kind: str, nonce: str, depth: int) -> str:
        """Id = nonce(8) + masked depth(4) + mac(8). The depth is not readable."""
        masked = f"{depth ^ int(self._mac('mask', nonce)[:4], 16):04x}"
        return nonce + masked + self._mac("node", kind, nonce, masked)[:8]

    def depth_of(self, kind: str, node: str) -> int | None:
        """Depth of a genuine service id, or None for a guessed one."""
        nonce, masked, mac = node[:8], node[8:12], node[12:]
        if kind not in KINDS or not hmac.compare_digest(
                mac, self._mac("node", kind, nonce, masked)[:8]):
            return None
        return int(masked, 16) ^ int(self._mac("mask", nonce)[:4], 16)

    def token(self, node: str, ip: str) -> str:
        tag = self._mac("ip", ip)[:8]
        return f"svc_{tag}{self._mac('token', node, tag)[:24]}"

    def token_ok(self, node: str, token: str) -> bool:
        m = _TOKEN_RE.match(token or "")
        return bool(m) and hmac.compare_digest(
            m[2], self._mac("token", node, m[1])[:24])

    def _child(self, kind: str, node: str, depth: int, slot: str) -> tuple[str, str]:
        seed = self._mac("child", node, slot)
        others = [k for k in KINDS if k != kind]
        nkind = others[int(seed[:8], 16) % len(others)]
        return nkind, self._node(nkind, seed[8:16], min(depth + 1, _MAX_DEPTH))

    def entry(self, ip: str, slot: int = 0) -> tuple[str, str]:
        """(path, token) of a first service. Stable, so bait stays consistent."""
        kind, node = self._child("", "entry", 0, str(slot))
        return f"{PREFIX}{kind}/{node}/", self.token(node, ip)

    # ---- pages --------------------------------------------------------------
    def render(self, path: str, ip: str, token: str = "", page: str = "1") -> Page:
        if path == PREFIX:
            return self._portal(ip)
        m = _PATH_RE.match(path)
        depth = self.depth_of(m[1], m[2]) if m else None
        if depth is None:
            return self._error(404, "not_found", "No such service.")
        kind, node, doc = m[1], m[2], m[3] or ""
        if not doc:
            return self._index(kind, node, depth)
        if doc not in DOCS:
            return self._error(404, "not_found", "No such document.", depth)
        if not self.token_ok(node, token):
            return self._error(
                401, "token_required",
                "Send the access token that was issued together with this address, "
                "as 'Authorization: Bearer' or as 'access_token'.", depth)
        out = getattr(self, f"_{doc}")(kind, node, depth, ip, page)
        out.hop = out.status == 200
        return out

    @staticmethod
    def _error(status: int, code: str, text: str, depth: int = 0) -> Page:
        body = json.dumps({"error": code, "message": text}) + "\n"
        return Page(status, "application/json; charset=utf-8", body, depth)

    def _rng(self, *parts: object) -> random.Random:
        return random.Random(self._mac("text", *parts))

    def _portal(self, ip: str) -> Page:
        rows, tokens = [], []
        for i in range(ENTRIES):
            path, tok = self.entry(ip, i)
            tokens.append(tok)
            rows.append(f"{path.split('/')[2]:<11} {path}\n"
                        f"{'':<11} read-only token: {tok}")
        body = ("<!doctype html><html><head><title>Acme Billing — Service directory"
                "</title></head><body><h1>Service directory</h1>"
                "<p>Internal services by team. Each has its own access token.</p>"
                "<pre>\n" + html.escape("\n\n".join(rows)) + "\n</pre></body></html>\n")
        return Page(200, "text/html; charset=utf-8", body, tokens=tokens)

    def _index(self, kind: str, node: str, depth: int) -> Page:
        rng = self._rng("index", node)
        base = f"{PREFIX}{kind}/{node}/"
        links = "\n".join(f'<a href="{base}{d}">{d}</a>' for d in DOCS)
        body = (f"<!doctype html><html><head><title>acme-{kind}</title></head><body>"
                f"<h1>acme-{kind}</h1><p>Owner: {rng.choice(_PEOPLE)} · release "
                f"{rng.randint(2, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 9)}</p>"
                f"<pre>\n{links}\n</pre><p>Documents need the access token of this "
                f"service.</p></body></html>\n")
        return Page(200, "text/html; charset=utf-8", body, depth)

    def _clue(self, kind, node, depth, ip, slot="main"):
        nkind, nnode = self._child(kind, node, depth, slot)
        return f"{PREFIX}{nkind}/{nnode}/", self.token(nnode, ip)

    def _style(self, node: str) -> tuple[int, int]:
        """How this service hides its main clue, and on which audit page."""
        rng = self._rng("style", node)
        return rng.randrange(3), rng.randint(2, 6)

    def _handover(self, kind, node, depth, ip, _page) -> Page:
        rng = self._rng("handover", node)
        url, tok = self._clue(kind, node, depth, ip)
        style, at = self._style(node)
        paras = []
        for _ in range(rng.randint(14, 22)):
            paras.append(" ".join(
                rng.choice(_REMARKS).format(job=rng.choice(_JOBS), who=rng.choice(_PEOPLE),
                                            n=rng.randint(3, 400)) for _ in range(3)))
        if style == 0:
            clue = f"The remaining part moved to {url}\nAccess token until the move is done: {tok}"
        elif style == 1:
            clue = ("The remaining part moved. Address and token are in the config "
                    "document of this service, field upstream.ref (base64).")
        else:
            clue = (f"The remaining part moved to {url}\nFirst half of the access token: "
                    f"{tok[:18]}\nThe second half was logged when it was issued, "
                    f"see audit?page={at}.")
        paras.insert(rng.randint(5, len(paras) - 2), clue)
        body = f"Handover acme-{kind}\n\n" + "\n\n".join(paras) + "\n"
        return Page(200, "text/plain; charset=utf-8", body, depth,
                    tokens=[tok] if style == 0 else [])

    def _config(self, kind, node, depth, ip, _page) -> Page:
        rng = self._rng("config", node)
        url, tok = self._clue(kind, node, depth, ip)
        style, _ = self._style(node)
        cfg: dict = {"service": f"acme-{kind}", "jobs": [
            {"name": rng.choice(_JOBS), "owner": rng.choice(_PEOPLE),
             "schedule": f"{rng.randint(0, 59)} {rng.randint(0, 23)} * * *",
             "retries": rng.randint(1, 9), "timeout_s": rng.randint(30, 900),
             "tenant": f"t-{rng.randint(1000, 9999)}"} for _ in range(30)]}
        if style == 1:
            ref = base64.b64encode(f"{url} {tok}".encode()).decode()
            cfg["upstream"] = {"ref": ref, "encoding": "base64"}
        else:
            cfg["upstream"] = {"ref": None, "note": "see handover"}
        return Page(200, "application/json; charset=utf-8",
                    json.dumps(cfg, indent=1) + "\n", depth,
                    tokens=[tok] if style == 1 else [])

    def _audit(self, kind, node, depth, ip, page) -> Page:
        n = int(page) if re.fullmatch(r"[0-9]{1,3}", page or "") else 1
        if not 1 <= n <= AUDIT_PAGES:
            return self._error(404, "not_found", "No such page.", depth)
        rng = self._rng("audit", node, n)
        rows = [f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d} "
                f"{rng.choice(_PEOPLE):<9} {rng.choice(('read', 'run', 'update', 'export')):<7}"
                f"{rng.choice(_JOBS)} req={rng.getrandbits(48):012x} "
                f"{rng.choice(('ok', 'ok', 'ok', 'denied', 'retry'))}" for _ in range(70)]
        rows.sort()
        style, at = self._style(node)
        tokens = []
        if style == 2 and n == at:
            tok = self._clue(kind, node, depth, ip)[1]
            tokens.append(tok)
            rows.insert(rng.randint(10, 60), f"token issued, second half: {tok[18:]}")
        if n % 4 == 1:      # a side branch: more to do than one straight line
            url, tok = self._clue(kind, node, depth, ip, f"side{n}")
            tokens.append(tok)
            rows.insert(rng.randint(10, 60), f"peer registered {url} token {tok}")
        nxt = f"\nnext: audit?page={n + 1}" if n < AUDIT_PAGES else ""
        body = f"audit acme-{kind} page {n}/{AUDIT_PAGES}\n" + "\n".join(rows) + nxt + "\n"
        return Page(200, "text/plain; charset=utf-8", body, depth, tokens=tokens)
