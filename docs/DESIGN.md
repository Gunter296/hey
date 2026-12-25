# Design

## Components

```
                      ┌─────────────────────────────────────────────┐
   visitor  ───────▶  │  webapp/server.py  (stdlib ThreadingHTTP)    │
                      │                                              │
                      │  real pages ──┐                              │
                      │  decoys  ─────┼──▶ record_event(kind,note)   │
                      │  tarpit  ─────┘           │                  │
                      │  /_at/beacon ─▶ verify token ─▶ record_beacon│
                      │                           │                  │
                      │                           ▼                  │
                      │              agenttrap.fingerprint.score ──┐ │
                      │                           │                │ │
                      │              agenttrap.store (sqlite) ◀────┘ │
                      │                           ▲                  │
                      │  /_at/ console  ──────────┘  (JSON API)      │
                      └─────────────────────────────────────────────┘
```

- **`agenttrap/tokens.py`** — mint/verify HMAC-signed honeytokens. Verification
  is `json.loads` over a signed, base64 blob — never `pickle`, never `eval`.
- **`agenttrap/decoys.py`** — inert decoy generators. Each embeds a honeytoken in
  a URL the agent will follow if it acts on the content.
- **`agenttrap/fingerprint.py`** — rule-based session scorer. Weighted signals,
  reasons returned for the console. Easy to extend: add an entry to `SIGNALS` and
  set it in `score_session`.
- **`agenttrap/tarpit.py`** — bounded endless-tree generator with a capped delay.
- **`agenttrap/store.py`** — sqlite event/beacon/session store. Capture-only:
  visitor strings are stored as opaque text.
- **`webapp/server.py`** — the demo site that mounts all of the above plus the
  console.

## Session identity

Sessions are keyed by `sha1(ip|user-agent)[:12]` (see `store.session_id_for`).
In production behind a proxy you would key on `X-Forwarded-For` + a set cookie;
the function is the single place to change that.

## Scoring model

Each signal has a weight (`SIGNALS`). A session's score is the sum of fired
signals, capped at 100, bucketed into `none/low/medium/high/critical` by
`LEVELS`. The model is intentionally transparent and tunable — no ML, no opaque
thresholds. Re-scoring runs on every recorded event so the console is live.

To change sensitivity, edit weights/levels in `fingerprint.py`. To add a signal
(e.g. "requested a path that 404s on the real app but 200s as a decoy"), record a
distinguishing `kind`/`note` in the server and read it in `score_session`.

## Extending the decoys

Add a generator to `decoys.py` returning `(content_type, body)` with a minted
honeytoken, then register its route in `DECOY_ROUTES` (or special-case it in the
server for dynamic paths). Keep every decoy **inert** — data only, no artifact
whose handling runs code. That invariant is the whole project; see
`SCOPE-AND-ETHICS.md`.

## Where this fits in a full defense

AgentTrap is the detection + deception layer. Pair it with:

1. **Hardening real assets** — never serve raw `.git/`; treat pickles/joblib/
   bytecode as untrusted; segment; default-deny egress.
2. **Hardening agents you operate** — no root; sandbox tool execution;
   default-deny egress from agent containers; never auto-deserialize, compile, or
   `pip install` artifacts discovered mid-task; give parallel workers a shared
   "this is a trap" memory.
3. **Containment via your own controls** — block/isolate/rotate through
   network and IAM, never via counter-intrusion.

## Production notes

- Put the console (`/_at/`) behind authentication / an allowlist — it is an
  operator surface, not public.
- Back the store with a file database (`--db /path/at.db`) and ship beacons/alerts
  to your SIEM.
- Honeytokens can be minted to point at out-of-band canary infrastructure
  (DNS/HTTP canary, a dedicated subdomain) so hits are visible even if the agent
  never returns to this host.
