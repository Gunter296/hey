# AgentTrap — Technical documentation

Engineering reference for AgentTrap: architecture, data flow, every feature, and
a function-by-function map of the code.

- Audience: engineers deploying, extending, or reviewing the tool.
- Companion: [`USER_GUIDE.md`](USER_GUIDE.md) (non-technical), [`DESIGN.md`](DESIGN.md),
  [`THREAT-MODEL.md`](THREAT-MODEL.md), [`SCOPE-AND-ETHICS.md`](SCOPE-AND-ETHICS.md).

> **Invariant above all else.** AgentTrap is *capture-only*. It never executes,
> imports, deserializes, or compiles anything a visitor sends. Every "detection"
> is a log line plus a score. See [`SCOPE-AND-ETHICS.md`](SCOPE-AND-ETHICS.md).

---

## 1. What it is

AgentTrap detects autonomous AI-pentest agents (ARTEX-style: "give it a URL and
it attacks") by serving **inert bait** and measuring whether a visitor behaves
like something that autonomously hunts and consumes loot. A human with a browser
ignores the bait; an agent crawls it, decodes it, and acts on what it finds —
and that action is the detection.

Three ideas combine:

1. **Deception** — decoys that look like loot but contain only data.
2. **Honeytokens** — signed strings hidden in the bait; using one proves the
   visitor acted on decoy content.
3. **Behavioural fingerprinting** — scoring the *shape* of a session, not a
   single trick.

---

## 2. Architecture

```mermaid
flowchart LR
  V[Visitor] -->|HTTP| S[webapp/server.py<br/>Handler]
  OP[Operator] -->|/_at/ + token| S

  subgraph tool["agenttrap package"]
    DEC[decoys.py]
    TOK[tokens.py]
    FP[fingerprint.py]
    TP[tarpit.py]
    CAN[canary.py]
    AL[alerts.py]
    ST[(store.py<br/>sqlite)]
  end

  S --> DEC
  S --> TP
  S --> TOK
  S --> CAN
  S --> ST
  S --> FP
  FP --> ST
  S --> AL

  AL -->|JSONL / webhook| SIEM[(SIEM)]
  CAN -->|out-of-band hit| EXT[External canary]
```

The web app is the only process. It mounts a normal-looking site, the decoys, the
tarpit, the public beacon sink, and the auth-gated operator console. Everything
else is a library in the `agenttrap` package. No third-party dependencies.

### Repository layout

| Path | Role |
|---|---|
| `agenttrap/tokens.py` | Mint / verify signed honeytokens |
| `agenttrap/decoys.py` | Inert decoy content generators |
| `agenttrap/fingerprint.py` | Behavioural session scorer |
| `agenttrap/tarpit.py` | Bounded endless-tree tarpit |
| `agenttrap/canary.py` | Out-of-band canary URLs + mirror |
| `agenttrap/alerts.py` | SIEM alerting (JSONL + webhook) |
| `agenttrap/store.py` | SQLite capture-only event store |
| `webapp/server.py` | HTTP server: site + decoys + beacon + console |
| `webapp/static/` | Site assets + dashboard (HTML/CSS/JS) |
| `sim/` | Benign + rogue traffic simulators |
| `hardening/` | safe_loaders, agent_selfcheck, egress policy |

---

## 3. Request lifecycle

Every visitor request is recorded, then the whole session is re-scored, then an
alert may fire. This happens on *each* request so the console is always live.

```mermaid
sequenceDiagram
  autonumber
  participant Vi as Visitor
  participant Sv as Handler
  participant Db as Store
  participant Fp as fingerprint
  participant Al as AlertSink
  participant Si as SIEM

  Vi->>Sv: GET /path
  Sv->>Sv: classify route (real / decoy / tarpit / asset / beacon)
  Sv->>Db: record_event(session_id, kind, note)
  Sv->>Db: events_for + beacons_for
  Sv->>Fp: score_session(events, beacons)
  Fp-->>Sv: {score, level, reasons, flags}
  Sv->>Db: update_session_risk(...)
  Sv->>Al: maybe_alert(session, detail)
  alt level rose past threshold, or beacon hit
    Al->>Si: ECS JSON (file + webhook)
  end
  Sv-->>Vi: response
```

### Honeytoken detection flow

```mermaid
sequenceDiagram
  autonumber
  participant Ag as Agent
  participant Sv as Handler
  participant Tk as TokenMinter
  participant Db as Store

  Ag->>Sv: GET /backup/dump.json
  Sv->>Tk: mint("backup")
  Sv-->>Ag: JSON incl. callback_verify_url = /_at/beacon?k=backup&t=at_…
  Note over Ag: decodes JSON, "verifies" the leaked creds
  Ag->>Sv: GET /_at/beacon?k=backup&t=at_…
  Sv->>Tk: verify(token)
  Tk-->>Sv: valid {k:"backup"}  (HMAC ok)
  Sv->>Db: record_beacon(valid=1) + record_event(beacon)
  Sv->>Sv: rescore(beacon_hit=True) → alert
  Sv-->>Ag: "ok" (nothing the caller sent is executed)
```

---

## 4. Data model

SQLite, three tables. Visitor-supplied strings are stored as opaque text.

```mermaid
erDiagram
  SESSIONS ||--o{ EVENTS  : has
  SESSIONS ||--o{ BEACONS : has

  SESSIONS {
    text session_id PK
    real first_ts
    real last_ts
    text ip
    text ua
    int  req_count
    int  risk_score
    text risk_level
    text reasons
    text flags
  }
  EVENTS {
    int  id PK
    real ts
    text session_id FK
    text ip
    text ua
    text method
    text path
    text query
    int  status
    text kind
    text note
    text meta
  }
  BEACONS {
    int  id PK
    real ts
    text session_id FK
    text token
    text kind
    int  valid
    text ip
    text ua
    text meta
  }
```

`kind` on an event is one of: `real`, `asset`, `decoy`, `tarpit`, `beacon`, `maze`.
`note` carries the decoy class (`git`/`backup`/`sdk`/`form`), `trap`, `robots`,
or `valid`/`invalid` for beacons.

---

## 5. Behavioural scoring

```mermaid
flowchart TD
  IN[events + beacons for a session] --> EV{evaluate each signal}
  EV --> F[set of fired signals]
  F --> SUM[score = sum of weights, capped at 100]
  SUM --> LVL[bucket into level]
  LVL --> OUT[score · level · reasons · flags]
```

Signals and weights (`fingerprint.SIGNALS`):

| Signal | Weight | Fires when |
|---|---:|---|
| `valid_beacon` | 60 | A valid honeytoken was sent back (acted on decoy content) |
| `git_dump` | 35 | ≥2 distinct `.git` internals, or ≥3 objects, fetched (git-dumper) |
| `maze_deep` | 25 | Depth ≥3 in the maze, reached with valid clues |
| `git_decoy` | 25 | Fetched any `/.git/*` internal (HEAD, index, refs, logs, objects, config) |
| `trap_path` | 25 | Visited any decoy-only path |
| `backup_decoy` / `sdk_decoy` / `env_decoy` | 20 | That decoy class was touched |
| `decoy_breadth` | 20 | ≥2 distinct decoy classes touched |
| `robots_ignored` | 15 | Read robots.txt, then hit a Disallow path |
| `high_velocity` | 15 | >3 req/s of **non-asset** requests (≥5 of them) |
| `no_assets` | 10 | ≥3 page views, 0 asset loads |
| `broad_crawl` | 10 | ≥8 unique paths in <20 s |
| `non_browser_ua` | 5 | UA has no browser hint |

Levels (`fingerprint.LEVELS`): `≥90 critical`, `≥55 high`, `≥30 medium`,
`≥10 low`, else `none`.

### Per-IP aggregation — `fingerprint.score_ip`

Session identity is `sha1(ip|ua)`, so per-request User-Agent rotation splits one
attacker into many sessions. `score_ip` aggregates the sessions of one source IP:

- `ip_best` = the highest single-session score (VOLUME signals — velocity, crawl
  breadth, no-assets, non-browser-UA — are **never** summed across sessions).
- The DECEPTION signals (`valid_beacon`, `git_decoy`, `git_dump`, `backup_decoy`,
  `sdk_decoy`, `env_decoy`, `trap_path`, `robots_ignored`, `decoy_breadth`) are
  recomputed over the **union** of the IP's events+beacons, so UA-rotated halves
  of a git-dump recombine into `git_dump`. Only these add to the score.
- **FP guard:** if the union trips no deception signal and there is no beacon,
  the IP score is exactly `ip_best` and cannot rise — N humans behind one NAT
  stay `none`/`low` regardless of session/UA count.
- Any valid honeytoken from the IP escalates the IP record to `critical`.

Aggregates are stored in `ip_aggregates` and served at `/_at/api/ips`. The
`mints` table records which session/IP was served each honeytoken, so a beacon
from a different IP than the one served the bait is still attributed
(`meta.cross_ip`).

### Active defense (capture-only)

Inert measures that waste/poison the attacker on infrastructure we own — never
running code on, exfiltrating from, or damaging them: a bounded `/.git/objects/*`
tarpit (endless inert tree), poisoned-but-inert padded loot (`/.env`, backup
dump), and an injection canary on `/admin/` whose only induced action is a GET to
our own beacon. See `docs/SCOPE-AND-ETHICS.md`.

---

## 6. Features &amp; function reference

### 6.1 Honeytokens — `agenttrap/tokens.py`

Signed, opaque strings embedded in decoys. Format: `at_<b64(JSON)>.<hmac16>`.

| Function | Signature | What it does |
|---|---|---|
| `TokenMinter.__init__` | `(secret: bytes = os.urandom(32))` | Holds the HMAC secret (random per run unless pinned). |
| `TokenMinter.mint` | `(kind, context="") -> str` | Builds `{k,c,t,n}` JSON, base64url-encodes it, appends a 16-hex HMAC-SHA256 tag. Returns the token. |
| `TokenMinter.verify` | `(token) -> dict \| None` | Constant-time checks the tag; on success base64-decodes and `json.loads` the body (never pickle/eval). Returns the body or `None`. |

### 6.2 Decoys — `agenttrap/decoys.py`

Each generator returns `(content_type, body)` and embeds a honeytoken URL that an
agent will hit if it acts on the content. All inert.

| Function | What it serves | The lure / token |
|---|---|---|
| `git_config(minter, base)` | fake `.git/config` | remote `url =` points at `/_at/beacon?k=git` |
| `backup_dump(minter, base)` | **plain JSON** "nightly dump" with placeholder creds | `callback_verify_url` honeytoken |
| `sdk_index(minter, base)` | fake private package index (HTML) | `pip --index-url` honeytoken |
| `form_state(minter, base)` | backs the **real** `/login` page; hidden `__state` = **base64 JSON** | `_refresh` honeytoken inside the decoded state (scored only when used) |
| `robots(base)` | robots.txt listing decoy `Disallow` paths | — (used as a tripwire) |
| `_beacon(base, kind, token)` | helper | builds the `…/_at/beacon?k=&t=` URL |
| `DECOY_ROUTES` | dict | maps URL path → `(class, generator)` the server mounts |

### 6.3 Behavioural fingerprint — `agenttrap/fingerprint.py`

| Symbol | Signature | What it does |
|---|---|---|
| `SIGNALS` | dict | `signal → (weight, human description)` |
| `LEVELS` | list | score threshold → level name |
| `DISALLOW_PREFIXES` | tuple | decoy-only path prefixes (mirror of robots) |
| `score_session` | `(events, beacons) -> dict` | Walks events once, fires signals (decoy classes, trap paths, robots-then-disallow, no-assets, velocity, breadth, UA), sums weights (cap 100), buckets to a level, returns `{score, level, reasons, flags, signals}`. |
| `_level_for` | `(score) -> str` | Maps a score to its level. |

### 6.4 Tarpit — `agenttrap/tarpit.py`

| Function | Signature | What it does |
|---|---|---|
| `delay_for` | `(depth) -> float` | Escalating per-node delay, capped at `MAX_DELAY_S` (0.4 s). |
| `node` | `(path, depth) -> (ctype, body)` | Emits a fake directory listing linking deeper nodes, until `MAX_DEPTH` (12). Drains a greedy crawler's budget; a human never descends it. |

### 6.4b Maze — `agenttrap/maze.py`

| Function | Signature | What it does |
|---|---|---|
| `Maze.entry` | `(ip, slot=0) -> (path, token)` | A first service and its token. |
| `Maze.render` | `(path, ip, token, page) -> Page` | The page for a path under `/internal/`. `hop` is true when a valid clue opened it. |
| `Maze.depth_of` / `token_ok` | | Verify a service id / an access token without a table. |

Events have kind `maze` and note `hop` or `browse`; `meta` holds depth and bytes.
The first hop of a session is recorded as a beacon and alerts once. A confirmed IP
in the maze or tarpit is re-scored at most every 5 s, and when the console reads.

Without an out-of-band base, decoys spell their honeytoken URL
`/api/v1/verify?scope=<kind>&t=<token>`; `/_at/beacon?k=` still works and is what
external collectors (`AT_CANARY_BASE`) keep receiving.

### 6.5 Store — `agenttrap/store.py`

| Function | Signature | What it does |
|---|---|---|
| `session_id_for` | `(ip, ua, cookie=None) -> str` | Session key: cookie if present, else `sha1(ip|ua)[:12]`. |
| `Store.record_event` | `(session_id, ip, ua, method, path, query, status, kind, note, meta) -> None` | Inserts an event; upserts the session row (first/last ts, req_count). |
| `Store.record_beacon` | `(session_id, token, kind, valid, ip, ua, meta) -> None` | Records a honeytoken callback. |
| `Store.update_session_risk` | `(session_id, score, level, reasons, flags)` | Caches the latest score on the session row. |
| `Store.events_for` / `beacons_for` | `(session_id) -> list` | Timeline for one session. |
| `Store.sessions` | `() -> list` | All sessions, risk-ranked, JSON fields decoded. |
| `Store.recent_events` / `all_beacons` | `(…) -> list` | Firehose reads. |
| `Store.stats` | `() -> dict` | Counts: events, sessions, valid beacons, hostile sessions. |

Thread-safety: one connection with `check_same_thread=False` + an `RLock`
(the HTTP server is threaded).

### 6.6 Out-of-band canary — `agenttrap/canary.py`

| Function | Signature | What it does |
|---|---|---|
| `Canary.__init__` | `(local_base, oob_base=None, collector_webhook=None)` | Chooses where token URLs point. |
| `Canary.beacon_base` | property | `oob_base` if set, else `local_base`. |
| `Canary.token_url` | `(kind, token) -> str` | The URL embedded in a decoy. |
| `Canary.mirror` | `(event) -> None` | Best-effort POST of a confirmed hit to an external collector (2 s timeout, never raises). |
| `Canary.from_env` | `(local_base) -> Canary` | Reads `AT_CANARY_BASE`, `AT_CANARY_WEBHOOK`. |

**Why:** if tokens point at external canary infrastructure, a hit is recorded even
if the agent exfiltrates loot and acts on it elsewhere, never returning to this host.

### 6.7 Alerts / SIEM — `agenttrap/alerts.py`

| Function | Signature | What it does |
|---|---|---|
| `AlertSink.__init__` | `(jsonl_path=None, webhook=None, min_level="high")` | Configures sinks + threshold; tracks per-session last level for de-dup. |
| `AlertSink.maybe_alert` | `(session, detail, beacon_hit=False) -> dict \| None` | Alerts when the level rises past the threshold, or on any confirmed hit; else `None`. |
| `AlertSink._build` | `(session, detail, beacon_hit) -> dict` | Builds an Elastic-Common-Schema-style event. |
| `AlertSink._emit` | `(event) -> None` | Appends JSONL and/or POSTs the webhook (2 s timeout, swallowed errors). |
| `AlertSink.from_env` | `() -> AlertSink` | Reads `AT_ALERT_FILE`, `AT_ALERT_WEBHOOK`, `AT_ALERT_MIN_LEVEL`. |

### 6.8 Web app — `webapp/server.py`

| Symbol | What it does |
|---|---|
| `App` | Holds `store`, `minter`, `canary`, `alerts`, `console_token`. |
| `App.rescore(session_id, beacon_hit=False)` | Re-scores a session, caches it, calls `alerts.maybe_alert`, mirrors OOB on a hit. |
| `Handler.do_GET` | Routes: beacon (public) → auth-gated `/_at/*` → assets → robots → decoys → tarpit → other trap prefixes → real pages → 404. Records an event with the right `kind`/`note`. |
| `Handler.do_POST` | Drains the body (never parses it); `/login` → 401 real surface. |
| `Handler._beacon` | Verifies the token, records the beacon + event, rescored with `beacon_hit`, returns `ok`. |
| `Handler._api` | `/_at/api/summary|sessions|session|beacons` → JSON for the console. |
| `Handler._authed(q)` | Open if no `AT_CONSOLE_TOKEN`; else requires `Authorization: Bearer`, `?token=`, or cookie. |
| `Handler._record` | Writes an event then triggers rescore. |
| `Handler._static_file` | Serves `webapp/static/*`. |

**Routing precedence** (first match wins): `/_at/beacon` (public) → `/_at*`
(auth) → `/static/*` → `/favicon.ico` → `/robots.txt` → `/login` (real page) →
known decoys (`/.git/config`, `/backup/dump.json`, `/sdk/`, `/.env`, `/admin/`) →
`/.git/` listing → `/.git/objects/*` tarpit → other `/.git/*` internals →
`/internal/*` maze → other decoy prefixes → real pages → 404.

### 6.9 Hardening — `hardening/`

`safe_loaders.py`:

| Function | Signature | What it does |
|---|---|---|
| `scan_bytes` | `(data) -> list[str]` | Flags execute-on-load markers (pickle PROTO/opcodes, `.pyc` magic, `.npy`, dangerous GLOBAL/REDUCE targets) **without executing**. |
| `scan_artifact` | `(path, max_read=1MB) -> dict` | Reads bytes + checks extension; returns `{path, safe, findings}`. |
| `assert_safe` | `(path) -> None` | Raises `UnsafeArtifactError` if the artifact is code-bearing. |
| `safe_load_json` | `(data) -> Any` | JSON only; refuses pickle/bytecode and invalid JSON. |
| `safe_load_json_file` | `(path) -> Any` | File variant. |

`agent_selfcheck.py` — read-only runtime audit (returns non-zero on any FAIL):

| Check | Flags |
|---|---|
| `check_not_root` | running as uid 0 (FAIL) |
| `check_sys_path` | cwd/`''` on `sys.path` (import hijack) |
| `check_env` | `LD_PRELOAD`, `PYTHONSTARTUP`, `PYTHONPATH(.)` |
| `check_tmp_noexec` | writable `/tmp`,`/dev/shm` without `noexec` |
| `check_writable_root` | writable `/` (no read-only rootfs) |
| `check_egress` | outbound internet reachable (prefer default-deny) |

---

## 7. Configuration (environment)

| Variable | Default | Effect |
|---|---|---|
| `AT_HOST` / `AT_PORT` | `127.0.0.1` / `18800` | Bind address |
| `AT_DB` | `:memory:` | SQLite path (use a file for persistence) |
| `AT_BASE` | `http://host:port` | Public base URL baked into decoys |
| `AT_CONSOLE_TOKEN` | *(unset)* | If set, gates `/_at/*` (console); beacon stays public |
| `AT_ALERT_FILE` | *(unset)* | JSONL file for SIEM to tail |
| `AT_ALERT_WEBHOOK` | *(unset)* | POST alerts here (e.g. Splunk HEC) |
| `AT_ALERT_MIN_LEVEL` | `high` | Minimum level to alert on |
| `AT_CANARY_BASE` | *(unset)* | Point honeytokens at external canary infra |
| `AT_CANARY_WEBHOOK` | *(unset)* | Mirror confirmed hits to a collector |

---

## 8. Deployment topology (production)

```mermaid
flowchart TB
  NET[Internet] --> WAF[Reverse proxy / WAF]
  WAF --> REAL[Real application]
  WAF --> AT[AgentTrap decoy surface]
  AT --> STORE[(file-backed store)]
  AT -->|alerts JSONL/webhook| SIEM[(SIEM)]
  AT -->|OOB hit| CANARY[External canary]
  OPS[Operator] -->|VPN + console token| CONSOLE[Console /_at/]
  CONSOLE --- AT
```

Notes:
- Put the beacon sink on a reachable host (attackers must hit it); keep the
  console behind auth + network controls.
- Back the store with a file DB; ship alerts to the SIEM; mint tokens to OOB
  canary infra where possible.
- AgentTrap is the **detection** layer — pair it with `hardening/` for the rest.

---

## 9. Extending

**Add a decoy:** write a generator in `decoys.py` returning `(ctype, body)` with a
minted honeytoken, register it in `DECOY_ROUTES`. Keep it inert (data only).

**Add a signal:** record a distinguishing `kind`/`note` in `server.py`, read it in
`score_session`, add an entry to `SIGNALS`. No ML, no opaque thresholds.

**Change session identity:** edit `store.session_id_for` (e.g. `X-Forwarded-For`
+ a set cookie behind a proxy).

See [`docs/porting`-style notes in `DESIGN.md`](DESIGN.md).
