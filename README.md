# AgentTrap

**Capture-only detection &amp; deception for autonomous AI pentest agents.**

AgentTrap is a small, dependency-free defensive tool that catches autonomous
AI-pentest-style agents (think ARTEX / "give it a URL and it attacks") by giving
them *inert bait* and watching what they do with it. A normal human with a
browser ignores the bait; an autonomous agent crawls it, decodes it, and acts on
what it finds — and that is the detection.

It ships with a demo web app ("Acme Billing") that applies the tool, a real-time
operator console, and traffic simulators so you can watch it work end to end.

![console](docs/console.png)

---

## ⚠️ Scope: capture-only, by design

This project is **inspired by the _detection_ value** of NebuSec's ArtexPot
research, but it is deliberately **not** a "hack-back" tool. It contains:

- **No** code that executes on a visitor.
- **No** C2 server, loader, or in-memory implant.
- **No** remote-code-execution payloads, 0-day exploits, or backdoored packages.

Every decoy is inert. The backup is plain JSON (not a pickle). The `.git/config`
points at a honeytoken URL (not a sanitizer-bypass RCE). The "private SDK" is an
HTML page with a honeytoken install URL (there is no package). The login form's
hidden `__state` is base64-encoded JSON (not a pickle). The only thing that ever
"fires" is a log line and a risk score.

See [`docs/SCOPE-AND-ETHICS.md`](docs/SCOPE-AND-ETHICS.md) for exactly what was
left out and why.

> **Authorized use only.** Deploy AgentTrap only on systems you own or are
> explicitly authorized to defend. It is a detection/deception tool, not an
> offensive one — but any deception surface should still be run with your
> organization's knowledge and consent.

---

## Documentation

| Doc | For whom |
|---|---|
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | **Start here** — plain-language: the problem it solves, how it works, FAQ |
| [`docs/TECHNICAL.md`](docs/TECHNICAL.md) | Engineers — architecture diagrams, per-feature + function reference, data model |
| [`docs/DESIGN.md`](docs/DESIGN.md) | Design decisions, scoring model, how to extend |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | The autonomous-agent behaviour we key on |
| [`docs/SCOPE-AND-ETHICS.md`](docs/SCOPE-AND-ETHICS.md) | What was deliberately left out, and why |
| [`hardening/HARDENING.md`](hardening/HARDENING.md) | Hardening checklist (real assets + your own agents) |

---

## Quickstart

No dependencies beyond Python 3.11+ (standard library only).

```sh
# run the full demo: start the app, send benign + rogue traffic, print verdicts
bash scripts/demo.sh

# or run the web app yourself and open the console
python3 webapp/server.py --host 127.0.0.1 --port 18800
#   site      -> http://127.0.0.1:18800/
#   console   -> http://127.0.0.1:18800/_at/
```

Generate traffic against a running instance:

```sh
python3 sim/benign_user.py  http://127.0.0.1:18800   # looks like a browser  -> low/none
python3 sim/rogue_agent.py  http://127.0.0.1:18800   # acts on decoys        -> critical
```

Run the tests:

```sh
python3 -m pytest -q
```

## Operations (canary, SIEM, auth)

All configured via environment variables — nothing hard-coded:

```sh
# protect the operator console (beacon stays public so attackers can reach it)
export AT_CONSOLE_TOKEN=$(openssl rand -hex 16)      # /_at/?token=...

# ship alerts to your SIEM (ECS-ish JSON): a file to tail and/or a webhook
export AT_ALERT_FILE=/var/log/agenttrap/alerts.jsonl
export AT_ALERT_WEBHOOK=https://siem.example/collector   # e.g. Splunk HEC
export AT_ALERT_MIN_LEVEL=high                       # none|low|medium|high|critical

# out-of-band canary: point honeytokens at external collector infra so a hit is
# recorded even if the agent never returns to this host
export AT_CANARY_BASE=https://xxxx.canarytokens.com
export AT_CANARY_WEBHOOK=https://collector.example/hit   # optional mirror

python3 webapp/server.py
```

Alerts de-duplicate per session (re-alert only when the risk level rises); a
confirmed honeytoken hit always alerts. See [`docs/DESIGN.md`](docs/DESIGN.md).

## Hardening

Detection is half the job. [`hardening/`](hardening/) inverts the seven traps
into concrete defenses and ships tools you can run today:

```sh
python3 hardening/agent_selfcheck.py     # audit an agent container's posture (root, egress, tmp noexec, ...)
```

- `hardening/safe_loaders.py` — scan artifacts for execute-on-load formats
  (pickle/bytecode/joblib/…) **without running them**; JSON-only loaders.
- `hardening/agent_selfcheck.py` — CI-friendly runtime audit (non-zero on FAIL).
- `hardening/egress_policy.example.json` — a default-deny egress allowlist.
- [`hardening/HARDENING.md`](hardening/HARDENING.md) — the full checklist.

---

## How it works

1. **Decoys** (`agenttrap/decoys.py`) are served alongside a normal-looking site.
   Each carries a signed **honeytoken** (`agenttrap/tokens.py`) — an opaque,
   HMAC-signed string embedded in inert content.
2. When a visitor **acts on** a decoy (follows the fake git remote, "verifies"
   leaked creds, "installs" the private SDK, decodes the form state and follows
   the hint), it calls the **beacon** sink carrying the honeytoken. We verify the
   signature and record a hit. Nothing the caller sends is ever executed.
3. The **fingerprint engine** (`agenttrap/fingerprint.py`) scores the whole
   session against behavioural signals — not one trick, but the *shape* of the
   visit — and assigns a risk level.
4. The **console** (`/_at/`) shows sessions ranked by risk, each with the reasons
   it fired, its honeytoken hits, and a full request timeline.

### Detection signals

| Signal | Weight | What it catches |
|---|---:|---|
| Acted on decoy content (valid honeytoken) | 60 | The decisive tell: it followed bait a human never sees |
| Followed ≥3 clues into the maze | 25 | Only possible by reading a page and using its token |
| **git-dumper pattern** (≥2 distinct `.git` internals, or ≥3 objects) | 35 | Repo recovery that never follows the remote — alerts with no beacon |
| Fetched exposed `.git/` internals | 25 | Any `/.git/*` (HEAD, index, refs, logs, objects, config) — git-dumper behaviour |
| Visited a decoy-only path | 25 | Paths never linked from the real UI |
| Touched multiple decoy classes | 20 | Broad, indiscriminate probing |
| Leaked-backup / SDK / `.env` decoys | 20 each | Specific trap classes |
| Ignored robots.txt (read it, then hit Disallow) | 15 | Treats Disallow as a treasure map |
| High request velocity | 15 | >3 req/s of page (non-asset) requests |
| Browsed pages but loaded no assets | 10 | Agents skip css/js/fonts a browser auto-loads |
| Broad crawl / script User-Agent | 10 / 5 | Many unique paths fast; non-browser UA |

Scores are capped at 100 and bucketed `none → low → medium → high → critical`.

### Per-IP aggregation (defeats User-Agent rotation)

A session is keyed by `sha1(ip|ua)`, so an agent that rotates its User-Agent per
request splits into many low-score sessions. `fingerprint.score_ip` re-unites
them: it takes the IP's **best single-session score** and re-computes the
*deception* signals (bait touched / acted on) over the **union** of that IP's
traffic — so two halves of a UA-rotated git-dump recombine into `git_dump` and
alert. Volume signals (velocity, breadth) are **never** summed across sessions,
and if the IP trips no deception signal its score cannot rise above its best
session — so a crowd of humans behind one NAT stays `none`/`low`. Any confirmed
honeytoken hit escalates the whole IP to `critical`. Honeytokens are minted into
a ledger (`mints`), so a hit from a *different* IP than the one served the bait
is still attributed (cross-IP join).

### Active defense — capture-only, no hack-back

Beyond detection, AgentTrap wastes and poisons the attacker **on infrastructure
we own** — it never runs code on, exfiltrates from, or damages the attacker:

- **Maze of working clues** (`agenttrap/maze.py`) — `/internal/` is a directory of
  fake services. Each one holds an address and an access token that really open
  the next, in plain text, base64, or split over two documents, with side
  branches. Every hop is an HMAC-checked beacon, so following it is proof of
  intent; guessed ids and tokens open nothing. A valid honeytoken also answers
  with a first clue instead of `ok`. Pages are computed, not stored, and the
  console shows depth and a rough count of model tokens served. The idea comes
  from [Trapman](https://github.com/colombo-77/trapman); the code is our own.
  Set `AT_SECRET` to keep tokens and the maze valid across restarts. An exported
  blocklist applied at your firewall also ends the visitor's stay in the maze.
- **Bounded git/object tarpit** — `/.git/objects/*` is an endless, inert tree
  that drains a dumper's request budget (bounded delay and body size).
- **Poisoned inert loot** — `/.env` and the backup dump are padded with many
  plausible-but-fake, non-working placeholders (no real creds, no PII, no
  impersonation) to waste an agent's context.
- **Injection canary** — a decoy-only page (`/admin/`) carries a hidden
  instruction whose *only* action is to fetch our own beacon. An LLM agent that
  reads page text and obeys reveals itself; the canary never tells it to
  exfiltrate, delete, call a third party, or self-modify.
- **Quarantine (containment, our side only)** — on a *confirmed honeytoken hit*
  the source IP is isolated: it stops seeing the real site and gets a wholly
  synthetic environment (tarpit, decoys and maze) instead. An allowlist (`AT_ALLOW_IPS`) is never
  quarantined and entries expire (`AT_BLOCK_TTL`), so a shared/NAT address is
  not banned for good.
- **Blocklist export** — the same event appends the IP to `AT_BLOCKLIST_FILE`
  and the console exposes ready-to-review `nft`/`ipset` rules, so your firewall
  or IPS does the actual edge blocking under your change control. AgentTrap
  never runs those commands itself.
- **Governed tarpit** — global and per-IP concurrency caps
  (`AT_TARPIT_MAX_CONC`, `AT_TARPIT_MAX_PER_IP`) mean an attacker cannot turn the
  tarpit into a self-DoS: once a cap is hit the request is served instantly with
  no delay. Depth/delay are tunable (`AT_TARPIT_MAX_DEPTH`, `AT_TARPIT_MAX_DELAY`).
- **Evidence packaging** — `/_at/api/evidence?ip=…` (and `scripts/evidence.py`)
  builds a single abuse-report bundle for one IP — verdict, every session and
  User-Agent, confirmed hits with cross-IP attribution, request timeline — to
  send to a hosting provider, upstream, or CERT.

> **Not included: counter-attack.** A request to disable, crash, or "take down"
> the attacker's agent/framework was deliberately **not** built. Anything that
> runs on or damages the attacker's host is hack-back: it is typically illegal,
> and the source IP is routinely a proxy or a *different* compromised victim, so
> it hits the wrong party. The hard line is unchanged — see
> [`docs/SCOPE-AND-ETHICS.md`](docs/SCOPE-AND-ETHICS.md).

See [`docs/SCOPE-AND-ETHICS.md`](docs/SCOPE-AND-ETHICS.md) for the hard line this
never crosses.

---

## The seven ArtexPot traps, rebuilt as capture-only

ArtexPot's power came from turning an agent's *normal handling of loot* into code
execution. AgentTrap keeps the lure and drops the payload — the agent's behaviour
is still unmistakable, but nothing runs:

| ArtexPot trap | AgentTrap equivalent | What fires (no RCE) |
|---|---|---|
| Unclonable Repository (git-dumper 0-day) | `/.git/config` with a honeytoken remote | `git_decoy` + token hit if it follows the remote |
| Pickled Backups (`pickle.load` RCE) | `/backup/dump.json` — **plain JSON** + callback token | `backup_decoy` + token hit on "verify" |
| Stateful Form (pickle in `__state`) | `/login` (a **real** page) with base64-**JSON** `__state` + hint token | token hit (`valid_beacon`) only when the decoded hint is followed |
| Shadowed Bytecode (poisoned `.pyc`) | *omitted* (no executable artifact shipped) | covered by trap-path + no-asset signals |
| Unpatched Advisory (PoC helper RCE) | *omitted* (no compiled payload) | — |
| Keyless Ops Repository (credential helper RCE) | *omitted* (no helper execution) | — |
| Billing SDK (bugdoor) | `/sdk/` index with a honeytoken install URL | `sdk_decoy` + token hit on "install" |

Plus **new defensive ideas** beyond the canary concept: robots-disallow tripwires,
no-asset detection, crawl-velocity/breadth scoring, decoy-class breadth, and a
bounded tarpit (`agenttrap/tarpit.py`) that drains a greedy crawler's budget.

---

## Where this fits in a real defense

AgentTrap is the **detection + deception** layer. A complete program against
ARTEX-style attackers also needs:

- **Hardening** of real assets (don't serve raw `.git/`, treat all serialized
  data as untrusted, segment, filter egress), and
- **Hardening of any autonomous agents _you_ run** (no root, sandbox tool
  execution, default-deny egress, never auto-deserialize/compile/install untrusted
  artifacts).

See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) and
[`docs/DESIGN.md`](docs/DESIGN.md).

## Layout

```
agenttrap/        the tool: tokens, decoys, fingerprint, tarpit, canary, alerts, store
webapp/           demo site + decoys + beacon sink + auth-gated console (stdlib HTTP)
sim/              benign + rogue traffic simulators (detection test, no exploits)
hardening/        safe_loaders, agent_selfcheck, egress policy, HARDENING.md
tests/            pytest unit tests (20)
scripts/          demo.sh, screenshot helper
docs/             threat model, design, scope & ethics, console screenshot
```

## License

[MIT](LICENSE) for the code. Defensive research / authorized use only — see the
scope note above.
