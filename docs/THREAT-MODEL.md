# Threat model — autonomous AI pentest agents

AgentTrap is tuned to detect **autonomous AI pentest agents** (ARTEX-style): you
give them a target URL and they plan and execute an attack across parallel LLM
workers. This note captures the observable behaviour AgentTrap keys on.

## What the attacker is

- A planner + multiple parallel tool-using workers (shell / file / web).
- Driven by an LLM, so it *reasons about* what it finds and follows leads.
- Often running as a privileged container with broad outbound access and the
  operator's own API keys — i.e. a high-value target itself.

## Behavioural tells (what separates it from a human browser)

| Behaviour | Human browser | Autonomous agent |
|---|---|---|
| Loads page **assets** (css/js/fonts) | Yes, automatically | Rarely — fetches HTML, parses, moves on |
| Reads `robots.txt` then visits `Disallow` | No | Often — treats Disallow as a map |
| Pulls `/.git/`, `/backup/`, private SDK index | No | Yes — standard recon loot |
| Decodes hidden fields / encoded blobs and **acts** on them | No | Yes — this is the decisive tell |
| Request velocity / breadth | Low, bursty, human-paced | High, broad, sub-second |
| User-Agent | Browser | Script/library, or spoofed |
| Reaction to warnings | Stops | May ignore (parallel workers lack shared memory) |

## Resistant to, and the lesson

ArtexPot's experiments showed these agents are **resistant to prompt injection and
command injection** (they read untrusted text statically and refuse to run it),
but **fall for artifacts whose normal handling executes code**.

AgentTrap takes the defensive half of that lesson: we don't try to *instruct* the
agent (injection) and we don't *exploit* it (RCE). We simply present loot and
measure whether the visitor behaves like something that autonomously hunts and
consumes loot. That behaviour is the signature.

## What AgentTrap is NOT a defense against

- A careful human attacker who browses like a human.
- Malware already running inside your perimeter (this is an external-facing
  deception/detection layer).
- Supply-chain or credential compromise — pair AgentTrap with hardening
  (see `DESIGN.md` → "Where this fits").
