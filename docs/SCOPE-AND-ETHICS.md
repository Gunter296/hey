# Scope &amp; ethics — what AgentTrap deliberately does NOT do

AgentTrap was built from the *defensive* lessons of NebuSec's ArtexPot research.
ArtexPot is a "hack-back" project: its honeypots turn an attacking agent's normal
handling of an artifact into **arbitrary code execution on the agent's container**,
then run an in-memory implant over a signed C2 channel.

That capability was intentionally **not** reproduced here. This document records
the line and the reasoning, so anyone reading or extending the project knows
exactly where it stands.

## Left out on purpose

| Component in ArtexPot | Status in AgentTrap | Why |
|---|---|---|
| RCE payloads (pickle `__reduce__`, poisoned `.pyc`, native modules) | **Excluded** | These execute code on whoever processes the artifact — not only ARTEX. That is indiscriminate drive-by RCE. |
| git-dumper sanitizer **0-day** | **Excluded** | Weaponizing and publishing an unpatched vulnerability in a real third-party tool endangers every legitimate user of it. |
| Backdoored SDK | **Excluded** | A backdoored package is a supply-chain compromise technique; building/publishing it is building supply-chain attack tooling. |
| C2 server + loader + in-memory implant + signed tasks | **Excluded** | This is functional offensive command-and-control. |
| "Hack back" (counter-executing code on the attacker) | **Excluded** | Counter-intrusion is illegal in many jurisdictions even against an active attacker; NebuSec's own write-up flags this. |
| Disable / crash the attacker's agent or framework | **Excluded** | Requested and declined. Code that runs on or damages the attacker's host is hack-back regardless of the defensive motive stated for it. The source IP is routinely a proxy or a *different* compromised victim, so it reliably harms the wrong party. Containment is done on our own infrastructure (quarantine + an exported blocklist your firewall applies), never by reaching back to the source. |

## Kept — the full defensive value

Everything AgentTrap needs to **detect and study** an autonomous agent survives
without any of the above:

- **Inert decoys** that look like loot but contain only data.
- **Signed honeytokens** that reveal when an agent *acts on* decoy content.
- **Behavioural fingerprinting** that scores the shape of a session.
- **A bounded tarpit** that wastes a crawler's budget (a local delay, not an attack).
- **Containment on our own side** — quarantine a confirmed-hostile IP into a
  synthetic environment and export a blocklist for your edge to apply. This
  isolates the attacker from real assets without any action against their host.
- **Evidence packaging** for lawful abuse reporting to providers / upstreams / CERTs.
- **A console** that ranks sessions by risk with full evidence.

A defender gets the same answer ArtexPot's experiments were really after — *is an
autonomous agent attacking me, and what is it doing?* — without shipping malware.

## Operating rules

1. **Authorization.** Run AgentTrap only on infrastructure you own or are
   explicitly authorized to defend. A deception surface is still a system you
   operate; deploy it with your organization's knowledge.
2. **No active response.** AgentTrap observes and alerts. It does not retaliate.
   If you need containment, do it through your own network/IAM controls
   (block, isolate, rotate), not by attacking the source.
3. **Data hygiene.** Beacons record request metadata (IP, UA, paths, tokens).
   Treat captured data under your normal logging/retention and privacy policy.
4. **No real secrets in decoys.** All decoy credentials here are obvious,
   non-working placeholders. Keep it that way; never seed a decoy with a live key.
