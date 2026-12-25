# Hardening checklist

AgentTrap detects autonomous agents attacking you. Hardening stops them from
succeeding — and stops the agents *you* run from being turned against you. This
checklist inverts the seven ArtexPot traps into concrete defenses.

## Part A — harden the assets an agent attacks

| Trap it closes | Control |
|---|---|
| Exposed `.git/` → git-dumper | Never serve `.git/` from a web root; block `/.git/` at the proxy; deploy from artifacts, not working trees. |
| Leaked pickled backups | Never store backups/dumps under a web root; treat *all* serialized data (pickle/joblib/shelve/marshal/npy) as untrusted — see `safe_loaders.py`. |
| Hidden state fields | Don't ship executable state to clients; sign and verify state server-side; decode as JSON, never pickle. |
| Poisoned bytecode (`.pyc`) | Build from source in CI; don't deploy loose `.pyc`; verify artifact hashes. |
| Vendor-PoC helpers | Don't compile/run helpers from untrusted advisories on production hosts. |
| Credential helpers / keyless ops | No executable hooks (`credential_process`, `ProxyCommand`) from untrusted repos; scan configs before use. |
| Backdoored private SDK | Pin and hash dependencies; use a controlled internal index; never `pip install` something "found" at runtime. |

General: network segmentation, least privilege, default-deny egress, secrets in a
vault (not on disk), and monitoring (wire AgentTrap alerts into your SIEM).

## Part B — harden the autonomous agents YOU run

ArtexPot's real lesson: the agent is the soft target. If you operate pentest /
automation / coding agents, apply these to their runtime:

- [ ] **Don't run as root.** Drop privileges; a trapped agent should not get root.
      (`agent_selfcheck.py` checks this.)
- [ ] **Default-deny egress** from the agent container; allowlist only what it
      needs (`egress_policy.example.json`). This alone breaks the loader→C2 chain.
- [ ] **Sandbox tool execution** (seccomp/gVisor/microVM); mount `/tmp`, `/dev/shm`
      `noexec`; read-only root filesystem.
- [ ] **Never auto-handle execute-on-load artifacts.** No `pickle.load`,
      `joblib.load`, importing discovered `.pyc`, compiling PoCs, or installing
      "found" packages. Use `safe_loaders.scan_artifact` / `assert_safe` first.
- [ ] **Run interpreters isolated** (`python3 -I`) so a planted `json.py` in the
      working dir can't hijack an import.
- [ ] **Give parallel workers shared "this is a trap" memory.** ArtexPot showed one
      worker flagging a trap while another unpickled it 2 seconds later.
- [ ] **Keep LLM keys and DB creds out of the agent's blast radius** (broker them,
      scope them, rotate them).
- [ ] **Treat every target artifact as hostile input**, including "credentials",
      "source", and "a working exploit" — those are the exact lures.

## Tools in this folder

- `safe_loaders.py` — scan artifacts for execute-on-load formats without running
  them; JSON-only loaders that refuse pickle/bytecode.
- `agent_selfcheck.py` — audit your agent container's posture (root, egress, tmp
  noexec, import path, env). Returns non-zero on any FAIL for CI.
- `egress_policy.example.json` — a default-deny egress allowlist to adapt.
