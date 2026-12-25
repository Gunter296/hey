# hardening/

The defense layer that complements AgentTrap's detection. See
[`HARDENING.md`](HARDENING.md) for the full checklist.

## Quick use

```sh
# audit the current runtime (use in your agent image's CI)
python3 hardening/agent_selfcheck.py
python3 hardening/agent_selfcheck.py --json        # machine-readable

# refuse execute-on-load artifacts before loading anything
python3 - <<'PY'
from hardening.safe_loaders import scan_artifact, safe_load_json, assert_safe
print(scan_artifact("some_backup.pkl"))   # {'safe': False, 'findings': [...]}
assert_safe("config.json")                # raises UnsafeArtifactError if risky
data = safe_load_json('{"ok": true}')     # JSON only; never pickle/eval
PY
```

`egress_policy.example.json` is a default-deny egress allowlist to adapt for your
agent container (enforce it in the network layer, not inside the agent).
