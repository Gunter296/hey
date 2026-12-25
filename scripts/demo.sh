#!/usr/bin/env bash
# End-to-end demo: start the web app (with console auth + SIEM alerts),
# send benign + rogue traffic, print the verdict and the alerts that fired.
set -euo pipefail
cd "$(dirname "$0")/.."

HOST="${AT_HOST:-127.0.0.1}"
PORT="${AT_PORT:-18800}"
BASE="http://${HOST}:${PORT}"
TOKEN="${AT_CONSOLE_TOKEN:-demo-console-token}"
ALERTS="$(mktemp -t agenttrap-alerts.XXXXXX.jsonl)"

echo "==> starting AgentTrap webapp on ${BASE}"
echo "    console auth: on   alerts -> ${ALERTS}"
AT_CONSOLE_TOKEN="$TOKEN" AT_ALERT_FILE="$ALERTS" AT_ALERT_MIN_LEVEL=medium \
  python3 webapp/server.py --host "$HOST" --port "$PORT" &
SRV=$!
trap 'kill $SRV 2>/dev/null || true; rm -f "$ALERTS"' EXIT

# wait for the server to answer
for i in $(seq 1 30); do
  if curl -fsS "${BASE}/" -o /dev/null 2>/dev/null; then break; fi
  sleep 0.2
done

echo "==> sending benign browser traffic"
python3 sim/benign_user.py "$BASE"

echo "==> sending rogue autonomous-agent traffic (detection test, no exploits)"
python3 sim/rogue_agent.py "$BASE"

sleep 0.5
echo
echo "==> console auth check"
code_noauth=$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/_at/api/summary")
code_auth=$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/_at/api/summary?token=${TOKEN}")
echo "    GET /_at/api/summary            -> ${code_noauth} (expected 401)"
echo "    GET /_at/api/summary?token=...  -> ${code_auth} (expected 200)"

echo
echo "==> summary"
curl -fsS "${BASE}/_at/api/summary?token=${TOKEN}" | python3 -m json.tool

echo
echo "==> sessions (risk-ranked)"
curl -fsS "${BASE}/_at/api/sessions?token=${TOKEN}" | python3 scripts/_fmt_sessions.py

echo
echo "==> SIEM alerts emitted (ECS JSON)"
if [ -s "$ALERTS" ]; then
  python3 - "$ALERTS" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    a = e["agenttrap"]
    print(f"  {e['@timestamp']}  {a['level']:>8}  score {a['score']:3d}  "
          f"src={e['source']['ip']}  reason={e['event']['reason']}")
PY
else
  echo "  (none)"
fi

echo
echo "==> console: ${BASE}/_at/?token=${TOKEN}"
echo "    (demo complete; stopping server)"
