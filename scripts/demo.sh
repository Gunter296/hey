#!/usr/bin/env bash
# End-to-end demo: start the web app, send benign + rogue traffic, print the verdict.
set -euo pipefail
cd "$(dirname "$0")/.."

HOST="${AT_HOST:-127.0.0.1}"
PORT="${AT_PORT:-18800}"
BASE="http://${HOST}:${PORT}"

echo "==> starting AgentTrap webapp on ${BASE}"
python3 webapp/server.py --host "$HOST" --port "$PORT" &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT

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
echo "==> summary"
curl -fsS "${BASE}/_at/api/summary" | python3 -m json.tool

echo
echo "==> sessions (risk-ranked)"
curl -fsS "${BASE}/_at/api/sessions" | python3 scripts/_fmt_sessions.py

echo
echo "==> open the live console at ${BASE}/_at/   (Ctrl-C to stop the server)"
echo "    (demo complete; stopping server)"
