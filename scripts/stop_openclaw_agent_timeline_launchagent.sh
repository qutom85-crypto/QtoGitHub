#!/bin/zsh
set -euo pipefail

LABEL="com.openclaw.agenttimeline"
PORT="${OPENCLAW_TIMELINE_PORT:-8765}"

launchctl bootout "gui/${UID}/${LABEL}" >/dev/null 2>&1 || true

for _ in {1..10}; do
  if ! lsof -nP -iTCP:"${PORT}" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Stopped ${LABEL}; port ${PORT} is free."
    exit 0
  fi
  sleep 1
done

echo "Stopped ${LABEL}, but port ${PORT} is still in use."
echo "If you have a manual viewer process, stop it separately."
exit 1
