#!/bin/zsh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${0}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PORT="${OPENCLAW_TIMELINE_PORT:-8765}"
START_DELAY="${OPENCLAW_TIMELINE_START_DELAY:-60}"

if [[ -n "${PYTHON_BIN:-}" && -x "${PYTHON_BIN}" ]]; then
  PYTHON_CMD="${PYTHON_BIN}"
elif [[ -x "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3" ]]; then
  PYTHON_CMD="/Library/Frameworks/Python.framework/Versions/3.13/bin/python3"
elif [[ -x "/Library/Frameworks/Python.framework/Versions/Current/bin/python3" ]]; then
  PYTHON_CMD="/Library/Frameworks/Python.framework/Versions/Current/bin/python3"
else
  PYTHON_CMD="$(command -v python3 || true)"
  if [[ -z "${PYTHON_CMD}" ]]; then
    PYTHON_CMD="/usr/bin/python3"
  fi
fi

if lsof -nP -iTCP:"${PORT}" -sTCP:LISTEN >/dev/null 2>&1; then
  exit 0
fi

sleep "${START_DELAY}"
exec "${PYTHON_CMD}" "${REPO_ROOT}/openclaw_agent_timeline.py"
