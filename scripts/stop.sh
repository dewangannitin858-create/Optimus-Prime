#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
RUNTIME_DIR="${REPO_ROOT}/.runtime"
STATE_FILE="${RUNTIME_DIR}/server.json"

if [[ ! -f "${STATE_FILE}" ]]; then
  echo "Status: STOPPED (no .runtime/server.json found)"
  exit 0
fi

PYTHON_EXE="$(command -v python3 || command -v python)"
read -r TARGET_PID PORT < <("${PYTHON_EXE}" -c 'import json, sys; d=json.load(open(sys.argv[1], encoding="utf-8")); print(int(d["pid"]), int(d["port"]))' "${STATE_FILE}")

if kill -0 "${TARGET_PID}" 2>/dev/null; then
  COMM="$(ps -p "${TARGET_PID}" -o comm= 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  if [[ "${COMM}" != *python* ]]; then
    echo "Refusing to stop unexpected process '${COMM}' for PID ${TARGET_PID}." >&2
    exit 1
  fi
  kill "${TARGET_PID}" 2>/dev/null || true
  for _ in $(seq 1 20); do
    if ! kill -0 "${TARGET_PID}" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
fi

STILL_UP=1
for _ in $(seq 1 10); do
  if ! "${PYTHON_EXE}" -c 'import socket, sys; s=socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.3); s.close()' "${PORT}" 2>/dev/null; then
    STILL_UP=0
    break
  fi
  sleep 0.1
done
if [[ "${STILL_UP}" -ne 0 ]]; then
  echo "Port 127.0.0.1:${PORT} is still accepting connections after stopping PID ${TARGET_PID}." >&2
  exit 1
fi

rm -f -- "${STATE_FILE}"
rmdir -- "${RUNTIME_DIR}" 2>/dev/null || true

echo "Status: STOPPED (PID ${TARGET_PID} terminated, 127.0.0.1:${PORT} closed, .runtime cleaned)"
