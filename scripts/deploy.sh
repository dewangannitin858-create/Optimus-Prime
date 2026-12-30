#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd -- "${REPO_ROOT}"

PORT="${1:-0}"
POLICY_PATH="${2:-policies/security-limits.toml}"

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_EXE="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_EXE="$(command -v python3 || command -v python)"
fi

"${PYTHON_EXE}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)'
"${PYTHON_EXE}" -c 'import sys; from optimus_prime_doctor import load_security_policy; p = load_security_policy(sys.argv[1]); print("Policy OK: max_concurrent=" + str(p.max_concurrent_requests))' "${REPO_ROOT}/${POLICY_PATH}"
"${PYTHON_EXE}" -m optimus_prime_cli --audit-containers >/dev/null
"${PYTHON_EXE}" -m optimus_prime_cli --sbom >/dev/null

RUNTIME_DIR="${REPO_ROOT}/.runtime"
STATE_FILE="${RUNTIME_DIR}/server.json"
if [[ -f "${STATE_FILE}" ]]; then
  echo "Existing runtime state found at .runtime/server.json. Run ./scripts/stop.sh first." >&2
  exit 1
fi

if [[ "${PORT}" == "0" ]]; then
  PORT="$("${PYTHON_EXE}" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
elif ! [[ "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1024 || PORT > 65535 )); then
  echo "Port must be 0 (ephemeral) or between 1024 and 65535." >&2
  exit 1
fi

GENERATED_VALUE=0
if [[ -z "${OPTIMUS_PRIME_API_TOKEN:-}" ]]; then
  OPTIMUS_PRIME_API_TOKEN="$("${PYTHON_EXE}" -c 'import secrets; print(secrets.token_urlsafe(36))')"
  export OPTIMUS_PRIME_API_TOKEN
  GENERATED_VALUE=1
fi

mkdir -p -- "${RUNTIME_DIR}"

"${PYTHON_EXE}" "${REPO_ROOT}/scripts/serve_loopback.py" "${PORT}" "${REPO_ROOT}/${POLICY_PATH}" >/dev/null 2>&1 &
SERVER_PID="$!"

READY=0
for _ in $(seq 1 30); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "Optimus-Prime server exited unexpectedly." >&2
    exit 1
  fi
  if "${PYTHON_EXE}" -c 'import socket, sys; s=socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5); s.close()' "${PORT}" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.1
done

if [[ "${READY}" -ne 1 ]]; then
  kill "${SERVER_PID}" 2>/dev/null || true
  echo "Server did not begin listening on 127.0.0.1:${PORT}." >&2
  exit 1
fi

"${PYTHON_EXE}" - "${PORT}" <<'PY'
import http.client, json, os, sys
port = int(sys.argv[1])
auth_hdr = os.environ.get("OPTIMUS_PRIME_API_TOKEN", "")
c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c1.request("POST", "/v1/status", body=b"{}", headers={"Content-Type": "application/json"})
r1 = c1.getresponse(); r1.read(); c1.close()
assert r1.status == 401, f"expected 401, got {r1.status}"
c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c2.request("POST", "/v1/status", body=b"{}", headers={"Authorization": "Bearer " + auth_hdr, "Content-Type": "application/json"})
r2 = c2.getresponse(); body = json.loads(r2.read().decode("utf-8")); c2.close()
assert r2.status == 200 and body.get("read_only") is True, f"expected 200, got {r2.status}"
print(f"Smoke OK: unauth={r1.status} auth={r2.status} read_only={body.get('read_only')}")
PY

if [[ "${GENERATED_VALUE}" -eq 1 ]]; then
  unset OPTIMUS_PRIME_API_TOKEN
fi

"${PYTHON_EXE}" -c 'import datetime, json, sys; print(json.dumps({"pid": int(sys.argv[1]), "host": "127.0.0.1", "port": int(sys.argv[2]), "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}))' "${SERVER_PID}" "${PORT}" > "${STATE_FILE}"

echo "Status: RUNNING on http://127.0.0.1:${PORT} (PID ${SERVER_PID})"
echo "State:  .runtime/server.json (no bearer token stored on disk)"
