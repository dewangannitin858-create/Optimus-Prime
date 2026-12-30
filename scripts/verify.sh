#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd -- "${REPO_ROOT}"

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_EXE="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON_EXE="$(command -v python3 || command -v python)"
fi

"${PYTHON_EXE}" -m compileall -q packages tests
if [[ "${SKIP_PYTEST:-0}" != "1" ]]; then
  "${PYTHON_EXE}" -m pytest -q
fi
if "${PYTHON_EXE}" -c 'import importlib.util; raise SystemExit(0 if importlib.util.find_spec("bandit") else 1)'; then
  "${PYTHON_EXE}" -m bandit -r packages -ll -ii -q
fi
"${PYTHON_EXE}" -m optimus_prime_cli --audit-containers >/dev/null
"${PYTHON_EXE}" -m optimus_prime_cli --sbom >/dev/null

STATE_FILE="${REPO_ROOT}/.runtime/server.json"
if [[ -f "${STATE_FILE}" ]]; then
  PORT="$("${PYTHON_EXE}" -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["port"])' "${STATE_FILE}")"
  "${PYTHON_EXE}" - "${PORT}" <<'PY'
import http.client, json, os, sys
port = int(sys.argv[1])
c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c1.request("POST", "/v1/status", body=b"{}", headers={"Content-Type": "application/json"})
r1 = c1.getresponse(); r1.read(); c1.close()
assert r1.status == 401
c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c2.request("GET", "/v1/status")
r2 = c2.getresponse(); r2.read(); c2.close()
assert r2.status == 405
msg = f"Live verify OK on 127.0.0.1:{port}: unauth={r1.status} get={r2.status}"
env_val = os.environ.get("OPTIMUS_PRIME_API_TOKEN", "")
if env_val:
    c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    c3.request("POST", "/v1/status", body=b"{}", headers={"Authorization": "Bearer " + env_val, "Content-Type": "application/json"})
    r3 = c3.getresponse(); body = json.loads(r3.read().decode("utf-8")); c3.close()
    assert r3.status == 200 and body.get("read_only") is True
    msg += f" auth={r3.status}"
print(msg)
PY
fi

echo "Verification OK."
