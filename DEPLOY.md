# Download & Deploy Guide

This guide provides an explicit **Starting Point** (download & prerequisites) through **Ending Point** (clean stop & uninstall) for running **Optimus-Prime** strictly on loopback (`127.0.0.1`).

> [!IMPORTANT]
> **Security scope:** Optimus-Prime binds to `127.0.0.1` only. Do **not** expose this service directly to the public internet or place it behind an unauthenticated reverse proxy.

## 1. Starting Point — Download & Prerequisites

Requires **Git** and **Python 3.12+**.

```powershell
git clone https://github.com/dewangannitin858-create/Optimus-Prime.git
cd Optimus-Prime
git checkout v0.3.0   # once tagged (previous tagged release is v0.2.0; or stay on main)
python --version      # must report 3.12 or newer
```

Create and activate a local virtual environment (recommended):

- **Windows (PowerShell):**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  ```
- **Linux / macOS (POSIX shell):**
  ```sh
  python3 -m venv .venv
  . .venv/bin/activate
  ```

## 2. Install & Configure

```powershell
python -m pip install -e ".[dev]"
```

**Upgrading an existing editable install from `0.1.0`:** If `optimus-prime --sbom` still reports `0.1.0`, refresh local metadata offline (requires `setuptools==80.9.0`):

```powershell
python -m pip install --no-deps --no-build-isolation -e .
```

### Runtime Bearer Token (Never Committed)

- If `OPTIMUS_PRIME_API_TOKEN` is **not** set, `scripts/deploy.ps1` and `scripts/deploy.sh` generate a fresh CSPRNG URL-safe token strictly in memory, pass it only via environment variable (never argv or disk), verify auth, and clear it from the parent shell.
- To run your own authenticated probes afterward, set a CSPRNG token in your shell session before deploying:
  ```powershell
  $env:OPTIMUS_PRIME_API_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(36))"
  ```

### Policy-as-Code (`policies/security-limits.toml`)

All numeric/boolean hardening limits (`max_body_bytes`, `max_concurrent_requests`, `handler_timeout_seconds`, `request_queue_size`, `loopback_only = true`, rate-limit defaults, anomaly thresholds, and scan ceilings) are validated fail-closed by [`load_security_policy()`](packages/optimus-prime-doctor/src/optimus_prime_doctor/policy.py). Tampered values exceeding hard ceilings, unknown keys, symlinks, or `loopback_only = false` are rejected before startup.

### Hosted Showcase Live Telemetry (Optional — Vercel + Upstash Redis)

The static showcase can optionally use same-origin anonymous aggregate counters:

- Vercel **Root Directory:** `site`
- Vercel **Framework Preset:** `Other`
- Vercel **Build Command:** empty
- Environment variable: `UPSTASH_REDIS_REST_URL`
- Environment variable: `UPSTASH_REDIS_REST_TOKEN`

Do not commit either value or add a `.env` file. Without the variables, `GET /api/telemetry` returns `503` and the HUD silently switches to local telemetry. Local `file://`, `localhost`, and `127.0.0.1` use local browser counters only. The endpoint stores only three integer counters and the last five UTC-minute sanitized rule events.

The basic burst guard is in-memory per Vercel serverless instance: it permits 60 POST requests per rolling 10-second instance window, then returns `429` for 10 seconds. It does not persist an IP or User-Agent, and the limit is not a distributed guarantee across every instance.

## 3. Deploy / Start

- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1
  ```
  *(Optional parameters: `-Port 8765`, `-PolicyPath policies/security-limits.toml`, `-UseExistingPython`.)*
- **Linux / macOS (POSIX shell):**
  ```sh
  ./scripts/deploy.sh
  ```
  *(Optional positional args: `./scripts/deploy.sh 8765 policies/security-limits.toml`.)*
- **Makefile (POSIX):**
  ```sh
  make deploy
  ```

Deployment writes non-secret process metadata only (`pid`, `host`, `port`, `started_at`) to gitignored `.runtime/server.json`. **No bearer token is stored on disk.**

## 4. Verify It Actually Works

Run the bundled verifier (runs `compileall`, `pytest`, Bandit if installed, `--audit-containers`, `--sbom`, and live checks against `.runtime/server.json`):

- **Windows:** `powershell -ExecutionPolicy Bypass -File scripts\verify.ps1`
- **Linux / macOS:** `./scripts/verify.sh` (or `make verify`)

### Direct Loopback Smoke Checks

Replace `<PORT>` with the port printed by `deploy`:

```powershell
# Unauthenticated request MUST return 401
python -c "import http.client; c=http.client.HTTPConnection('127.0.0.1', <PORT>, timeout=3); c.request('POST', '/v1/status', body=b'{}'); r=c.getresponse(); print(r.status, r.read()); c.close()"

# Authenticated request (uses OPTIMUS_PRIME_API_TOKEN env var) MUST return 200
python -c "import http.client, os; c=http.client.HTTPConnection('127.0.0.1', <PORT>, timeout=3); c.request('POST', '/v1/status', body=b'{}', headers={'Authorization': 'Bearer ' + os.environ['OPTIMUS_PRIME_API_TOKEN'], 'Content-Type': 'application/json'}); r=c.getresponse(); print(r.status, r.read()); c.close()"
```

### Offline Defensive CLI Checks

```powershell
optimus-prime --audit-containers
optimus-prime --sbom
optimus-prime --analyze-events path\to\events.jsonl
optimus-prime --export-report reports\optimus-report.html
```

`--export-report` generates a zero-network, strict-CSP (`default-src 'none'; script-src 'self'; style-src 'self';`) static HTML dashboard using `textContent` rendering only (never `innerHTML`).

## 5. Ending Point — Stop, Confirm Closed & Uninstall

Stop only the recorded Optimus-Prime Python PID, verify the TCP port is closed, and clean `.runtime/`:

- **Windows:** `powershell -ExecutionPolicy Bypass -File scripts\stop.ps1`
- **Linux / macOS:** `./scripts/stop.sh` (or `make stop`)

Confirm cleanup:
- `stop` verifies the process name is Python before stopping it and fails if the port stays open.
- `.runtime/server.json` and the empty `.runtime/` directory are removed.
- Clear any session token variable (`Remove-Item Env:OPTIMUS_PRIME_API_TOKEN -ErrorAction SilentlyContinue` or `unset OPTIMUS_PRIME_API_TOKEN`).

Full local uninstall:

```powershell
deactivate                  # if .venv is active
Remove-Item -Recurse .venv, reports -ErrorAction SilentlyContinue
```

*(On Linux/macOS: `deactivate` then `rm -rf .venv reports`.)*

## 6. Production & Security Caveats

- **Loopback-only (`127.0.0.1`):** Do not bind or proxy publicly without independent architecture review and third-party penetration testing.
- **`DOCKER-003` (medium):** `packages/optimus-prime-sandbox/Dockerfile` uses `python:3.12.10-slim` without an immutable `@sha256:` digest pin.
- **Static-only container checks:** Live Linux Docker execution has not been performed yet.
- **Dry-run & inert boundaries:** `containment_node` / `auto_patcher_node` remain locked to `dry_run=True`, `DEEP`/`EXTREME` remain inert stubs, and `SCAN_DEFAULT_CREDS` returns `not_executed`.
- **Deferred native languages:** Compiled languages (Rust/Go/C) are intentionally deferred until CI cross-compilation toolchains are configured, avoiding uncompiled stubs.
