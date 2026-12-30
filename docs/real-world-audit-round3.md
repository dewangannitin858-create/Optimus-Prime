# Optimus-Prime: Round 3 Real-World AppSec Audit Report

- **Date:** 2026-12-30
- **Scope:** Strictly `D:\Optimus-Prime` and ephemeral loopback (`127.0.0.1`) sockets only
- **Environment:** Windows, Python `3.12.10`, `bandit 1.9.4`, `pip-audit 2.10.1`, `pytest 9.2.0`
- **Artifacts:** Temporary live TCP and tamper-drill script was executed inside the workspace and deleted immediately after verification (`TEMP_DELETED=True`).

## 1. Industry Scanner Results

### Bandit (`packages/`)

| Command | Result | LOC Scanned | Skipped / `#nosec` |
| --- | --- | --- | --- |
| `python -m bandit -r packages -ll -ii` (pre-fix) | **0 Medium, 0 High** (exit `0`) | 1,508 | 0 / 0 |
| `python -m bandit -r packages -ll -ii` (post-fix) | **0 Medium, 0 High** (exit `0`) | 1,511 | 0 / 0 |
| `python -m bandit -r packages -f txt -q` (all severities) | **4 Low / High-confidence** (exit `1`) | 1,508 | 0 / 0 |

Exact Low-severity informational findings (no code change required; reviewed as acceptable):

| File & Line | Rule | CWE | Triage |
| --- | --- | --- | --- |
| `packages/optimus-prime-cli/src/optimus_prime_cli/diagnostics.py:7` | `B404` (`import subprocess`) | CWE-78 | Standard library import for read-only firewall check. |
| `packages/optimus-prime-cli/src/optimus_prime_cli/diagnostics.py:99` | `B603` (`subprocess.run`) | CWE-78 | No `shell=True`; fixed OS command allowlist with `timeout=3` and bounded output. |
| `packages/optimus-prime-doctor/src/optimus_prime_doctor/doctor.py:8` | `B404` (`import subprocess`) | CWE-78 | Standard library import for read-only process listing fallback. |
| `packages/optimus-prime-doctor/src/optimus_prime_doctor/doctor.py:70` | `B603` (`subprocess.run`) | CWE-78 | No `shell=True`; fixed `tasklist`/`ps` argv list with `timeout=5`. |

### `pip-audit` (`python -m pip_audit`)

- Ran against the **shared global Python `3.12.10` environment** (exit `1`).
- **Reported:** **307 known vulnerabilities across 18 global packages** not declared by Optimus-Prime:
  `aider-chat`, `aiohttp`, `anyio`, `certifi`, `diskcache`, `filelock`, `fsspec`, `gitpython`, `litellm`, `multidict`, `orjson`, `pillow`, `pygments`, `python-dotenv`, `requests`, `soupsieve`, `starlette`, `urllib3`.
- **Optimus-Prime declared dependencies (`PyYAML==6.0.3`, `pytest==9.2.0`, `setuptools==80.9.0`):** **0** appeared in the vulnerable package list.
- **Skipped (not on PyPI):** `optimus-prime (0.1.0)` and unrelated local package `beesecure-platform (0.1.0)`.
- **Note:** Example advisories in the shared global environment include `PYSEC-2026-2335`/`2336` (`aider-chat`), `PYSEC-2026-237` (`aiohttp`), `PYSEC-2026-4320` (`certifi`), `CVE-2026-112910` (`filelock`), `GHSA-69x8-hrgq-fjj8` (`litellm`), `GHSA-78g4-xqwv-q3g8` (`pillow`), and `PYSEC-2026-2275` (`requests`). Future release audits should run inside a clean isolated Python `3.12` virtual environment so unrelated global packages do not pollute results.

## 2. Real Finding Caught & Remediated

### Finding R3-01 (Medium): Malformed HTTP/0.9 CRLF Request Line Suppressed Status Line & Security Headers

- **Location:** `packages/optimus-prime-server/src/optimus_prime_server/api.py` (`RequestHandler._send`)
- **Evidence (pre-fix raw TCP):** Sending `POST /v1/status\r\nX-Injected: yes HTTP/1.1\r\n...` over a real TCP socket caused `BaseHTTPRequestHandler.parse_request()` to leave `self.request_version == "HTTP/0.9"`. Stdlib `send_response_only()`, `send_header()`, and `end_headers()` silently omit HTTP framing and headers when `request_version == "HTTP/0.9"`, so the server wrote bare JSON `{"error": "invalid_request"}` with no HTTP status line and none of `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, or `X-Content-Type-Options: nosniff`.
- **Fix:** In `RequestHandler._send()`, when `self.request_version == "HTTP/0.9"`, upgrade `self.request_version` to `self.protocol_version` (`HTTP/1.0`) and set `self.close_connection = True` before emitting status line and headers.
- **Regression test:** Added `tests/test_server.py::test_malformed_http09_crlf_request_emits_status_and_security_headers`.
- **Re-verification (post-fix raw TCP):** Returned `HTTP/1.0 400`, JSON `{"error": "invalid_request"}`, all 4 security headers present, and no `X-Injected` header, banner, path, or traceback.

## 3. Live Loopback TCP Attack & Stress Test (No Mocks)

Real raw TCP sockets against `optimus_prime_server.create_server()` on ephemeral `127.0.0.1` ports:

| Test Case | Expected | Baseline | Post-Fix | Notes |
| --- | --- | --- | --- | --- |
| `valid_baseline` | `200` | PASS (`200`) | PASS (`200`) | Valid Bearer token, all headers OK |
| `missing_auth` | `401` | PASS (`401`) | PASS (`401`) | Failed closed |
| `wrong_bearer_token` | `401` | PASS (`401`) | PASS (`401`) | Failed closed |
| `empty_bearer` | `401` | PASS (`401`) | PASS (`401`) | Failed closed |
| `basic_scheme` | `401` | PASS (`401`) | PASS (`401`) | Failed closed |
| `whitespace_auth` | `401` | PASS (`401`) | PASS (`401`) | Failed closed |
| `non_ascii_bearer` | `401` | PASS (`401`) | PASS (`401`) | Raw UTF-8 `Bearer \u2603` failed closed |
| `duplicate_auth_headers` | `401` | PASS (`401`) | PASS (`401`) | Rejected duplicate header |
| `oversized_body_5000b` | `413` | PASS (`413`) | PASS (`413`) | Exceeds `4096` byte cap |
| `missing_content_length` | `400` | PASS (`400`) | PASS (`400`) | Rejected cleanly |
| `negative_content_length` | `413` | PASS (`413`) | PASS (`413`) | Rejected cleanly (fails closed; `400` would also be valid semantics) |
| `non_numeric_content_length` | `400` | PASS (`400`) | PASS (`400`) | Rejected cleanly |
| `traversal_encoded` (`/%2e%2e/%2e%2e/etc/passwd`) | `404` | PASS (`404`) | PASS (`404`) | No path reflection |
| `traversal_raw` (`/../../private`) | `404` | PASS (`404`) | PASS (`404`) | No path reflection |
| `traversal_query` (`/v1/status?next=../../etc/passwd`) | `404` | PASS (`404`) | PASS (`404`) | No path reflection |
| `crlf_header_probe` | `200` | PASS (`200`) | PASS (`200`) | `X-Injected` not reflected |
| `crlf_request_line` (`POST /v1/status\r\nX-Injected:...`) | `400`/`404`/`405` | **FAIL (raw JSON, no HTTP headers)** | **PASS (`400`)** | Fixed by R3-01 |
| `method_PUT` | `405` | PASS (`405`) | PASS (`405`) | All headers present |
| `method_DELETE` | `405` | PASS (`405`) | PASS (`405`) | All headers present |
| `method_TRACE` | `405` | PASS (`405`) | PASS (`405`) | All headers present |
| `method_GET` | `405` | PASS (`405`) | PASS (`405`) | All headers present |
| `method_PATCH` | `405` | PASS (`405`) | PASS (`405`) | All headers present |
| `method_OPTIONS` | `405` | PASS (`405`) | PASS (`405`) | All headers present |
| `deep_json_1200` | `400` | PASS (`400`) | PASS (`400`) | Recursion error caught |
| `duplicate_json_key` | `400` | PASS (`400`) | PASS (`400`) | Rejected by `_unique_json_object` |
| `burst_flood_25_spoofed_ip` | `5×200`, `20×429` | PASS (`5×200`, `20×429`) | PASS (`5×200`, `20×429`) | Rotating `X-Forwarded-For` / `X-Real-IP` ignored; zero crashes |

Every post-fix response carried `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff` with **0** `Traceback`, path (`D:\`, `C:\`, `etc/passwd`), `Optimus-Prime`, or `BaseHTTP` leaks (`header_issues: []`).

## 4. Real Tamper Drill (`tempfile.TemporaryDirectory()`)

Executed strictly in a temporary directory mirroring the 6 critical repository files:

- **Supply-chain manifest (`optimus-prime --sbom` -> `verify_supply_chain_manifest`):**
  - Clean state: `{"ok": true, "modified": [], "missing": [], "added": []}`
  - After 1-byte modification to `pyproject.toml` and deletion of `lab/docker-compose.lab.yml`:
    `{"ok": false, "modified": ["pyproject.toml"], "missing": ["lab/docker-compose.lab.yml"], "added": []}`
- **Hash-chained audit log + simulated off-host checkpoint (`record_count: 3`, `head_sha256: "bbdb06bab8984c5f6c60a38cd367df3357d0500becf34a7cc3e91e9a36a9166f"`):**
  - Clean state: `verify_audit_log() == True`, `verify_audit_checkpoint() == True`
  - After full local rewrite (unlinked log, 3 forged valid-chain records written):
    `verify_audit_log() == True` (self-consistent chain), **`verify_audit_checkpoint() == False`** (off-host checkpoint caught the rewrite).

## 5. Remaining Real-World Gaps

- **No live Linux Docker run yet:** Sandbox (`packages/optimus-prime-sandbox/`) and lab Compose (`lab/docker-compose.lab.yml`) configs are statically verified only; runtime enforcement on a disposable Linux Docker host has not been executed.
- **Remediation & advanced levels intentionally locked:** `containment_node` and `auto_patcher_node` remain locked to `dry_run=True`, `DEEP`/`EXTREME` remain inert stubs, and `SCAN_DEFAULT_CREDS` returns `not_executed`.
- **No endpoint daemon or anomaly detector yet:** `v0.1.0` provides on-demand CLI/library primitives and a minimal `POST /v1/status` API — not a persistent sensor daemon, centralized collector, or runtime anomaly detection engine.
- **Supply-chain follow-ups:** Dependencies are version-pinned rather than hash-locked, `--sbom` is a local integrity manifest rather than a signed external CycloneDX/SPDX SBOM, and `python:3.12.10-slim` is not digest-pinned.
- **Clean-venv vulnerability auditing:** Run `pip-audit` in an isolated Python `3.12` venv (not a shared global environment) during CI/release checks.
- **Independent pentesting:** Third-party penetration testing remains required before production or high-assurance claims.
