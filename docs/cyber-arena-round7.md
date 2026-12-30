# Optimus-Prime: Round 7 Cyber Arena Report (`v0.3.0` Prep)

- **Date:** 2026-12-30
- **Scope:** Strictly `D:\Optimus-Prime`, ephemeral loopback (`127.0.0.1`), and `tempfile.TemporaryDirectory()` only
- **Harness:** [`tests/test_cyber_arena_round7.py`](../tests/test_cyber_arena_round7.py) (`21` collected pytest cases: `R7-001`–`R7-013`)
- **Dependencies:** Python `3.12.10` stdlib + native OS scripts (`PowerShell`, `Bash`, `Make`, `HTML/CSS/JS`, `TOML`) — zero new third-party dependencies

## 1. Before-Fix vs. After-Fix Scorecard

| Status | Before Fix | After Fix | Details |
| --- | ---: | ---: | --- |
| `BLOCKED` | 19 | **21** | All vectors cleanly defended |
| `BYPASSED` | 1 | **0** | `R7-005` — duplicate `Host` headers returned `200 OK` |
| `MISMATCH` | 1 | **0** | `R7-013` — Windows drive root (`C:\`) falsely tripped ADS check |
| **Total cases** | **21** | **21** | `pytest tests/test_cyber_arena_round7.py -v`: `21 passed in 5.91s` |

## 2. Real Fixes Applied

1. **`packages/optimus-prime-server/src/optimus_prime_server/api.py` (`R7-005`):**
   - Rejected requests containing more than one `Host` header (`len(self.headers.get_all("Host", [])) > 1`) with `400 {"error": "invalid_host_header"}` (RFC 9112 §7.2).
2. **`packages/optimus-prime-doctor/src/optimus_prime_doctor/report_export.py` (`R7-013`):**
   - Fixed Windows ADS check so a valid leading drive root (`C:\`, `C:/`, `C:`) is permitted while `:` anywhere else (such as `report.html::$DATA`) remains strictly rejected.
3. **`scripts/deploy.ps1` (appsec hygiene review):**
   - Moved smoke-check bearer token passing from Python CLI argv to ephemeral environment variable `OPTIMUS_PRIME_PROBE_TOKEN` (popped immediately in Python and cleared in PowerShell `finally:`).
4. **`scripts/stop.sh`:**
   - Added explicit exit-non-zero check if the target loopback port remains open after stopping the recorded PID.

## 3. Vector-by-Vector Summary

| Vector ID | Surface | Attack / Check | Initial Result | Fix Applied | Final Result |
| --- | --- | --- | --- | --- | --- |
| `R7-001` | `policy.py` | Load repo `policies/security-limits.toml` defaults | `BLOCKED` | — | `BLOCKED` |
| `R7-002` (`×9`) | `policy.py` | Tampered bounds, `loopback_only=false`, `bool`-as-`int`, unknown key/section, `queue < concurrent`, `nan`, broken TOML | `BLOCKED` | — | `BLOCKED` |
| `R7-003` | `policy.py` | Symlink, oversized (`>64 KiB`), invalid UTF-8 policy file | `BLOCKED` | — | `BLOCKED` |
| `R7-004` | `api.py` | Mixed-case & whitespace header smuggling (`Content-Length : 2`, `TrAnSfEr-EnCoDiNg`) | `BLOCKED` | — | `BLOCKED` |
| `R7-005` | `api.py` | Duplicate `Host` headers (`127.0.0.1` + `evil.example`) | `BYPASSED` (`200 OK`) | Reject multiple `Host` headers with `400 invalid_host_header` | `BLOCKED` |
| `R7-006` | `api.py` | Absolute-form target (`POST http://evil.example/v1/status`) | `BLOCKED` (`404`) | — | `BLOCKED` |
| `R7-007` | `api.py` | Malformed `Transfer-Encoding` combos (`gzip`, `chunked, identity`, `identity`) | `BLOCKED` (`400`) | — | `BLOCKED` |
| `R7-008` | `api.py` | Invalid UTF-8 body (`\xff\xfe`) & overlong JSON keys (`2000`, `5000` bytes) | `BLOCKED` (`400`/`413`) | — | `BLOCKED` |
| `R7-009` | `api.py` | Repeated query params (`/v1/status?a=1&a=2`) | `BLOCKED` (`404`) | — | `BLOCKED` |
| `R7-010` | `api.py` | Simultaneous Slowloris + `429` + `503` burst & full slot recovery | `BLOCKED` | — | `BLOCKED` |
| `R7-011` | `scripts/*.ps1`, `*.sh` | Static safety scan (`Invoke-Expression`, `eval`, `curl\|sh`, `0.0.0.0`, unquoted `rm -rf`) | `BLOCKED` | — | `BLOCKED` |
| `R7-012` | `assets/report-*` | Strict CSP meta tag + zero DOM/network sinks (`innerHTML`, `eval`, `fetch`, external URLs) | `BLOCKED` | — | `BLOCKED` |
| `R7-013` | `report_export.py` + CLI | XSS/CRLF/ANSI/BiDi escaping, traversal, non-`.html`, symlink rejection | `MISMATCH` (`C:\` rejected as ADS) | Allow `target.drive` root at `parts[0]` only | `BLOCKED` |

## 4. Polyglot Scope Notes & Remaining Gaps

- **Deferred compiled languages:** Rust, Go, and C components are intentionally deferred until CI cross-compilation toolchains are configured, avoiding broken or uncompiled stubs.
- **Bash syntax validation note:** `bash` and `make` are not installed on this Windows host; `bash -n scripts/*.sh` should be executed on Linux/macOS or in CI.
- **Unchanged limitations:** `DOCKER-003` (unpinned `python:3.12.10-slim` digest), static-only Docker/Podman checks, local-only `--sbom` manifest (not signed CycloneDX/SPDX), `dry_run=True` remediation locks, inert `DEEP`/`EXTREME` stubs, heuristic-only `--analyze-events` (not a full EDR/SIEM), and pending third-party pentesting.
