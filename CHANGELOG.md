<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="180" />
</p>

# Changelog

All notable changes to **Optimus-Prime** will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added a curved, bottom-right OLED-style telemetry HUD to `site/` with minimize/expand state, mobile layout, live polling, and local/offline fallback.
- Added optional same-origin `site/api/telemetry.js` Vercel telemetry backed by Upstash Redis; it stores only three integer counters and the five newest UTC-minute sanitized rule events.
- Added strict event and endpoint allowlists, same-origin CSP `connect-src 'self'`, JSON size limits, method/content-type validation, and basic in-memory burst limiting.
- Expanded static privacy/security tests and documentation to distinguish the zero-telemetry loopback Python core from the hosted showcase's optional anonymous aggregate counters.

## [0.3.0] - 2027-01-01

Release bundling Round 7 polyglot hardening, cross-platform loopback lifecycle scripts, offline static reporting, CI shell-script checks, and evaluator documentation. All checks remain loopback-only and read-only, `containment_node` / `auto_patcher_node` remain locked to `dry_run=True`, and `DEEP` / `EXTREME` remain inert stubs.

### Added

- **Policy-as-Code (`policies/security-limits.toml`):** Stdlib `tomllib` loader `optimus_prime_doctor.policy` (`SecurityPolicy`, `DEFAULT_SECURITY_POLICY`, `load_security_policy`) enforcing hard ceilings, `loopback_only = true`, strict schema validation, and symlink/hard-link/size/UTF-8 rejection.
- **Cross-platform deployment lifecycle & task runner:** Windows (`scripts/deploy.ps1`, `scripts/verify.ps1`, `scripts/stop.ps1`), POSIX (`scripts/deploy.sh`, `scripts/verify.sh`, `scripts/stop.sh`), shared loopback launcher (`scripts/serve_loopback.py`), standardized `Makefile`, `.gitignore` rule for `.runtime/`, and end-to-end `DEPLOY.md`.
- **Offline strict-CSP static report viewer (`--export-report PATH`):** `assets/report-template.html`, `assets/report.css`, `assets/report.js`, and `optimus_prime_doctor.report_export` (`export_static_report`, `render_static_report_html`) using `default-src 'none'; script-src 'self'; style-src 'self';`, `textContent`-only DOM rendering, JSON HTML-escaping, and control-character stripping.
- **Round 7 adversarial suite & reports:** Added `tests/test_cyber_arena_round7.py` (`R7-001`–`R7-013`, bringing total to `270` passing tests), `docs/cyber-arena-round7.md`, and the one-page reviewer guide `docs/evaluator-guide.md`.
- **CI shell-script verification:** Added `bash -n scripts/*.sh` and LF-only (`\r`-free) check in `.github/workflows/ci.yml` without adding new GitHub Actions or weakening SHA pins/`permissions: contents: read`.
- **Package metadata:** Added PEP 621 `authors` and `license` metadata matching `LICENSE` (`All Rights Reserved (Source-Available)`) in `pyproject.toml`.

### Fixed

- **Duplicate `Host` header acceptance (`R7-005`):** Rejected requests containing more than one `Host` header in `optimus_prime_server.api` with `400 {"error": "invalid_host_header"}` (RFC 9112 §7.2).
- **Windows drive-root ADS false positive (`R7-013`):** Updated `report_export._validate_output_path()` to permit a valid leading drive root (`C:\`) while still rejecting `:` in any other segment.
- **Bash `${VAR:-}` false positive in `--audit-containers`:** Refined `_ASSIGN_SECRET_RE` lookahead in `optimus_prime_doctor.container_audit` so parameter-expansion checks (`${OPTIMUS_PRIME_API_TOKEN:-}`) do not trigger `DB-002`.
- **PowerShell `Start-Process` quoting & argv token hygiene:** Replaced inline `-c` launcher with `scripts/serve_loopback.py` and moved smoke-probe bearer tokens from argv to ephemeral env var `OPTIMUS_PRIME_PROBE_TOKEN`.

### Known Limitations

- `DOCKER-003` (medium): `packages/optimus-prime-sandbox/Dockerfile` uses `python:3.12.10-slim` without an immutable `@sha256:` digest pin pending manual registry lookup on a Docker host.
- Container/Podman/DB-init checks are static-only until live Linux Docker execution is performed in an isolated VM.
- `--sbom` generates a local integrity manifest, not a signed external CycloneDX/SPDX SBOM, and dependencies are version-pinned rather than hash-locked.
- `containment_node` and `auto_patcher_node` remain locked to `dry_run=True`, `DEEP`/`EXTREME` remain inert stubs, and `SCAN_DEFAULT_CREDS` returns `not_executed`.
- Heuristic anomaly detection (`--analyze-events`) is not a replacement for a full EDR/SIEM, OS firewall, or persistent endpoint daemon.
- Independent third-party penetration testing remains required before production or high-assurance claims.

## [0.2.0] - 2026-12-30

Phase 2 hardening release (`v0.2.0`). All checks remain loopback-only and read-only, `containment_node` / `auto_patcher_node` remain locked to `dry_run=True`, and `DEEP` / `EXTREME` remain inert stubs.

### Added

- **Local-first supply-chain manifest (`--sbom`):** Stdlib-only `optimus_prime_doctor.sbom` (`generate_supply_chain_manifest`, `verify_supply_chain_manifest`) producing deterministic package metadata and SHA-256 digests of critical repository files with symlink/junction/hard-link confinement and `.env`/`private/`/`secrets/` exclusion.
- **Explainable behavioral anomaly detector (`--analyze-events PATH`):** Stdlib-only `optimus_prime_doctor.anomaly` (`shannon_entropy`, `BehavioralBaseline`, `AnomalyDetector`, `analyze_jsonl_events`, `record_anomaly_alert`) with bounded, link-safe JSONL analysis and hash-chained alert logging. Heuristic detection is not a replacement for a full EDR/SIEM or live Linux kernel isolation.
- **Static container, Podman gateway & DB-init policy auditor (`--audit-containers [PATH]`):** Stdlib-only `optimus_prime_doctor.container_audit` (`audit_containers`) checking Dockerfiles, Compose/Podman/gateway YAML & TOML, and DB-init SQL/shell/`pg_hba.conf` files with redacted snippets and strict root/link/size confinement.
- **Concurrent connection cap (`optimus-prime-server`):** Added `max_concurrent_requests: int = 32` backed by `threading.BoundedSemaphore`, returning HTTP `503 Service Unavailable` (`{"error": "server_busy"}`) with mandatory security headers and zero leaked slots.
- **Expanded ReDoS-safe deception redaction (`optimus-prime-deception`):** Linear-time redaction for JWT-like `eyJ...` tokens, `Cookie`/`Set-Cookie` headers, sensitive URL query parameters, credential prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`), UNC paths, and sensitive Linux paths (`/etc`, `/home`, `/root`).
- **Round 3–6 audits & regression suites:** Added `tests/test_supply_chain.py`, `tests/test_cyber_arena.py` (`ARENA-001`–`ARENA-035`), `tests/test_cyber_arena_round5.py`, `tests/test_container_audit.py`, `docs/local-verification.md`, `docs/real-world-audit-round3.md`, `docs/cyber-arena-round4.md`, and `docs/cyber-arena-round5.md`.

### Fixed

- **Malformed HTTP/0.9 CRLF header suppression (Round 3, `R3-01`):** `RequestHandler._send()` upgrades `HTTP/0.9` to `self.protocol_version` (`HTTP/1.0`) and closes the connection so malformed CRLF request lines always emit an HTTP status line and mandatory security headers.
- **HTTP framing, Slowloris timeout, and deception redaction gaps (Round 4):** Added `RequestHandler.timeout = 2.0`, `_HardenedHTTPServer.handle_error()`, `Transfer-Encoding` smuggling rejection (`400`), negative `Content-Length` (`400`), truncated body rejection (`400`), and `Basic` credential / forward-slash Windows path redaction.
- **Linux TCP `RST` and accept-backlog hardening:** Raised `_HardenedHTTPServer.request_queue_size` from `5` to `min(128, max(64, max_concurrent_requests * 2))`, added `Connection: close`, `wfile.flush()`, cross-platform non-blocking bounded request draining (`_drain_buffered_nonblocking`), and a single bounded lazy daemon reaper for `503` half-closed rejections.
- **Type signature alignment & CI concurrency:** Aligned `_NoRedirect.redirect_request` override and test opener/redirect signatures; added top-level `concurrency` (`cancel-in-progress: true`) in `.github/workflows/ci.yml` while preserving SHA pins and `permissions: contents: read`.

### Known Limitations

- Sandbox and lab Compose configurations are statically audited only; live Linux Docker execution has not been performed yet.
- Dependencies are version-pinned rather than hash-locked, `--sbom` is a local integrity manifest rather than a signed external CycloneDX/SPDX SBOM, and `packages/optimus-prime-sandbox/Dockerfile` (`python:3.12.10-slim`) is not yet digest-pinned (`DOCKER-003` medium finding).
- Heuristic anomaly detection (`--analyze-events`) is not a replacement for a full EDR/SIEM or OS-level kernel isolation.
- `DEEP`/`EXTREME` remain inert stubs, `containment_node`/`auto_patcher_node` remain locked to `dry_run=True`, `SCAN_DEFAULT_CREDS` returns `not_executed`, and independent third-party penetration testing remains required before production claims.

## [0.1.0] - 2026-12-30

Initial public defensive foundation (`v0.1.0`). All diagnostics are loopback-only and read-only; containment and patch-planning interfaces remain locked to `dry_run=True`; `DEEP` and `EXTREME` remain inert stubs.

### Added

- **Modular 8-package workspace (`optimus-prime-*` / `optimus_prime_*`):**
  - `optimus-prime-cli`: Loopback-only, read-only CLI (`optimus-prime`) supporting `--playbook`, `--host`, `--ssl-host`, and `--json`. Covers `AUDIT_PORTS` (fixed TCP set), `CHECK_SSL` (TLS 1.2/1.3), and `VERIFY_FIREWALL`; `SCAN_DEFAULT_CREDS` returns `not_executed`.
  - `optimus-prime-skillogy`: Hardened YAML playbook loader and inert `DEEP`/`EXTREME` interface stubs.
  - `optimus-prime-langgraph`: Allowlisted graph config (`multitask_strategy: "interrupt"`), JSON-bounded `sentinel_agent_node`, and `containment_node`/`auto_patcher_node` locked to `dry_run=True` with `side_effects_performed=False`.
  - `optimus-prime-litellm`: Local-only `OllamaRouter` restricted to loopback HTTP `http://127.0.0.1:11434` (no IPv4-mapped IPv6, proxy discovery and redirects disabled, 2s timeout, 1 MB response cap, zero remote fallback or telemetry).
  - `optimus-prime-server`: Loopback-only HTTP API (`POST /v1/status`) with URL-safe high-entropy `Bearer` token checks (`hmac.compare_digest`), duplicate-header rejection, per-peer rate limiting, body/JSON depth limits, and defensive response headers (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
  - `optimus-prime-deception`: In-process `DecoyResponder` and thread-safe, rate-limited `TarpitLogger` with credential/path redaction and control-character sanitization (no sockets opened).
  - `optimus-prime-doctor`: Read-only startup/process inspection, root-confined SHA-256 baselines (64 MiB ceiling, symlink/junction/hard-link rejection), and canonical SHA-256 hash-chained audit logs (`audit_log.py`) with external checkpoint (`record_count` + `head_sha256`) export and verification.
  - `optimus-prime-sandbox`: Hardened `Dockerfile`, `docker-compose.yml`, and `.dockerignore` (non-root `10001:10001`, read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, `network_mode: none`, CPU/memory/PID caps, `noexec,nosuid` tmpfs).
- **Hardened YAML loader & playbook (`playbooks/normal-audit.yaml`):** 64 KiB bounded reads, symlink/junction/identity checks, path-traversal and Windows ADS/trailing dot-space rejection, `yaml.SafeLoader` parsing, merge-key and duplicate-key rejection, and strict schema validation.
- **Adversarial verification suite:** 100 isolated adversarial tests (`ATK-001`–`ATK-100`) plus AST-aware source hygiene checks covering aliased dynamic execution and secret patterns (`185` total passing tests, `0` failed, `0` skipped on Python `3.12+`).
- **CI, security policy, and lab blueprint:** Least-privilege, SHA-pinned GitHub Actions workflow (`.github/workflows/ci.yml`), `SECURITY.md`, Round 1 and Round 2 hardening reports (`docs/red-vs-blue-report.md`, `docs/red-vs-blue-round2-report.md`), and the air-gapped lab blueprint (`lab/docker-compose.lab.yml`, `docs/red-vs-blue-lab-guide.md`).
- **Governance & contributor documentation:** `CHANGELOG.md`, `playbooks/README.md`, `.github/pull_request_template.md`, `.github/ISSUE_TEMPLATE/bug_report.md`, `.github/ISSUE_TEMPLATE/feature_request.md`, and `.gitignore` coverage for `private/`.

### Security

- Enforced exact version pins in `pyproject.toml` (`PyYAML==6.0.3`, `pytest==9.2.0`, `setuptools==80.9.0`) and Python `>=3.12` compatibility.
- Locked all graph remediation nodes to `dry_run=True` and required `multitask_strategy: "interrupt"`.
- Blocked IPv6 zone identifiers, non-loopback/mapped loopback bypasses, non-ASCII/duplicate `Authorization` headers, hard-linked baseline files, and credential/path leakage in deception logs.

### Known Limitations

- Sandbox and lab Compose configurations are statically audited only; live Docker runtime execution on Linux has not been performed yet.
- Dependencies are not yet hash-locked or accompanied by a signed SBOM, and the sandbox base image tag (`python:3.12.10-slim`) is not digest-pinned.
- Audit checkpoints detect full-log rewrites only when the trusted checkpoint is stored independently off-host.
- `DEEP` and `EXTREME` interfaces remain inert stubs, and `SCAN_DEFAULT_CREDS` returns `not_executed`.
- Independent third-party penetration testing is still required before production or high-assurance claims.
