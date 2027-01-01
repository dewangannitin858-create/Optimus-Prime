<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="220" />
</p>

<h1 align="center">Optimus-Prime</h1>

<p align="center">
  A local-first, loopback-only defensive security diagnostics and hardening toolkit built with Python 3.12+ and minimal dependencies.
</p>

<p align="center">
  <a href="https://github.com/dewangannitin858-create/Optimus-Prime/actions/workflows/ci.yml"><img src="https://github.com/dewangannitin858-create/Optimus-Prime/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Version-v0.3.0-0969da" alt="Version v0.3.0" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.12+" /></a>
  <a href="docs/cyber-arena-round7.md"><img src="https://img.shields.io/badge/Tests-270%20passed-2ea44f" alt="Tests: 270 passed" /></a>
  <a href="docs/real-world-audit-round3.md"><img src="https://img.shields.io/badge/Bandit-0%20Medium%2FHigh-2ea44f" alt="Bandit: 0 Medium/High" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-All%20Rights%20Reserved-6e7781" alt="License: All Rights Reserved (Source-Available)" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="DEPLOY.md">Download &amp; Deploy</a> &bull;
  <a href="docs/evaluator-guide.md">Evaluator Guide</a> &bull;
  <a href="#cli-reference">CLI</a> &bull;
  <a href="#workspace-architecture">Architecture</a> &bull;
  <a href="#hardening-milestones--verification-reports">Security Reports</a> &bull;
  <a href="CONTRIBUTING.md">Contributing</a> &bull;
  <a href="SECURITY.md">Security Policy</a>
</p>

> [!IMPORTANT]
> **Status — `v0.3.0` (Static & Loopback-Verified Defensive Prototype):** Optimus-Prime is not production-certified software. Diagnostics are **loopback-only** and **read-only**, containment and auto-patcher nodes are locked to **`dry_run=True`** (even when approved), and `DEEP` / `EXTREME` interfaces are intentionally **inert stubs**. No telemetry, tracking, or external LLM fallback is configured.

## Overview

Optimus-Prime focuses on **local-first, stdlib-first defensive engineering**:

- **Strict local boundary:** CLI probes, the authenticated HTTP API, and local Ollama routing are confined to loopback (`127.0.0.1` / `::1`) with proxy discovery and redirects disabled.
- **Fail-closed parsing & file handling:** Playbooks, integrity baselines, audit logs, JSONL event files, SBOM manifests, and container configs enforce size bounds, canonical checks, and symlink/junction/hard-link rejection.
- **Minimal attack surface:** Runtime dependencies consist solely of Python `3.12+` stdlib and `PyYAML==6.0.3` (`pytest==9.2.0` for tests; `setuptools==80.9.0` for builds).
- **Tamper-evident accountability:** Canonical SHA-256 hash-chained audit logs detect in-place edits/deletions and catch full local rewrites when checked against an independently stored off-host checkpoint.

## Download & Deploy

See the full end-to-end **[Download & Deploy Guide (`DEPLOY.md`)](DEPLOY.md)** for Starting Point → Install → Verify → Stop:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1   # Start on 127.0.0.1 + smoke checks
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1   # Gates + live loopback checks
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1     # Stop PID + verify port closed
```

*(Linux/macOS: `./scripts/deploy.sh`, `./scripts/verify.sh`, `./scripts/stop.sh` — or `make deploy` / `make verify` / `make stop`.)*

## Quick Start

Requires **Python 3.12+**.

```powershell
git clone https://github.com/dewangannitin858-create/Optimus-Prime.git
cd Optimus-Prime
python -m pip install -e ".[dev]"
```

**Upgrading an existing editable install from `0.1.0`:** If `optimus-prime --sbom` still reports `0.1.0`, refresh local editable metadata with:

```powershell
python -m pip install --no-deps --no-build-isolation -e .
```

*(Requires `setuptools==80.9.0`; alternatively install cleanly into a fresh Python `3.12` virtual environment with `python -m pip install -e ".[dev]"`.)*

### Local Verification

```powershell
python -m compileall -q packages tests
pytest -v
python -m bandit -r packages -ll -ii
optimus-prime --audit-containers
```

Verified baseline on `v0.3.0`: **270 passed, 0 failed, 0 skipped** (`pytest -v`), **0 Medium/High** Bandit findings (`4` Low informational `B404`/`B603` findings reviewed in [Round 3 report](docs/real-world-audit-round3.md)).

## CLI Reference

Verified against [`optimus_prime_cli.__main__`](packages/optimus-prime-cli/src/optimus_prime_cli/__main__.py). All modes are read-only and write zero files.

| Flag | Default / Arg | Behavior |
| --- | --- | --- |
| `--help` (`-h`) | — | Show usage and exit. |
| `--playbook PLAYBOOK` | `normal-audit.yaml` | Load a validated YAML playbook resolved beneath `playbooks/` (see [`playbooks/README.md`](playbooks/README.md)). |
| `--host HOST` | `127.0.0.1` | Loopback-only target for `AUDIT_PORTS` and default for `CHECK_SSL`. |
| `--ssl-host SSL_HOST` | *(uses `--host`)* | Optional loopback-only override for `CHECK_SSL` (TLS 1.2/1.3). |
| `--json` | `False` | Emit structured JSON output for playbook audits (`--sbom`, `--analyze-events`, and `--audit-containers` always emit JSON). |
| `--sbom` | — | Print deterministic local supply-chain manifest (installed packages + SHA-256 digests of 6 critical repo files). |
| `--analyze-events PATH` | `PATH` | Run bounded, link-safe explainable anomaly analysis over a local JSONL event file. |
| `--audit-containers [PATH]` | `.` | Statically audit Dockerfiles, Compose/Podman/gateway YAML & TOML, and DB-init SQL/shell/`pg_hba.conf` files with redacted snippets. |
| `--export-report PATH` | `PATH` | Write an offline, strict-CSP, XSS-safe static HTML dashboard summarizing `--audit-containers` and `--sbom` data (requires `.html`). |

```powershell
optimus-prime --help
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1 --json
optimus-prime --sbom
optimus-prime --analyze-events path\to\events.jsonl
optimus-prime --audit-containers
```

## Workspace Architecture

### Packages (`packages/`)

| Package | Python Module | Role (`v0.3.0`) |
| --- | --- | --- |
| `packages/optimus-prime-cli` | `optimus_prime_cli` | Read-only loopback CLI (`optimus-prime`) for playbook audits, `--sbom`, `--analyze-events`, and `--audit-containers`. |
| `packages/optimus-prime-skillogy` | `optimus_prime_skillogy` | Hardened YAML playbook loader (64 KiB cap, traversal/ADS/link/duplicate/merge-key rejection) and inert `DEEP`/`EXTREME` stubs. |
| `packages/optimus-prime-langgraph` | `optimus_prime_langgraph` | Allowlisted graph config (`multitask_strategy: "interrupt"`), JSON-bounded `sentinel_agent_node`, and `dry_run=True` containment/auto-patcher nodes. |
| `packages/optimus-prime-litellm` | `optimus_prime_litellm` | Local-only `OllamaRouter` (`http://127.0.0.1:11434`, no IPv4-mapped IPv6, proxies and redirects disabled, 2s timeout, 1 MB cap, zero remote fallback). |
| `packages/optimus-prime-server` | `optimus_prime_server` | Loopback-only HTTP API (`POST /v1/status`) with entropy-checked `Bearer` auth (`compare_digest`), rate limiting, `max_concurrent_requests=32` (`503`), `2.0s` idle timeout, strict framing/smuggling checks, TCP `RST`-safe close, and mandatory security headers. |
| `packages/optimus-prime-deception` | `optimus_prime_deception` | In-process `DecoyResponder` and rate-limited `TarpitLogger` with linear-time ReDoS-safe secret/JWT/cookie/query/path redaction (opens no sockets). |
| `packages/optimus-prime-doctor` | `optimus_prime_doctor` | Host startup/process inspection, root-confined SHA-256 baselines, hash-chained audit logs + external checkpoints, `sbom.py`, `anomaly.py`, and `container_audit.py`. |
| `packages/optimus-prime-sandbox` | *(container config)* | Hardened `Dockerfile`, `docker-compose.yml`, and `.dockerignore` (non-root `10001:10001`, read-only root, `cap_drop: [ALL]`, `no-new-privileges`, `network_mode: none`, CPU/memory/PID caps, `noexec,nosuid` tmpfs). |

### Key Top-Level Folders

| Folder / File | Language | Contents |
| --- | --- | --- |
| `policies/` | TOML | Fail-closed hardening limits ([`security-limits.toml`](policies/security-limits.toml)) validated by `optimus_prime_doctor.policy`. |
| `scripts/` | PowerShell / Bash | Cross-platform start/verify/stop lifecycle scripts (`deploy.*`, `verify.*`, `stop.*`). |
| `Makefile` | Make | Standardized targets (`install`, `deploy`, `verify`, `stop`, `test`, `audit`, `report`, `clean`). |
| `assets/` | HTML / CSS / JS / JPG | Project logo and offline strict-CSP report viewer (`report-template.html`, `report.css`, `report.js`). |
| `playbooks/` | YAML | Bundled [`normal-audit.yaml`](playbooks/normal-audit.yaml) (`OPT-NORM-001`) and schema/safety docs ([`playbooks/README.md`](playbooks/README.md)). |
| `lab/` | YAML | Internal-only air-gapped Compose blueprint ([`lab/docker-compose.lab.yml`](lab/docker-compose.lab.yml); no published ports, host mounts, or Docker socket). |
| `docs/` | Markdown | Verification runbook, air-gapped lab guide, and Round 1–7 hardening/audit reports. |
| `tests/` | Python | `270` pytest checks including `ATK-001`–`ATK-100`, `ARENA-001`–`ARENA-035`, `R7-001`–`R7-013`, supply-chain, anomaly, container-audit, and AST-aware hygiene tests. |

> Compiled languages (Rust/Go/C) are intentionally deferred until CI cross-compilation toolchains are configured, avoiding broken or uncompiled stubs.

## Hardening Milestones & Verification Reports

| Milestone | Scope | Artifact |
| --- | --- | --- |
| **Round 1** (`v0.1.0`) | Initial adversarial review and core boundary hardening | [docs/red-vs-blue-report.md](docs/red-vs-blue-report.md) |
| **Round 2** (`v0.1.0`) | 100 isolated adversarial vectors (`ATK-001`–`ATK-100`) and external audit checkpoints | [docs/red-vs-blue-round2-report.md](docs/red-vs-blue-round2-report.md) |
| **Lab Blueprint** (`v0.1.0`) | Air-gapped internal-only Docker VM setup guide | [docs/red-vs-blue-lab-guide.md](docs/red-vs-blue-lab-guide.md) |
| **Verification Runbook** (`v0.2.0`) | Reproducible gates, CLI smoke checks, and tamper-evidence demo | [docs/local-verification.md](docs/local-verification.md) |
| **Round 3** (`v0.2.0`) | Bandit, `pip-audit`, live raw-TCP drill, and `R3-01` HTTP/0.9 CRLF fix | [docs/real-world-audit-round3.md](docs/real-world-audit-round3.md) |
| **Round 4** (`v0.2.0`) | Loopback Cyber Arena (`ARENA-001`–`ARENA-035`): Slowloris timeout, CL.TE smuggling, truncated body, negative `Content-Length`, redaction fixes | [docs/cyber-arena-round4.md](docs/cyber-arena-round4.md) |
| **Round 5** (`v0.2.0`) | `503` connection cap, ReDoS-safe redaction, explainable anomaly detector (`--analyze-events`), and Linux TCP `RST`/backlog fix | [docs/cyber-arena-round5.md](docs/cyber-arena-round5.md) |
| **Round 6** (`v0.2.0`) | Stdlib-only static container/Podman/DB-init auditor (`--audit-containers`) and `v0.2.0` release bump | [CHANGELOG.md](CHANGELOG.md), [`container_audit.py`](packages/optimus-prime-doctor/src/optimus_prime_doctor/container_audit.py) |
| **Evaluator Guide** (`v0.3.0`) | One-page problem statement, 3-minute demo, threat model, and honesty matrix | [docs/evaluator-guide.md](docs/evaluator-guide.md) |
| **Round 7** (`v0.3.0`) | Policy-as-Code TOML, lifecycle scripts, Makefile, strict-CSP report viewer (`--export-report`), duplicate `Host` fix, CI shell checks | [docs/cyber-arena-round7.md](docs/cyber-arena-round7.md), [DEPLOY.md](DEPLOY.md) |

> **Audit checkpoints:** `optimus_prime_doctor.audit_log` exports a record count and head SHA-256 checkpoint. Store trusted checkpoints independently off-host; storing a checkpoint beside its log cannot detect a full local rewrite.

## Known Limitations

- **`DOCKER-003` (medium):** `packages/optimus-prime-sandbox/Dockerfile` uses `python:3.12.10-slim` without an immutable `@sha256:` digest pin.
- **Static-only container/Podman/DB-init checks:** Live Docker runtime execution on an isolated Linux host has not been performed yet.
- **Local `--sbom` manifest only:** `--sbom` generates a local integrity manifest, not a signed external CycloneDX/SPDX SBOM, and dependencies are version-pinned rather than hash-locked.
- **Remediation & advanced levels intentionally locked:** `containment_node` and `auto_patcher_node` remain locked to `dry_run=True`, `DEEP`/`EXTREME` remain inert stubs, and `SCAN_DEFAULT_CREDS` returns `not_executed`.
- **Heuristic anomaly detection:** `--analyze-events` is a lightweight local triage helper, not a replacement for a full EDR/SIEM, OS-level firewall, or continuous endpoint daemon.
- **Independent penetration testing:** Third-party penetration testing remains required before production or high-assurance claims.

## Governance & Maintainer

- **Maintainer:** Nitin Kumar Dewangan ([@dewangannitin858-create](https://github.com/dewangannitin858-create))
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md) — setup, pre-PR gates, security rules, and assignment workflow
- [Security Policy (`SECURITY.md`)](SECURITY.md) — defensive scope and private vulnerability reporting
- [Code of Conduct (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md) — community expectations
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md) — `v0.3.0`, `v0.2.0`, and `v0.1.0` release history
- [License (`LICENSE`)](LICENSE) — All Rights Reserved (Source-Available)
