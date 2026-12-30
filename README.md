<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="420" />
</p>

<h1 align="center">Optimus-Prime</h1>

<p align="center">
  <em>A local-first, AI-powered defensive security framework designed to detect, analyze, respond to, and recover from cyber threats.</em>
</p>

<p align="center">
  <a href="https://github.com/dewangannitin858-create/Optimus-Prime/actions/workflows/ci.yml"><img src="https://github.com/dewangannitin858-create/Optimus-Prime/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.12+" /></a>
  <a href="docs/cyber-arena-round5.md"><img src="https://img.shields.io/badge/Tests-249%20passed-2ea44f" alt="Verified Tests: 249 passed" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-1f6feb" alt="Security Policy" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Source--Available-6e7781" alt="License: All Rights Reserved (Source-Available)" /></a>
</p>

> [!IMPORTANT]
> **Status — `v0.2.0` (Static/Loopback-Verified Defensive Prototype):** Optimus-Prime is currently a bounded, static/loopback-verified defensive prototype, not production-certified software. Diagnostics are **loopback-only** and **read-only**, containment and auto-patcher nodes are locked to **`dry_run=True`** (even when approved), and `DEEP` / `EXTREME` interfaces are intentionally **inert stubs**. No telemetry, tracking, or external LLM fallback is configured.

## Identity Pillars

| Pillar | `v0.2.0` Built vs. Next Planned |
| --- | --- |
| **Autonomous** | **Built (`v0.2.0`):** Playbook-driven read-only CLI audit checks, JSON-bounded `sentinel_agent_node` observation validation, and containment/patch-simulation nodes locked to `dry_run=True` with `side_effects_performed=False`. **Planned:** Supervised defensive workflows validated inside isolated Linux labs. |
| **Resilient** | **Built (`v0.2.0`):** Bounded inputs and timeouts, fail-closed auth, rate limiting, connection cap (`503`), canonical SHA-256 hash-chained audit logs with external checkpoint verification, and hardened non-root/read-only container configs. **Planned:** Live Linux Docker runtime verification and recovery testing. |
| **Adaptive** | **Built (`v0.2.0`):** Modular 8-package workspace, strict playbook schema (`NORMAL` active; `DEEP`/`EXTREME` inert stubs), explainable anomaly scoring (`--analyze-events`), static container/DB-init auditing (`--audit-containers`), and local Ollama router interface with strict no-fallback behavior. **Planned:** Expanded defensive checks and vetted active-defense validation. |
| **Transparent** | **Built (`v0.2.0`):** Structured JSON CLI output, local `--sbom` manifest, verifiable audit chains, Round 1–5 hardening reports, least-privilege SHA-pinned CI, and documented limitations. **Planned:** Dependency hash-locking, signed external CycloneDX/SPDX SBOMs, and digest-pinned container base images. |
| **Local-First** | **Built (`v0.2.0`):** Loopback-only CLI and HTTP API, local Ollama (`http://127.0.0.1:11434`) only with proxies and redirects disabled, zero telemetry, and an internal-only lab Compose blueprint. **Planned:** Offline-staged container execution with independent off-host checkpointing. |

## Workspace Architecture

All packages, Python imports, console commands, and documentation use `optimus-prime` / `optimus_prime` identifiers.

| Package | Python Module | Current Role (`v0.2.0`) |
| --- | --- | --- |
| `packages/optimus-prime-cli` | `optimus_prime_cli` | Loopback-only, read-only CLI (`optimus-prime`) for playbook audits (`AUDIT_PORTS`, `CHECK_SSL`, `VERIFY_FIREWALL`; `SCAN_DEFAULT_CREDS` returns `not_executed`), `--sbom`, `--analyze-events`, and `--audit-containers`. |
| `packages/optimus-prime-skillogy` | `optimus_prime_skillogy` | Hardened YAML playbook loader (64 KiB cap, path/link/ADS/duplicate/merge-key checks, strict schema) and inert `DEEP` / `EXTREME` interface stubs. |
| `packages/optimus-prime-langgraph` | `optimus_prime_langgraph` | Allowlisted graph config (`multitask_strategy: "interrupt"`), JSON-bounded `sentinel_agent_node`, and `containment_node` / `auto_patcher_node` locked to `dry_run=True`. |
| `packages/optimus-prime-litellm` | `optimus_prime_litellm` | Local-only `OllamaRouter` (`http://127.0.0.1:11434`, loopback IP only, no IPv4-mapped IPv6, proxies and redirects disabled, 2s timeout, 1 MB cap, no external fallback). |
| `packages/optimus-prime-server` | `optimus_prime_server` | Loopback-only, authenticated (`Bearer` token with entropy heuristic and `compare_digest`), rate-limited, connection-capped (`503` overflow protection, `2.0s` idle timeout, TCP `RST`-safe close) HTTP API serving `POST /v1/status`. |
| `packages/optimus-prime-deception` | `optimus_prime_deception` | In-process `DecoyResponder` and thread-safe, rate-limited `TarpitLogger` with ReDoS-safe credential/JWT/cookie/query/path redaction and control-character sanitization (opens no sockets). |
| `packages/optimus-prime-doctor` | `optimus_prime_doctor` | Startup/process inspection, root-confined SHA-256 baselines, canonical hash-chained audit logs with external checkpoints, local `--sbom` manifest, explainable behavioral anomaly detector (`anomaly.py`), and static container/Podman/DB-init auditor (`container_audit.py`). |
| `packages/optimus-prime-sandbox` | *(container config)* | Hardened `Dockerfile`, `docker-compose.yml`, and `.dockerignore` (non-root `10001:10001`, read-only root, `cap_drop: [ALL]`, `no-new-privileges`, `network_mode: none`, CPU/memory/PID caps, `noexec,nosuid` tmpfs). |

## Quick Start

Requires **Python 3.12+** (`PyYAML==6.0.3`; dev tests use `pytest==9.2.0`).

### Install

```powershell
git clone https://github.com/dewangannitin858-create/Optimus-Prime.git
cd Optimus-Prime
python -m pip install -e ".[dev]"
```

### Run the Read-Only CLI

```powershell
optimus-prime --help
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1 --json
optimus-prime --sbom
optimus-prime --analyze-events path\to\events.jsonl
optimus-prime --audit-containers
```

Use `--ssl-host <loopback>` to override the loopback target used specifically for `CHECK_SSL`. All hosts are restricted to `localhost` or loopback IP addresses. `--sbom`, `--analyze-events`, and `--audit-containers` are strictly read-only and write zero files.

### Verify Locally

```powershell
pytest -v
python -m compileall -q packages tests
```

Current recorded baseline: **249 passed, 0 skipped, 0 failed** (including `ATK-001`–`ATK-100`, `ARENA-001`–`ARENA-035`, Round 5 concurrency/redaction/anomaly checks, container-audit checks, and AST-aware source hygiene checks).

## Verification & Security Docs

- [Security Policy (`SECURITY.md`)](SECURITY.md) — defensive scope, reporting instructions, and safe testing rules
- [Local Verification Runbook](docs/local-verification.md) — exact verification gates, loopback CLI smoke checks, and audit-checkpoint tamper demo
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md) — `v0.2.0` and `v0.1.0` release notes and known limitations
- [Round 1 Red-vs-Blue Report](docs/red-vs-blue-report.md) — initial adversarial findings and fixes
- [Round 2 Red-vs-Blue Report](docs/red-vs-blue-round2-report.md) — `ATK-001`–`ATK-100` results and residual risks
- [Round 3 Real-World AppSec Audit](docs/real-world-audit-round3.md) — Bandit, `pip-audit`, live TCP drill, and `R3-01` fix
- [Round 4 Cyber Arena Report](docs/cyber-arena-round4.md) — `ARENA-001`–`ARENA-035` loopback purple-team scorecard
- [Round 5 Hardening Report](docs/cyber-arena-round5.md) — `503` connection cap, ReDoS-safe redaction, and explainable anomaly detection
- [Air-Gapped Lab Blueprint](docs/red-vs-blue-lab-guide.md) — isolated Linux VM/Docker setup blueprint (`lab/docker-compose.lab.yml`)
- [Playbook Schema & Safety Guide](playbooks/README.md) — `normal-audit.yaml` format and loader enforcement rules

> **Audit checkpoints:** `optimus_prime_doctor.audit_log` exports a record count and head SHA-256 checkpoint. Store trusted checkpoints independently off-host; storing a checkpoint beside its log cannot detect a full local rewrite.

## Honest Limitations & Roadmap

- **Live Linux Docker lab verification:** Sandbox and lab Compose files are statically audited only; Docker runtime execution on Linux has not been performed yet.
- **Dependency hash-locking & signed SBOMs:** Versions are exact-pinned in `pyproject.toml`, and `--sbom` provides a local integrity manifest, but dependencies are not yet hash-locked or covered by a signed external CycloneDX/SPDX SBOM.
- **Digest-pinned base images:** `packages/optimus-prime-sandbox/Dockerfile` uses a patch-version tag (`python:3.12.10-slim`) rather than an immutable `@sha256:` digest pin (flagged honestly by `--audit-containers` as `DOCKER-003`).
- **Active OS/EDR defense & independent review:** Heuristic anomaly detection (`--analyze-events`) is not a replacement for a full EDR/SIEM, `DEEP` and `EXTREME` remain inert stubs, `SCAN_DEFAULT_CREDS` returns `not_executed`, and independent third-party penetration testing is still required before production or high-assurance claims.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a Pull Request. Please report security issues privately using [SECURITY.md](SECURITY.md) rather than public issues.

## License

All Rights Reserved (Source-Available). See [LICENSE](LICENSE).
