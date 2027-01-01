# Optimus-Prime `v0.3.0` — Evaluator Quick-Tour

A one-page, evidence-backed guide for technical reviewers, security auditors, and open-challenge evaluators (e.g., CSIC 2.0 MVP review).

## 1. Problem Addressed

Developers, MSMEs, and isolated security labs often lack an **affordable, transparent, local-first defensive baseline** that avoids cloud lock-in, opaque telemetry, or heavy dependency trees. **Optimus-Prime** provides a bounded Python `3.12+` toolkit (`PyYAML==6.0.3` at runtime; stdlib for all security scanners, policy loading, reporting, and HTTP serving) covering loopback diagnostics, hardened API serving, tamper-evident audit logging, supply-chain drift detection, explainable event triage, and static container/Podman/DB-init auditing.

## 2. 3-Minute Reproducible Local Demo

Run strictly from the repository root on loopback (`127.0.0.1`):

```powershell
# 1. Generate a session-only CSPRNG bearer token (never committed or printed)
$bytes = New-Object byte[] 36; $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
$env:OPTIMUS_PRIME_API_TOKEN = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')

# 2. Deploy locally (validates policy, runs --audit-containers & --sbom, starts server, checks 401/200)
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1

# 3. Verify live loopback endpoints (401 unauth, 405 GET, 200 auth) + compile/pytest/bandit gates
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1

# 4. Run offline defensive CLI tools
optimus-prime --audit-containers
optimus-prime --sbom
optimus-prime --analyze-events path\to\events.jsonl
optimus-prime --export-report reports\optimus-report.html

# 5. Stop cleanly (terminates recorded Python PID, checks port closed, cleans .runtime/)
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
Remove-Item Env:OPTIMUS_PRIME_API_TOKEN -ErrorAction SilentlyContinue
```

*(Linux / macOS equivalents: `./scripts/deploy.sh`, `./scripts/verify.sh`, `./scripts/stop.sh`, or `make deploy` / `make verify` / `make stop` — see [`DEPLOY.md`](../DEPLOY.md).)*

## 3. Threat Model & Round 3–7 Hardening Summary

| Area | Threats Addressed | Verified Evidence |
| --- | --- | --- |
| **Loopback HTTP Server** | HTTP/0.9 CRLF header suppression (`R3-01`), Slowloris hangs, CL.TE / `Transfer-Encoding` smuggling, truncated bodies, negative `Content-Length`, duplicate `Host` (`R7-005`), burst floods (`429` + `503`), Linux TCP `RST` / accept-backlog overflow | [Round 3](real-world-audit-round3.md), [Round 4](cyber-arena-round4.md), [Round 5](cyber-arena-round5.md), [Round 7](cyber-arena-round7.md) |
| **Deception & Audit Integrity** | `Basic`/`Bearer`, JWT, `Cookie`/`Set-Cookie`, query secrets, credential prefixes, UNC/Windows/Linux paths, ReDoS on `10,000+`-char inputs, full local audit-log rewrites (caught via off-host checkpoint) | [Round 4](cyber-arena-round4.md), [Round 5](cyber-arena-round5.md), [Verification Runbook](local-verification.md) |
| **Supply Chain & Policy** | Critical-file drift, symlink/junction/hard-link escapes, `.env`/`private/` exclusion, tampered TOML limits (`loopback_only = false`, oversized bounds, unknown keys) | [Round 7](cyber-arena-round7.md), [Verification Runbook](local-verification.md) |
| **Static Container / DB-Init** | `USER root`, `:latest`/unpinned digests (`DOCKER-003`), `curl \| sh`, `privileged`, host namespaces, `docker.sock`/`podman.sock`, `0.0.0.0` binds, Postgres `trust`/`md5`, `chmod 777`, hardcoded credentials | [`CHANGELOG.md`](../CHANGELOG.md), `optimus-prime --audit-containers` |
| **Static Report & CI** | XSS/CRLF/ANSI/BiDi injection in HTML exports, `innerHTML` sinks, permissive CSP, unpinned CI actions, CRLF/syntax issues in `scripts/*.sh` | [Round 7](cyber-arena-round7.md), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |
| **Hosted Showcase HUD** | Raw Arena payloads/IPs/cookies, external trackers/CDNs, unsafe DOM sinks, CSP regressions, telemetry allowlist bypasses | Optional same-origin `/api/telemetry`, strict rule allowlist, 256-byte JSON cap, 503/LOCAL fallback |

## 4. Honesty Matrix

| Built & Verified Today (`v0.3.0`) | Next Roadmap (Not Claimed Yet) |
| --- | --- |
| `433` passing pytest checks (`0` failed, `0` skipped) including `ATK-001`–`ATK-100`, `ARENA-001`–`ARENA-035`, `R7-001`–`R7-013`, HUD/telemetry privacy and mapping tests, and site/challenge smoke checks | Live Linux Docker runtime execution inside an isolated disposable VM |
| Bandit `0` Medium / `0` High (`4` Low informational `B404`/`B603` reviewed) | Digest-pinned container base image (closing `DOCKER-003` on `python:3.12.10-slim`) |
| Loopback-only, read-only CLI (`--playbook`, `--sbom`, `--analyze-events`, `--audit-containers`, `--export-report`) | Hash-locked dependency lockfile + signed external CycloneDX/SPDX SBOM |
| Hardened loopback API (`401`/`405`/`429`/`503`), TOML policy-as-code, Windows/POSIX lifecycle scripts | Multi-host / MSME deployment profile with TLS termination & centralized off-host checkpoints |
| Hash-chained audit log + external checkpoint verification & strict-CSP offline HTML report | Persistent endpoint daemon, full EDR/SIEM integration, and independent third-party penetration testing |
| Containment/auto-patcher locked to `dry_run=True`; `DEEP`/`EXTREME` inert stubs; `SCAN_DEFAULT_CREDS` = `not_executed` | Supervised active-response validation only after isolated lab & third-party review |
| Python toolkit loopback-only/zero-telemetry; hosted HUD optionally reports only three aggregate counters plus last five allowlisted rule-tag events; no raw inputs/IPs/cookies | Optional Upstash deployment, durable abuse controls, independent privacy review |
