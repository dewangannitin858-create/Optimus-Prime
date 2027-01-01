<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="180" />
</p>

# Optimus-Prime Open Challenge Arena

An authorized, local-only defensive verification challenge inviting developers, students, and security engineers to stress-test **Optimus-Prime** on their own isolated `127.0.0.1` instance and turn real bypasses into permanent regression tests.

> [!IMPORTANT]
> **Why there is no public live target:** Optimus-Prime intentionally refuses to bind outside loopback (`127.0.0.1` / `::1`). Exposing a loopback-only defensive prototype directly to the public internet would violate its own architecture and create unnecessary risk. All testing runs locally against your own copy of the repository.

The curved HUD on the hosted showcase mirrors only anonymized browser-simulator events. It is not a live target, public honeypot, or public copy of the Python server. Submissions for Track F must use strictly synthetic inputs and must not flood or load-test the Vercel endpoint.

## 1. Authorized Rules of Engagement

- **Local-only scope:** Test strictly against your own local `127.0.0.1` server, temporary directories (`tempfile.TemporaryDirectory()`), and synthetic fixtures.
- **No external targets:** Never probe hosts, IPs, domains, or cloud services you do not own or lack explicit permission to test.
- **No harmful payloads:** Do not submit malware, real credentials, personal data, or weaponized exploit chains. Use clearly synthetic placeholders only.
- **Private first for critical findings:** If you discover a critical vulnerability or live bypass with significant impact, report it privately via [`SECURITY.md`](SECURITY.md) (GitHub Private Vulnerability Reporting) rather than opening a public issue.
- **No fake claims:** Every finding must be reproducible against a specific commit or tag on Python `3.12+`.

## 2. 3-Minute Local Challenge Setup

### Windows (PowerShell)

```powershell
git clone https://github.com/dewangannitin858-create/Optimus-Prime.git
cd Optimus-Prime
python -m pip install -e ".[dev]"
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1
pytest -v
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

### Linux / macOS (Bash)

```sh
git clone https://github.com/dewangannitin858-create/Optimus-Prime.git
cd Optimus-Prime
python3 -m pip install -e ".[dev]"
./scripts/deploy.sh
pytest -v
./scripts/stop.sh
```

See [`DEPLOY.md`](DEPLOY.md) for custom port/policy options and full Starting Point → Ending Point verification steps. The browser simulator at [`site/index.html`](site/index.html) runs locally; on a hosted deployment its curved HUD may send only anonymous allowlisted aggregate rule events to `/api/telemetry`.

## 3. Challenge Tracks

| Track | Surface / Files | Objective |
| --- | --- | --- |
| **Track A** — HTTP/1.1 Framing & Header Parsing | `packages/optimus-prime-server/src/optimus_prime_server/api.py` | Find RFC 9112 framing mismatches, request smuggling, duplicate/malformed `Host` or `Content-Length`, bare CR/LF, invalid header names, or missing status/security headers. |
| **Track B** — Auth, JSON & Path Boundaries | `api.py`, `sbom.py`, `report_export.py`, `optimus_prime_skillogy` | Probe Bearer token handling, rate-limiter keying, duplicate/deep/`NaN` JSON bodies, encoded traversal, Windows ADS, reserved device names, or symlink/junction escapes. |
| **Track C** — Policy-as-Code TOML Tampering | `policies/security-limits.toml`, `policy.py` | Attempt to weaken hard ceilings, bypass `loopback_only = true`, trigger bool-as-int coercions, invert `request_queue_size >= max_concurrent_requests`, or bypass file bounds. |
| **Track D** — Container / Podman / DB Auditor Evasion | `packages/optimus-prime-doctor/src/optimus_prime_doctor/container_audit.py` | Craft synthetic Dockerfiles, Compose/Podman YAML, gateway TOML, SQL, or `pg_hba.conf` fixtures that evade detection or leak raw secrets in redacted snippets. |
| **Track E** — Redaction & Report Escaping | `responder.py`, `report_export.py`, `assets/report-*`, `site/` | Find unredacted synthetic credentials/paths, ReDoS stalls on long inputs, HTML/Unicode/ANSI/BiDi escaping issues, or CSP/DOM-sink weaknesses. |
| **Track F** — HUD / Telemetry Privacy & Allowlist | `site/hud.js`, `site/api/telemetry.js`, `site/vercel.json` | Try synthetic-only allowlist bypasses, extra fields, raw-payload leakage, unsafe DOM sinks, or CSP regressions. Do not DDoS/flood the Vercel endpoint. |

## 4. Severity & Triage Criteria

| Severity | Criteria | Expected Handling |
| --- | --- | --- |
| **Critical / High** | Auth bypass, loopback boundary escape, symlink/traversal file read or write, secret leakage in logs/reports, remote code execution, or XSS/CSP bypass | Report privately via [`SECURITY.md`](SECURITY.md); priority fix + regression test + advisory note. |
| **Medium** | RFC 9112 framing mismatch, policy-ceiling bypass, auditor evasion for standard bad configs, or unhandled disconnect crash / slot leak | Submit via [Open Challenge Issue Form](https://github.com/dewangannitin858-create/Optimus-Prime/issues/new?template=open_challenge.yml); fix + permanent regression test. |
| **Low / Informational** | Edge-case diagnostic wording, harmless false positive, or known limitation already documented | Tracked as triage enhancement. |

Out of scope (already documented known limitations): `DOCKER-003` unpinned `python:3.12.10-slim` digest, static-only container checks pending live Linux Docker run, local `--sbom` manifest vs signed CycloneDX/SPDX, `dry_run=True` remediation locks, inert `DEEP`/`EXTREME` stubs, `SCAN_DEFAULT_CREDS` returning `not_executed`, and heuristic-only `--analyze-events`.

## 5. How Accepted Bypasses Become Regression Tests

1. Maintainer reproduces the synthetic proof locally on `127.0.0.1` or in `tempfile.TemporaryDirectory()`.
2. A minimal, auditable fix is applied strictly in the affected package without weakening existing protections.
3. The reproduction is added permanently to `tests/` (matching our `ATK-*`, `ARENA-*`, and `R7-*` regression pattern).
4. Once merged and verified by CI (`pytest -v`, `compileall`, `bandit`), credit is recorded in the Hall of Fame below (with reporter consent).

## 6. Hall of Fame

No external verified bypass reports have been recorded yet — this table is open for the first accepted community finding.

| Contributor | Track | Summary / Regression Test | Commit / Tag |
| --- | --- | --- | --- |
| *(Open for first verified report)* | — | — | — |

## 7. Submit a Finding

- Non-critical reproducible findings: [Open Challenge Issue Template](https://github.com/dewangannitin858-create/Optimus-Prime/issues/new?template=open_challenge.yml)
- Critical / high-impact vulnerabilities: Follow [`SECURITY.md`](SECURITY.md) privately first.
