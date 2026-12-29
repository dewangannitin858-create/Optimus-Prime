# Optimus-Prime

**Optimus-Prime (formerly BeeSecure)** is a local-first defensive diagnostics
and security-hardening project. It provides bounded checks and safety-focused
interfaces; it is not an offensive exploitation framework.

## Supported environment

- Python 3.12 or newer
- Current local verification: **185 passed, 0 skipped, 0 failed**
- `python -m compileall -q packages tests` completes successfully

## Install and run

```powershell
git clone https://github.com/dewangannitin858-create/Optimus-Prime.git
cd Optimus-Prime
python -m pip install -e ".[dev]"
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1 --json
```

The `beesecure` console command remains available as a backward-compatible
alias. Diagnostics are restricted to loopback and are read-only. Containment
and patch-planning interfaces keep `dry_run=True`; approval alone never
performs a side effect. Deep and Extreme are intentionally inert stubs.

## Security boundaries

- The local model router targets local Ollama only, with no remote fallback.
- The HTTP API is loopback-only, authenticated, rate-limited, and bounded.
- The sandbox and lab configurations use non-root identities, read-only
  filesystems, dropped capabilities, no-new-privileges, and resource limits.
- Lab services use an internal-only network and have no published ports, host
  mounts, or Docker socket.
- Audit-log checkpoints contain a record count and head SHA-256. Store trusted
  checkpoints independently off-host; storing one beside its log cannot detect
  a full local rewrite. See [audit_log.py](packages/beesecure-doctor/src/beesecure_doctor/audit_log.py).
- No telemetry, tracking, or external LLM fallback is configured.

## Legacy internal package names

Python module folders and imports intentionally retain the historical
`beesecure-*` / `beesecure_*` names for compatibility and audit traceability.
The distribution, console command, documentation, and public project identity
use `optimus-prime`.

## Verification and policy

Read the [Security Policy](SECURITY.md), [Round 1 report](docs/red-vs-blue-report.md),
[Round 2 report](docs/red-vs-blue-round2-report.md), and
[Part 22 isolated lab guide](docs/red-vs-blue-lab-guide.md). The lab document
is a blueprint only: Docker runtime verification on Linux has not been
performed. Dependencies are not yet hash-locked or covered by a signed SBOM,
the base image is not digest-pinned, and independent third-party pentesting is
still required before production or high-assurance claims.

## License

All Rights Reserved (Source-Available). See [LICENSE](LICENSE).
