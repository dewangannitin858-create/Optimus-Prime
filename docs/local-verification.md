# Local Verification Runbook

This runbook provides reproducible, evidence-based verification checks for **Optimus-Prime `v0.3.0`**. Every check is strictly local, read-only or temp-directory isolated, and requires zero external network calls or telemetry.

> [!NOTE]
> These commands verify the `v0.3.0` hardened prototype as currently implemented. Do not run offensive tooling or target non-loopback hosts.

## 1. Test & Static Hygiene Gate

Run from the repository root (`D:\Optimus-Prime`) with Python `3.12+` and `python -m pip install -e ".[dev]"` installed:

```powershell
# 1. Full test suite (expected baseline: 270 passed, 0 failed, 0 skipped)
pytest -v

# 2. Bytecode compilation check across packages and tests
python -m compileall -q packages tests

# 3. Git whitespace / conflict-marker check (tracked files)
git diff --check

# 4. Exact CI static sandbox check (copied verbatim from .github/workflows/ci.yml)
python -c "from pathlib import Path; import re, yaml; root = Path('packages/optimus-prime-sandbox'); compose = yaml.safe_load((root / 'docker-compose.yml').read_text(encoding='utf-8')); assert isinstance(compose, dict) and compose.get('services'), 'invalid compose'; dockerfile = (root / 'Dockerfile').read_text(encoding='utf-8'); users = re.findall(r'^\s*USER\s+(\S+)', dockerfile, flags=re.MULTILINE); assert users and users[-1].split(':')[0].lower() not in {'root', '0'}, f'non-root USER missing: {users}'; print('sandbox static check OK:', users[-1])"
```

Expected output from the static sandbox check:

```text
sandbox static check OK: 10001:10001
```

In a dedicated Python `3.12` virtual environment, also match CI with:

```powershell
python -m pip check
```

> On shared global Python installations, `python -m pip check` may report conflicts from unrelated preinstalled packages even when `optimus-prime`, `PyYAML==6.0.3`, and `pytest==9.2.0` have no dependency conflicts.

## 2. Loopback-Only CLI Smoke Verification

The `optimus-prime` CLI is **read-only** and restricted to `localhost` or loopback IP addresses. Verified flags from [`optimus_prime_cli.__main__`](../packages/optimus-prime-cli/src/optimus_prime_cli/__main__.py):

- `--playbook PLAYBOOK` (default: `normal-audit.yaml`)
- `--host HOST` (default: `127.0.0.1`)
- `--ssl-host SSL_HOST` (optional loopback override for `CHECK_SSL`)
- `--json` (emit JSON output)
- `--sbom` (print deterministic local supply-chain JSON manifest and exit without running host checks)
- `--analyze-events PATH` (read-only behavioral anomaly analysis of a bounded local JSONL event file)
- `--audit-containers [PATH]` (static read-only Dockerfile/Compose/Podman/gateway/DB-init policy audit; defaults to `.`)
- `--export-report PATH` (write an offline, strict-CSP static HTML report summarizing container audit and SBOM data)

> [!IMPORTANT]
> **Relative `--playbook` path resolution:** [`load_playbook()`](../packages/optimus-prime-skillogy/src/optimus_prime_skillogy/loader.py) resolves relative paths beneath `<cwd>/playbooks`. From the repository root, pass `--playbook normal-audit.yaml` — passing `--playbook playbooks/normal-audit.yaml` resolves to `playbooks/playbooks/normal-audit.yaml` and fails closed with exit code `2` (`optimus-prime: error: playbook path must resolve to a file under playbooks/`).

Run the smoke checks:

```powershell
optimus-prime --help
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1 --json
```

Expected behavior:

- `--help` exits `0` and lists `--playbook`, `--host`, `--ssl-host`, and `--json`.
- Both audit invocations exit `0` for `OPT-NORM-001` against `127.0.0.1`.
- Every result entry includes `"read_only": true`.
- `SCAN_DEFAULT_CREDS` always reports `status: "not_executed"` (`"Credential checks are not implemented."`).
- `AUDIT_PORTS` (`open_tcp_ports`), `CHECK_SSL`, and `VERIFY_FIREWALL` statuses vary based on the local host's open loopback ports, TLS listener, OS firewall tool availability, and permissions.

### Local Supply-Chain Manifest (`--sbom`)

```powershell
optimus-prime --sbom
```

`--sbom` is read-only, writes zero files, performs no network or host-audit checks, and works identically with or without `--json`. It outputs deterministic JSON from [`optimus_prime_doctor.sbom`](../packages/optimus-prime-doctor/src/optimus_prime_doctor/sbom.py) containing `schema_version`, `python_version`, sorted installed `packages` (via `importlib.metadata`), and SHA-256 digests of security-critical repository files (`pyproject.toml`, `.github/workflows/ci.yml`, `playbooks/*.yaml`, `packages/optimus-prime-sandbox/Dockerfile`, `packages/optimus-prime-sandbox/docker-compose.yml`, `lab/docker-compose.lab.yml`). It confines all reads inside the repository root, rejects symlinks/junctions, and never inspects `.env`, `private/`, `secrets/`, or key/certificate files.

> **Note:** `--sbom` is a local integrity manifest only. Signed external CycloneDX/SPDX SBOM generation and hash-locked dependency pins remain a follow-up hardening step.

### Explainable Event Analysis (`--analyze-events`)

```powershell
optimus-prime --analyze-events path\to\events.jsonl
```

`--analyze-events` is strictly read-only, writes zero files, performs no network checks, and calls [`analyze_jsonl_events`](../packages/optimus-prime-doctor/src/optimus_prime_doctor/anomaly.py) to score structured JSONL events for length spikes, high-entropy obfuscated payloads, control/ANSI/BiDi characters, non-ASCII spikes, and burst rates. It rejects symlinks, junctions, non-regular files, hard-link aliases, and oversized files with a non-zero exit code.

> **Limitation:** Heuristic anomaly detection is **not** a replacement for a full EDR/SIEM or live Linux kernel isolation.

## 3. Tamper-Evidence & External Checkpoint Proof

[`optimus_prime_doctor`](../packages/optimus-prime-doctor/src/optimus_prime_doctor/__init__.py) exports:

- `append_audit_event(path, event) -> str`
- `export_audit_checkpoint(path) -> dict[str, Any]` (`{"record_count": int, "head_sha256": str}`)
- `verify_audit_log(path) -> bool`
- `verify_audit_checkpoint(path, checkpoint) -> bool`

The snippet below runs strictly inside `tempfile.TemporaryDirectory()` (never writing inside the repository) and proves:

1. Clean hash-chained events pass both chain and checkpoint verification.
2. An in-place modification fails both checks.
3. A full local rewrite builds a new self-consistent chain (`verify_audit_log` returns `True`), **but** verification against the captured external checkpoint rejects it (`verify_audit_checkpoint` returns `False`).

PowerShell (`5.1+` / `pwsh`):

```powershell
@'
from pathlib import Path
import tempfile

from optimus_prime_doctor import (
    append_audit_event,
    export_audit_checkpoint,
    verify_audit_checkpoint,
    verify_audit_log,
)

with tempfile.TemporaryDirectory() as tmp:
    log_path = Path(tmp) / "audit.jsonl"

    # 1. Append hash-chained audit events
    h1 = append_audit_event(log_path, {"event": "audit_started", "playbook": "OPT-NORM-001"})
    h2 = append_audit_event(log_path, {"event": "audit_completed", "read_only": True})

    # 2. Export external checkpoint (store off-host in real deployments)
    checkpoint = export_audit_checkpoint(log_path)

    # 3. Clean state passes both checks
    clean_chain = verify_audit_log(log_path)
    clean_ckpt = verify_audit_checkpoint(log_path, checkpoint)
    assert clean_chain is True and clean_ckpt is True
    print(f"clean: chain_ok={clean_chain} checkpoint_ok={clean_ckpt} count={checkpoint['record_count']} head={checkpoint['head_sha256'][:16]}...")

    # 4a. In-place modification fails both chain and checkpoint verification
    original = log_path.read_text(encoding="utf-8")
    log_path.write_text(original.replace("audit_started", "audit_altered", 1), encoding="utf-8")
    edit_chain = verify_audit_log(log_path)
    edit_ckpt = verify_audit_checkpoint(log_path, checkpoint)
    assert edit_chain is False and edit_ckpt is False
    print(f"in_place_edit: chain_ok={edit_chain} checkpoint_ok={edit_ckpt}")

    # 4b. Full local rewrite produces a valid self-consistent chain,
    #     but verification against the external checkpoint rejects it
    log_path.unlink()
    append_audit_event(log_path, {"event": "forged_started", "playbook": "OPT-NORM-001"})
    append_audit_event(log_path, {"event": "forged_completed", "read_only": True})
    rewrite_chain = verify_audit_log(log_path)
    rewrite_ckpt = verify_audit_checkpoint(log_path, checkpoint)
    assert rewrite_chain is True and rewrite_ckpt is False
    print(f"full_rewrite: chain_ok={rewrite_chain} checkpoint_ok={rewrite_ckpt}")
    print("tamper-evidence demo OK:", h1 != h2)
'@ | python -
```

Observed output from live execution against `v0.1.0`:

```text
clean: chain_ok=True checkpoint_ok=True count=2 head=47ba227f33aef245...
in_place_edit: chain_ok=False checkpoint_ok=False
full_rewrite: chain_ok=True checkpoint_ok=False
tamper-evidence demo OK: True
```

*(On POSIX shells, run the same Python body with `python - <<'EOF' ... EOF` or from a temporary `.py` file.)*

## 4. Trust Boundary Reminder & `v0.3.0` Scope Limits

- **Why on-host checkpoints fail against privileged rewrite:** A checkpoint (`record_count` + `head_sha256`) stored on the same host or writable filesystem as the audit log can be forged alongside the log by a root-level or privileged attacker. Trusted checkpoints must be persisted off-host in an independently controlled store to detect full local rewrites or tail truncation.
- **Out of scope for `v0.3.0`:**
  - Live Linux Docker runtime execution (sandbox and lab Compose configs are statically audited only).
  - Dependency hash-locking and signed SBOM generation.
  - Container base image digest pinning (`packages/optimus-prime-sandbox/Dockerfile` currently uses `python:3.12.10-slim`).
  - Active defense workflows (`DEEP` / `EXTREME` remain inert stubs, `containment_node` / `auto_patcher_node` remain locked to `dry_run=True`, `SCAN_DEFAULT_CREDS` returns `not_executed`).
  - Independent third-party penetration testing before any production or high-assurance claims.

## Related Documentation

- [README](../README.md)
- [Security Policy](../SECURITY.md)
- [Contributing Guide](../CONTRIBUTING.md)
- [Playbook Schema & Safety Guide](../playbooks/README.md)
- [Round 1 Red-vs-Blue Report](red-vs-blue-report.md)
- [Round 2 Red-vs-Blue Report](red-vs-blue-round2-report.md)
- [Air-Gapped Lab Blueprint](red-vs-blue-lab-guide.md)
