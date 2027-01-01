<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="180" />
</p>

# Contributing to Optimus-Prime

Thank you for your interest in **Optimus-Prime** (`v0.3.0`). To keep security boundaries tight and reviews fast, please follow the guidelines below.

## Assignment & E-Certificate Policy

1. **No Unassigned PRs:** Comment on an open [Optimus-Prime issue](https://github.com/dewangannitin858-create/Optimus-Prime/issues) or reach out via the maintainer's profile to get assigned before starting work.
2. **Follow Assigned Stack & Boundaries:** Respect Python `3.12+`, package boundaries, folder layout, and defensive-only scope.
3. **Contributor E-Certificate:** Officially assigned contributors whose Pull Requests follow project standards and are **verified and merged** into `main` receive an **Optimus-Prime Contributor E-Certificate** upon milestone completion.

## Environment Setup

- **Python:** Use **Python `3.12+`** (declared in [`pyproject.toml`](pyproject.toml)).
- **Editable install:**

  ```powershell
  python -m pip install -e ".[dev]"
  ```

  *(If upgrading an existing `0.1.0` editable install, refresh metadata with `python -m pip install --no-deps --no-build-isolation -e .` once `setuptools==80.9.0` is installed.)*

- **VS Code / Pylance:** Select your Python `3.12` interpreter and ensure Pylance reads [`pyrightconfig.json`](pyrightconfig.json) (which sets `"pythonVersion": "3.12"` and workspace `extraPaths`).

## Branch, PR & Commit Workflow

1. Get assigned on an [issue](https://github.com/dewangannitin858-create/Optimus-Prime/issues).
2. Create a topic branch from `main` (e.g., `git checkout -b feat/your-module`). Note: `main` branch protection expects changes via Pull Requests when enforced.
3. Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `ci:`).
4. Run all mandatory pre-PR checks below before opening your Pull Request targeting `main`.
5. Complete the checklist in [`.github/pull_request_template.md`](.github/pull_request_template.md) and wait for manual review.

## Mandatory Pre-PR Checks

Run every command from the repository root (see also [Local Verification Runbook](docs/local-verification.md)):

```powershell
pytest -v
python -m compileall -q packages tests
python -m bandit -r packages -ll -ii
optimus-prime --audit-containers
git diff --check
```

Expectations:
- `pytest -v`: **0 failed, 0 skipped**
- `python -m compileall -q packages tests`: exit `0`
- `python -m bandit -r packages -ll -ii`: **0 Medium / 0 High** findings
- `optimus-prime --audit-containers`: exit `0` with `ok: true` (no new `high`/`critical` findings)
- `git diff --check`: clean, with zero new Pylance/import errors in edited files

## Security Rules

- Keep local scratch notes and planning docs inside gitignored `private/` (see [`.gitignore`](.gitignore)).
- Never commit `.env` files, API keys, tokens, credentials, private keys, certificates, or local forensic logs.
- Never weaken loopback-only restrictions, `dry_run=True` locks, inert `DEEP`/`EXTREME` stubs, sandbox/lab hardening flags, local-only Ollama routing, or SHA-pinned actions in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- Do not add unsolicited third-party dependencies, telemetry, tracking, or external network fallbacks.
- Report security vulnerabilities **exclusively** via [`SECURITY.md`](SECURITY.md) — never in public issues or PRs.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md) in all discussions and reviews.

## Showcase Site & Telemetry Rules

- Keep the Python toolkit in `packages/` loopback-only and zero-telemetry; do not add external calls or tracking to it.
- `site/api/telemetry.js` may store only integer visit/probe/blocked counters and the last five UTC-minute sanitized rule events.
- Never place raw Arena payloads, IP addresses, cookies, secrets, tokens, URLs, user identities, or free-form text in the HUD or telemetry endpoint.
- Emit and accept only allowlisted rule IDs with `BLOCKED`, `FLAGGED`, or `ALLOWED` verdicts; update the HUD allowlist, endpoint allowlist, and static tests together.
- Keep `site/` on strict same-origin resources: no CDNs, trackers, inline scripts/styles, unsafe DOM sinks, or external WebSocket/network protocols.
- Run the full pre-PR checks above, including site static checks, before submitting a showcase or telemetry change.

## Maintainer & Contributors

- **Verified maintainer:** Nitin Kumar Dewangan ([@dewangannitin858-create](https://github.com/dewangannitin858-create)).
- Accepted Open Challenge findings and merged, verified Pull Request contributors will be acknowledged here as they are accepted. No contributor names are fabricated or assigned by this guide.
