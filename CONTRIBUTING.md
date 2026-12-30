<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="180" />
</p>

# Contributing to Optimus-Prime

Thank you for your interest in **Optimus-Prime**. To
maintain security standards and architectural quality, please follow the
assignment and review process below.

## 📌 Rules Before You Contribute
1. **No Unassigned PRs:** Do not submit random Pull Requests. First, comment on an open Issue or reach out via LinkedIn to get selected and assigned a module.
2. **Follow Assigned Stack:** Follow the project's supported Python version,
   package boundaries, folder structure, and assigned coding guidelines.
3. **Security First:** Never commit API keys, tokens, credentials, or offensive exploit payloads. All PRs are manually reviewed before merging.

## 🏅 Official E-Certificate Policy
Contributors who:
- Get officially assigned a task/module,
- Follow all Optimus-Prime engineering standards, and
- Have their Pull Request **verified and merged** into `main`

will receive an **Optimus-Prime Contributor E-Certificate** once the milestone
is completed.

## Environment Baseline

- **Python:** Use **Python `3.12+`** (pinned baseline in [`pyproject.toml`](pyproject.toml)).
- **Editable install:** Install project and test dependencies from the repository root:

  ```powershell
  python -m pip install -e ".[dev]"
  ```

- **VS Code / Pylance:** Select your Python `3.12` interpreter and ensure Pylance reads [`pyrightconfig.json`](pyrightconfig.json) (which sets `"pythonVersion": "3.12"` and all workspace `extraPaths` under `packages/`).

## Mandatory Pre-PR Gates

Before opening or updating a Pull Request, run all local gates described in the [Local Verification Runbook](docs/local-verification.md):

1. `pytest -v` — must pass with **0 failed** and **0 skipped** tests.
2. `python -m compileall -q packages tests` — must exit cleanly with no syntax errors.
3. `git diff --check` — must report no whitespace or conflict-marker issues.
4. Run the CI static sandbox check against `packages/optimus-prime-sandbox` (see [docs/local-verification.md](docs/local-verification.md#1-test--static-hygiene-gate)).
5. Confirm **zero new Pylance/import errors** in edited files.

## Security Hygiene Rules

- Keep local scratch notes and private planning documents inside gitignored `private/` (see [`.gitignore`](.gitignore)).
- Never commit `.env` files, credentials, API tokens, private keys, certificates, or local forensic logs.
- Never weaken or bypass loopback-only restrictions, `dry_run=True` locks, inert `DEEP`/`EXTREME` stubs, sandbox hardening flags, local-only Ollama routing, or SHA-pinned GitHub Actions in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- Do not add telemetry, tracking, or external network fallbacks.
- Report security vulnerabilities **exclusively** via [`SECURITY.md`](SECURITY.md) — never in public issues or PR descriptions.

## Workflow
1. Request assignment on an [Optimus-Prime issue](https://github.com/dewangannitin858-create/Optimus-Prime/issues).
2. Create a feature branch (`git checkout -b feat/your-module`).
3. Commit with clear messages (`feat:`, `fix:`, `docs:`).
4. Open a Pull Request targeting `main` and wait for review.
