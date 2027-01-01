<p align="center">
  <img src="assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="180" />
</p>

# Optimus-Prime Security Policy

## Scope & Defensive-Only Statement

**Optimus-Prime** is a defensive, local-first security
diagnostics and hardening project. It is **not** an offensive exploitation
framework, payload generator, or malware toolkit.

Current design boundaries on `main`:

- **Loopback-only:** Diagnostics CLI and HTTP API bind to loopback addresses only.
- **Read-only by default:** Host, port, firewall, and hash checks perform read-only inspection.
- **Dry-run remediation:** Containment and auto-patcher graph nodes remain strictly `dry_run=True`, even with an approval flag.
- **Inert advanced interfaces:** `Deep` and `Extreme` level interfaces are currently inert stubs.
- **Zero telemetry:** Python local model routing disables proxies and has no external telemetry or phone-home fallback.
- **Audit integrity:** Hash-chained audit logs detect in-place edits or deletions when verified against an independently stored external checkpoint (head SHA-256 and record count).

## Supported Versions

| Track | Status | Notes |
| :--- | :--- | :--- |
| `main` branch (Python 3.12+) | Supported | Receives active hardening fixes and CI checks |
| Older snapshots / commits | Unsupported | Update to the latest commit on `main` |

## Reporting a Vulnerability

Please **do not** open a public issue containing exploit payloads, proof-of-concept weaponization code, credentials, or sensitive host details.

Instead:

1. Use [GitHub Private Vulnerability Reporting](https://github.com/dewangannitin858-create/Optimus-Prime/security/advisories/new), if enabled.
2. Include the affected package/path, steps to reproduce safely in an isolated local environment, expected vs. actual behavior, and suggested mitigation if known.
3. Wait for maintainer review and remediation before public disclosure.

If Private Vulnerability Reporting is not enabled, open a brief public issue requesting a private reporting channel **without** posting technical exploit details.

## Hosted Showcase Telemetry Scope

The optional hosted HUD and [`site/api/telemetry.js`](site/api/telemetry.js) collect only three aggregate integers (visitors, probes, blocked) and the last five sanitized rule-tag objects containing an allowlisted rule ID, allowlisted verdict, and UTC hour/minute. They never collect IP addresses, cookies, referrers, User-Agent values, raw Arena inputs, HTTP bodies, secrets, tokens, URLs, or user identities.

Report telemetry abuse, allowlist bypasses, or privacy regressions privately through the same private-reporting process above. Do not flood the Vercel endpoint or include real credentials in a public reproduction.

## Safe Testing Rules

- Test only on hosts and environments you own or have explicit permission to assess.
- Do not run untrusted offensive code on a daily-driver host; use an isolated disposable Linux VM or internal-only container network with no host mounts or external egress.
- Never commit `.env` files, tokens, keys, certificates, or local forensic logs.

## Current Limitations

- Container sandbox configs are statically audited and still require live execution verification inside an isolated Linux Docker host.
- Dependencies are not yet fully hash-locked with a signed SBOM, and container base images are not yet digest-pinned.
- This repository is an early-stage defensive prototype and should not be treated as certified or high-assurance production software without independent review and penetration testing.
