# 🐝🛡️ BeeSecure (Project Blue Army)

> **Autonomous Blue-Team Defense, Active Deception & System Diagnostics Platform**  
> Countering modern hackers and autonomous offensive AI agents.

![Status](https://img.shields.io/badge/Status-Active%20Development-yellow)
![Architecture](https://img.shields.io/badge/Edge-Cloudflare%20%2B%20AWS-orange)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-green)
![License](https://img.shields.io/badge/License-Source--Available%20(Restricted)-red)

## 🎯 Mission
Offensive AI agents have automated hacking. **BeeSecure** flips the battlefield by building a live, multi-agent **Autonomous Blue-Team Shield** capable of running security checks from **Normal to Extreme levels**—protected behind a Cloudflare + AWS zero-exposure architecture.

## Local Defensive Client

The public Python client provides bounded, read-only diagnostics. Install it
with Python 3.12 or newer:

```powershell
python -m pip install -e ".[dev]"
beesecure --playbook normal-audit.yaml --host 127.0.0.1 --json
```

CLI hosts are restricted to loopback addresses. The credential-check playbook
entry is metadata only; Deep/Extreme are inert interface stubs. Containment
and patch planning are dry-run-only, and the HTTP API binds to loopback.
See [the defensive architecture crosswalk](docs/reverse-map.md) for package
boundaries and safety notes.

The System Doctor can export and verify an audit-log checkpoint containing the
record count and head hash. Store that checkpoint independently of the log;
keeping it beside the log cannot detect a full rewrite by a local writer.
The implementation is in
[audit_log.py](packages/beesecure-doctor/src/beesecure_doctor/audit_log.py).

## Security, testing, and lab documentation

This project supports Python 3.12 and newer. On the current Python 3.12.10
environment, `pytest -v` reports **185 passed, 0 skipped, 0 failed**;
`python -m compileall -q packages tests` succeeds. See the [security
policy](SECURITY.md), the [Round 2 report](docs/red-vs-blue-round2-report.md),
and the [air-gapped lab blueprint guide](docs/red-vs-blue-lab-guide.md).
The lab guide is a static blueprint; Docker runtime verification on Linux has
not yet been performed.

## 🧠 Core Architecture (4 Blue-Team Agents)
1. **Sentinel Agent** — Real-time port, process, log, and anomaly detection.
2. **Containment Agent** — Instant isolation of suspicious routes and lateral movement.
3. **Deception (Tarpit) Agent** — Decoys and honeypots to trap human attackers and exhaust AI hacking agents.
4. **Auto-Patcher & System Doctor** — Automated firewall rule generation, malware/spyware diagnostics, and authorized forensic health checks.

## 🔒 Security & Open-Core Policy
To prevent adversarial reverse-engineering:
- **This public repository** hosts the cross-platform client shell, documentation, and standard defense playbook schemas.
- **The Core Defense Engine & Extreme Playbooks** run privately on our protected Cloudflare + AWS infrastructure.

## 🤝 Selected Contributors Program (Limited Seats)
We are onboarding a **limited, hand-picked group of contributors** to build the base and modules under guided architecture.

- **How it works:** We assign specific tasks, tech stack rules, and security standards.
- **Recognition:** Every contributor whose Pull Request is verified and merged will receive an **Official BeeSecure E-Certificate** upon milestone completion.
- **Want to join?** Read `CONTRIBUTING.md` or reach out via LinkedIn / GitHub Issues to get assigned a module before submitting any PR.

## 🗺️ Roadmap
- [x] Phase 1: Base Repository & Architecture Blueprint
- [ ] Phase 2: Cloudflare + AWS Free-Tier Private Engine Setup
- [ ] Phase 3: Cross-Platform Client (Windows, Linux, macOS)
- [ ] Phase 4: Defense Keyword Playbook Library (Normal → Extreme)
- [ ] Phase 5: Red vs. Blue Live Benchmark Testing

## 📜 License
**All Rights Reserved (Source-Available).** Viewing and contributing via approved Pull Requests is permitted. Unauthorized copying, redistribution, or commercial/offensive repurposing is strictly prohibited.
