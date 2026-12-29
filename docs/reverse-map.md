# Optimus-Prime Defensive Architecture Crosswalk

Optimus-Prime (formerly BeeSecure) preserves its legacy Python module names
(`beesecure-*` distributions and `beesecure_*` imports) for compatibility and
audit traceability. The reference workspace currently declares three Python distributions
(`decepticon`, `decepticon-core`, and `decepticon-sdk`) and 21 named graphs.
Optimus-Prime separates its defensive responsibilities into the eight
internally named packages below; this is a functional crosswalk, not a port of
reference source code.

## Optimus-Prime package boundaries (legacy package identifiers)

| Internal package identifier | Defensive responsibility |
| --- | --- |
| `beesecure-skillogy` | Safely load and validate local defensive playbooks. |
| `beesecure-cli` | Run bounded, read-only checks against loopback only. |
| `beesecure-langgraph` | Describe the defensive graph and gated simulation nodes. |
| `beesecure-litellm` | Route prompts only to a local Ollama endpoint; no remote fallback. |
| `beesecure-sandbox` | Supply non-root container and restrictive runtime settings. |
| `beesecure-deception` | Format inert decoy responses and structured local logs. |
| `beesecure-doctor` | Read startup/process information and verify file hashes. |
| `beesecure-server` | Offer a loopback-only, authenticated, rate-limited HTTP API. |

## Graph name crosswalk

| Reference graph name | Optimus-Prime defensive equivalent |
| --- | --- |
| `decepticon` | Sentinel orchestration for local read-only checks. |
| `recon` | Local asset inventory limited to explicitly supplied local context. |
| `autohunt` | Scheduled review of local integrity and policy results. |
| `soundwave` | Defensive event triage and status summarization. |
| `exploit` | Remediation-plan simulation; no exploit execution. |
| `finding_verifier` | Read-only validation of reported findings. |
| `finding_reporter` | Structured defensive finding reports. |
| `postexploit` | Incident recovery and hardening checklist generation. |
| `analyst` | Defensive alert and configuration analysis. |
| `reverser` | Read-only file metadata and integrity inspection. |
| `contract_auditor` | Static review of supplied policy/configuration. |
| `cloud_hunter` | Review of supplied cloud posture evidence; no cloud enumeration. |
| `ad_operator` | Identity-policy review using supplied evidence only. |
| `phisher` | Phishing-report handling and awareness workflow; no credential capture. |
| `mobile_operator` | Mobile device posture review from supplied inventory. |
| `wireless_operator` | Wireless configuration checklist; no active probing. |
| `osint_operator` | Incident-context organization; no external collection. |
| `iot_operator` | IoT inventory and configuration review from supplied data. |
| `ics_operator` | Industrial-control safety checklist; no active interaction. |
| `forensicator` | Evidence integrity verification and read-only review. |
| `supply_chain_operator` | Dependency and provenance review from local manifests. |

The reference `telemetry-gateway` is intentionally excluded. Optimus-Prime does
not implement analytics, usage reporting, tracking, or outbound phone-home calls.

## Safety boundaries

The CLI accepts only `localhost` or loopback IP addresses and checks a small,
fixed list of TCP ports. TLS validation targets the same local-only boundary.
Firewall checks query the host's read-only status interface and report
unavailable/permission-denied results instead of changing rules. The current
playbook's credential-check entry is metadata only and is never executed.

Containment and auto-patcher nodes produce plans only. They reject
`dry_run=False`; an approval flag alone never enables a side effect. The HTTP
server and local model router also bind/connect only on loopback. No external
LLM provider or analytics destination is configured.
