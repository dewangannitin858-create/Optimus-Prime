# Optimus-Prime (formerly BeeSecure): Round 1 Red-vs-Blue Hardening Report

This historical report preserves the BeeSecure-era package names and recorded
Round 1 results. Those internal module identifiers remain unchanged in
Optimus-Prime for compatibility and audit traceability.

Scope: static review of package/configuration and adversarial pytest cases
using temporary files, mocks, and loopback-only HTTP. No reference programs or
external targets were run.

See the [Round 2 report](red-vs-blue-round2-report.md) for all 100 attack
cases, their recorded baselines, final verification, and residual risks.

| Simulated attack | Reference threat category | Initial result | Hardening applied | Residual risk |
| --- | --- | --- | --- | --- |
| YAML duplicate-key shadowing, alias graphs, null bytes, deep documents, Windows paths and symlink escape | `recon`, `analyst` | GAP: duplicate keys were accepted; other malformed/path cases were rejected. | Detect duplicate mapping keys; bounded descriptor-based reads; reject symlink/junction path components and traversal. | Windows symlink creation was unavailable to pytest, so escape behavior was simulated; filesystem race testing on Windows remains limited. |
| Encoded/mapped IPs, hostname tricks, TCP/TLS timeout, terminal injection and firewall permission errors | `recon`, `decepticon` | PASS for tested CLI boundaries. | Retained loopback-only validation, fixed TCP port set, short timeouts, generic parse errors and read-only permission fallback. | Checks cover a small local TCP set; they do not audit UDP or remote hosts. |
| Prompt-injection observations, state tampering, deep or oversized graph input | `analyst`, `exploit` | GAP: arbitrary-depth/size observations passed through. | Enforce JSON-only observations, depth/count/byte limits; control fields are not propagated as policy. | Observation text remains untrusted data; Deep/Extreme remain interface-only. |
| Local-model SSRF encodings, redirect escape and proxy environment variables | `recon`, `exploit` | GAP: mapped loopback encoding was accepted and redirects were not blocked. Proxy configuration was already empty; the first probe was corrected to inspect opener construction. | Reject IPv4-mapped addresses; disable proxy discovery and refuse redirects; bound timeout, prompt and response size. | Ollama itself was not contacted; only mocked/structural behavior was tested. |
| Empty, whitespace, short and low-diversity API tokens; constant-time verification | `decepticon`, `analyst` | GAP: weak tokens were accepted. | Require URL-safe, non-whitespace tokens with minimum length and a character-entropy heuristic; preserve `compare_digest`. | Entropy heuristics cannot prove randomness; deployments must generate tokens with a cryptographic source. |
| Deep/oversized JSON, forwarded-IP spoofing and client-state exhaustion | `decepticon`, `analyst` | GAP: deeply nested JSON could escape as a parser error. | Catch recursion failure; bound bodies and client-table size; rate-limit on the socket peer, not forwarding headers. | Limiting is per process and in-memory, not distributed. |
| Unsupported HTTP method and cache/security-header handling | `decepticon`, `finding_reporter` | GAP: unsupported methods used the default 501 response and cache policy was absent. | Return bounded JSON 405 responses and set no-store and defensive response headers. | API is intentionally loopback-only and serves only status. |
| CRLF/ANSI/JSON log injection and log-volume flooding | `soundwave`, `finding_reporter` | GAP: event volume had no cap; injected labels were already sanitized. | Sanitize labels and apply a bounded per-instance event window with an explicit rate-limited result. | Limiting is per logger instance; durable centralized log quota is outside this client. |
| Doctor path traversal, symlink escape/race, special files, oversized files and altered baselines | `forensicator`, `recon` | GAP: caller paths were unrestricted and file size was unbounded; Windows prevented live symlink setup. | Require a root directory; reject traversal, links/junctions and non-regular files; use no-follow/opened-file identity checks and a 64 MiB ceiling. | Windows lacks POSIX `O_NOFOLLOW`; identity rechecks mitigate but do not replace a privileged OS-level handle policy. |
| Middle-line edit/deletion in integrity log | `forensicator`, `finding_verifier` | GAP: no hash-chain log existed. | Add canonical SHA-256 chained append records, bounded writes and full sequence/hash verification. | A privileged writer able to rewrite and re-hash the entire log can forge it; an external trusted head/checkpoint is needed to detect that or tail truncation. |
| Container privilege, network, resource and build-context misconfiguration | `exploit`, `supply_chain_operator` | GAP: CPU/memory/PID caps and `.dockerignore` were absent. | Require non-root, read-only root, dropped capabilities, no-new-privileges, no network/ports, resource caps and secret/cache exclusions. Use a patch-version Python base tag. | Docker was not run; the base image tag is not digest-pinned. |
| Dynamic-import/unsafe-deserialization/TLS-bypass hygiene blind spots | `supply_chain_operator`, `contract_auditor` | GAP: the static hygiene test did not cover the requested bypass patterns. | Expand scanning across package sources for dynamic imports, unsafe loaders, process APIs, serializers, weak temp APIs, unverified TLS and secret literals. | Static string checks are not a substitute for dependency review or semantic analysis. |
| Python 3.12 compatibility and required CI coverage | `supply_chain_operator` | GAP: metadata required 3.13 and CI was absent. | Set the package floor to 3.12; add least-permission CI with SHA-pinned actions, dependency check, compile check and pytest. | Workflow was not run on GitHub-hosted runners. |
| Mutable dependency ranges | `supply_chain_operator` | GAP: runtime, test and build dependencies used ranges. | Pin PyYAML, pytest and setuptools versions. | Pins are not hash-locked; dependency artifact provenance remains a supply-chain consideration. |

The initial adversarial pass had 12 failing test functions. One failure was a
test-probe mismatch about how `urllib` registers an empty proxy handler; the
runtime already disabled environment proxies, and the test now verifies the
configured handler inputs. The two static-review file-race findings and the
reproducibility gaps were also addressed. Final local verification is recorded
in the task report; no hosted CI or Docker runtime execution is claimed.
