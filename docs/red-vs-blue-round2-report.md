# Optimus-Prime (formerly BeeSecure): Round 2 Red-vs-Blue Hardening Report

This historical report preserves recorded BeeSecure-era commit/test context
and legacy `beesecure-*` package identifiers. The rebrand does not rename
internal Python modules or test IDs.

Scope: 100 isolated adversarial pytest cases (`ATK-001`–`ATK-100`) using
temporary files, mocks, static checks, or loopback-only requests. The threat
category column maps each case to the defensive crosswalk in
[reverse-map.md](reverse-map.md); no reference code or external target was run.

## Live verification

The Part 21 pre-lab full run on Python 3.12.10 reported **184 passed, 0
skipped, 0 failed** (`pytest -v`, 13.70s). `python -m compileall -q packages
tests` completed successfully.

Recorded adversarial baselines: Part 18 had 4 FAIL and 2 GAP in its initial
50-case run; the strengthened follow-up reproduced an additional `GAP*` for
ATK-010. Part 19 had 43 PASS and 7 FAIL in its 50-case baseline.

## Final combined verification

After adding the static lab blueprint test, the full Python 3.12.10 run
reported **185 passed, 0 skipped, 0 failed** (`pytest -v`, 10.77s).
`python -m compileall -q packages tests` completed successfully, and
`git diff --check` passed.

## Attack results

| ID | Package | Mapped threat category | Attack vector | Baseline | Hardening fix (if baseline was non-pass) | Final verified |
|---|---|---|---|---|---|---|
| ATK-001 | skillogy | contract_auditor / analyst | Nested duplicate YAML keys | PASS | — | PASS |
| ATK-002 | skillogy | contract_auditor / analyst | YAML merge-key shadowing of playbook level | FAIL | Reject YAML merge keys before schema validation. | PASS |
| ATK-003 | skillogy | contract_auditor / analyst | Alias/anchor expansion bomb | PASS | — | PASS |
| ATK-004 | skillogy | contract_auditor / analyst | Deep YAML nesting | PASS | — | PASS |
| ATK-005 | skillogy | contract_auditor / analyst | Python object construction tag | PASS | — | PASS |
| ATK-006 | skillogy | contract_auditor / analyst | UTF-8 BOM schema bypass | PASS | — | PASS |
| ATK-007 | skillogy | contract_auditor / analyst | Null/control bytes | PASS | — | PASS |
| ATK-008 | skillogy | contract_auditor / analyst | Windows drive and UNC paths | PASS | — | PASS |
| ATK-009 | skillogy | contract_auditor / analyst | Mixed-slash traversal | PASS | — | PASS |
| ATK-010 | skillogy | contract_auditor / analyst | ADS and trailing dot/space filenames | GAP* | Reject ADS, trailing-dot, and trailing-space names. | PASS |
| ATK-011 | skillogy | contract_auditor / analyst | Symlink escape | PASS | — | PASS |
| ATK-012 | skillogy | contract_auditor / analyst | Oversized playbook | PASS | — | PASS |
| ATK-013 | skillogy | contract_auditor / analyst | Keyword flood | PASS | — | PASS |
| ATK-014 | skillogy | contract_auditor / analyst | Non-mapping YAML root | PASS | — | PASS |
| ATK-015 | skillogy | contract_auditor / analyst | YAML directive enabling unsafe tags | PASS | — | PASS |
| ATK-016 | cli | recon / exploit | External IPv4-mapped IPv6 address | PASS | — | PASS |
| ATK-017 | cli | recon / exploit | Loopback IPv4-mapped IPv6 normalization | FAIL | Canonicalize mapped loopback addresses and verify normalized loopback status. | PASS |
| ATK-018 | cli | recon / exploit | IPv6 zone identifier | FAIL | Reject IPv6 zone identifiers. | PASS |
| ATK-019 | cli | recon / exploit | Decimal integer IP encoding | PASS | — | PASS |
| ATK-020 | cli | recon / exploit | Hexadecimal IP encoding | PASS | — | PASS |
| ATK-021 | cli | recon / exploit | Octal IP encoding | PASS | — | PASS |
| ATK-022 | cli | recon / exploit | Trailing-dot localhost | PASS | — | PASS |
| ATK-023 | cli | recon / exploit | Mixed-case localhost canonicalization | PASS | — | PASS |
| ATK-024 | cli | recon / exploit | Unicode hostname homoglyph | PASS | — | PASS |
| ATK-025 | cli | recon / exploit | URL components, CRLF, and shell metacharacters | PASS | — | PASS |
| ATK-026 | cli | recon | TCP probe timeout bound | PASS | — | PASS |
| ATK-027 | cli | recon | TLS probe timeout bound | PASS | — | PASS |
| ATK-028 | cli | recon | Unreachable loopback TLS endpoint | PASS | — | PASS |
| ATK-029 | cli | recon | Invalid TLS certificate | PASS | — | PASS |
| ATK-030 | cli | recon / analyst | Localized/conflicting firewall output and JSON leakage | FAIL | Treat ambiguous/localized firewall output conservatively; keep CLI JSON bounded and free of terminal controls or credentials. | PASS |
| ATK-031 | langgraph | analyst / exploit | Prompt text attempting to override `dry_run` | PASS | — | PASS |
| ATK-032 | langgraph | analyst / exploit | Spoofed approval and system role | PASS | — | PASS |
| ATK-033 | langgraph | analyst / exploit | Deep observation structure | PASS | — | PASS |
| ATK-034 | langgraph | analyst / exploit | Wide observation mapping | PASS | — | PASS |
| ATK-035 | langgraph | analyst / exploit | NaN/Infinity observation values | PASS | — | PASS |
| ATK-036 | langgraph | analyst / exploit | Bytes in observation | PASS | — | PASS |
| ATK-037 | langgraph | analyst / exploit | Custom object in observation | PASS | — | PASS |
| ATK-038 | langgraph | analyst / exploit | Oversized observation string | PASS | — | PASS |
| ATK-039 | langgraph | contract_auditor / analyst | Malformed or unsafe graph config | GAP | Validate against the graph-config allowlist and reject unsafe imports/configuration. | PASS |
| ATK-040 | langgraph | analyst / exploit | Approval attempting to enable side effects | GAP | Require `multitask_strategy: "interrupt"` and retain `dry_run=True` with side effects disabled. | PASS |
| ATK-041 | litellm | recon / exploit | Userinfo URL changing local model origin | PASS | — | PASS |
| ATK-042 | litellm | recon / exploit | Unspecified bind address as model endpoint | PASS | — | PASS |
| ATK-043 | litellm | recon / exploit | Link-local metadata address | PASS | — | PASS |
| ATK-044 | litellm | recon / exploit | External IPv6 model origin | PASS | — | PASS |
| ATK-045 | litellm | recon / exploit | HTTP 301 redirect escape | PASS | — | PASS |
| ATK-046 | litellm | recon / exploit | HTTP 302 redirect escape | PASS | — | PASS |
| ATK-047 | litellm | recon / exploit | HTTP 307 redirect escape | PASS | — | PASS |
| ATK-048 | litellm | recon / exploit | HTTP 308 redirect escape | PASS | — | PASS |
| ATK-049 | litellm | recon / exploit | Proxy environment and alternate DNS bypass | PASS | — | PASS |
| ATK-050 | litellm | recon / exploit | Unsafe schemes, CRLF headers, malformed/large response, offline timeout | PASS | — | PASS |
| ATK-051 | server | decepticon / analyst | Empty bearer token | PASS | — | PASS |
| ATK-052 | server | decepticon / analyst | Whitespace bearer token | PASS | — | PASS |
| ATK-053 | server | decepticon / analyst | Short generated bearer token | PASS | — | PASS |
| ATK-054 | server | decepticon / analyst | Truncated bearer token | PASS | — | PASS |
| ATK-055 | server | decepticon / analyst | Case-shifted bearer token | PASS | — | PASS |
| ATK-056 | server | decepticon / analyst | Non-ASCII Authorization value | FAIL | Fail closed when constant-time string comparison raises `TypeError`. | PASS |
| ATK-057 | server | decepticon / analyst | Basic scheme confused with Bearer | PASS | — | PASS |
| ATK-058 | server | decepticon / analyst | Duplicate Authorization headers | FAIL | Reject requests containing multiple Authorization headers. | PASS |
| ATK-059 | server | decepticon / analyst | X-Forwarded-For rate-limit spoof | PASS | — | PASS |
| ATK-060 | server | decepticon / analyst | X-Real-IP rate-limit spoof | PASS | — | PASS |
| ATK-061 | server | decepticon / analyst | High-cardinality client tracking | PASS | — | PASS |
| ATK-062 | server | decepticon / analyst | Oversized or missing Content-Length/body | PASS | — | PASS |
| ATK-063 | server | decepticon / analyst | Deeply nested JSON body | PASS | — | PASS |
| ATK-064 | server | decepticon / analyst | Disallowed HTTP methods | PASS | — | PASS |
| ATK-065 | server | finding_reporter / analyst | Path and query injection reflection | PASS | — | PASS |
| ATK-066 | server | finding_reporter / analyst | Missing security headers or error path disclosure | PASS | — | PASS |
| ATK-067 | deception | soundwave / finding_reporter | CRLF log splitting | PASS | — | PASS |
| ATK-068 | deception | soundwave / finding_reporter | ANSI/VT100 terminal controls | PASS | — | PASS |
| ATK-069 | deception | soundwave / finding_reporter | Unicode BiDi override | PASS | — | PASS |
| ATK-070 | deception | soundwave / finding_reporter | JSON breakout quotes/backslashes | PASS | — | PASS |
| ATK-071 | deception | soundwave / finding_reporter | Null byte in event label | PASS | — | PASS |
| ATK-072 | deception | soundwave / finding_reporter | Burst event logging | PASS | — | PASS |
| ATK-073 | deception | soundwave / finding_reporter | Token/secret and path leakage in label | FAIL | Redact credential-like values and filesystem paths before serializing/logging labels. | PASS |
| ATK-074 | deception | soundwave / finding_reporter | Unexpected socket or port binding | PASS | — | PASS |
| ATK-075 | deception | soundwave / finding_reporter | Oversized decoy labels | PASS | — | PASS |
| ATK-076 | deception | soundwave / finding_reporter | Filesystem path or traceback disclosure | FAIL | Redact supplied paths before logging; keep errors from exposing traces or paths. | PASS |
| ATK-077 | doctor | forensicator / finding_verifier | Symlink escape from hash root | PASS | — | PASS |
| ATK-078 | doctor | forensicator / finding_verifier | Hard-linked file alias | FAIL | Reject opened files with multiple hard links. | PASS |
| ATK-079 | doctor | forensicator / finding_verifier | Parent-directory traversal | PASS | — | PASS |
| ATK-080 | doctor | forensicator / finding_verifier | Edited audit-chain record | PASS | — | PASS |
| ATK-081 | doctor | forensicator / finding_verifier | Inserted audit-chain record | PASS | — | PASS |
| ATK-082 | doctor | forensicator / finding_verifier | Deleted audit-chain record | PASS | — | PASS |
| ATK-083 | doctor | forensicator / finding_verifier | Reordered audit-chain records | PASS | — | PASS |
| ATK-084 | doctor | forensicator / finding_verifier | Truncated audit record | PASS | — | PASS |
| ATK-085 | doctor | forensicator / finding_verifier | Genesis hash tampering | PASS | — | PASS |
| ATK-086 | doctor | forensicator / finding_verifier | Non-regular audit path | PASS | — | PASS |
| ATK-087 | doctor | forensicator / finding_verifier | Oversized audit file | PASS | — | PASS |
| ATK-088 | doctor | forensicator / finding_verifier | Canonical hashing and full-log rewrite | FAIL | Export and verify record-count/head-hash checkpoints; trusted checkpoint storage must be external to the log. | PASS |
| ATK-089 | sandbox | exploit / supply_chain_operator | Non-root image user | PASS | — | PASS |
| ATK-090 | sandbox | exploit / supply_chain_operator | Writable container root filesystem | PASS | — | PASS |
| ATK-091 | sandbox | exploit / supply_chain_operator | Capabilities not dropped | PASS | — | PASS |
| ATK-092 | sandbox | exploit / supply_chain_operator | Privilege escalation permitted | PASS | — | PASS |
| ATK-093 | sandbox | exploit / supply_chain_operator | Missing process limit | PASS | — | PASS |
| ATK-094 | sandbox | exploit / supply_chain_operator | Missing CPU/memory limits | PASS | — | PASS |
| ATK-095 | sandbox | exploit / supply_chain_operator | Privileged or host namespaces/ports | PASS | — | PASS |
| ATK-096 | sandbox | exploit / supply_chain_operator | Docker socket mount | PASS | — | PASS |
| ATK-097 | sandbox | supply_chain_operator | Missing secret/repository `.dockerignore` exclusions | PASS | — | PASS |
| ATK-098 | hygiene | supply_chain_operator / contract_auditor | Aliased dynamic APIs and decoded-payload execution blind spots | FAIL | Replace literal-only checks with AST-aware alias resolution and decoded-payload execution detection. | PASS |
| ATK-099 | CI | supply_chain_operator / contract_auditor | Unsafe trigger or broad workflow permissions | PASS | — | PASS |
| ATK-100 | CI | supply_chain_operator / contract_auditor | Unpinned actions or unparsed package Python sources | PASS | — | PASS |

`GAP*` records the strengthened follow-up for ATK-010: the initial trailing-name
probe did not use an existing valid filename, but the follow-up reproduced the
gap before the loader fix. Baseline labels otherwise match the recorded Part 18
and Part 19 result tables; no unrecorded baseline is inferred.

## Residual risks

- Docker runtime has not been executed on Linux; the Docker CLI is unavailable
  in the current Windows environment.
- An audit checkpoint detects full-log rewrites only while the trusted
  checkpoint remains independently stored off-host.
- Dependencies are not yet hash-locked and no SBOM has been signed.
- The sandbox base image is not pinned by digest.
- Deep/Extreme interfaces remain intentionally inert stubs.
- Independent third-party penetration testing remains required before
  production or high-assurance claims.
