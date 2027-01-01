<p align="center">
  <img src="../assets/optimus-prime-logo.jpg" alt="Optimus-Prime Logo" width="180" />
</p>

# Playbooks

This directory holds declarative YAML defensive audit playbooks consumed by `optimus-prime` via [`load_playbook`](../packages/optimus-prime-skillogy/src/optimus_prime_skillogy/loader.py).

## Bundled Playbook

- [`normal-audit.yaml`](normal-audit.yaml) (`OPT-NORM-001`, level `NORMAL`): Defines the four baseline local audit checks:
  - `AUDIT_PORTS` (`MEDIUM`, `REPORT_AND_LOG`) — checks a fixed local TCP port set on loopback.
  - `CHECK_SSL` (`HIGH`, `ALERT_ADMIN`) — inspects TLS 1.2/1.3 and weak cipher markers on loopback port 443.
  - `SCAN_DEFAULT_CREDS` (`CRITICAL`, `FLAG_FOR_PATCH`) — currently returns `status: "not_executed"` (credential checks are not implemented in `v0.3.0`).
  - `VERIFY_FIREWALL` (`HIGH`, `RECOMMEND_LOCKDOWN`) — runs read-only host firewall status inspection.

> **Note:** `DEEP` and `EXTREME` interfaces in `optimus_prime_skillogy` are currently inert stubs (`status: "interface_only"`, `actions_available: False`).

## Required YAML Structure

A playbook document must be a YAML mapping containing **exactly** two top-level keys: `playbook` and `keywords`.

```yaml
playbook:
  id: OPT-NORM-001                         # non-empty string, max 80 chars
  name: "Normal Security Baseline Audit"   # non-empty string, max 160 chars
  level: "NORMAL"                          # NORMAL | DEEP | EXTREME (max 16 chars)
  target_os: ["windows", "linux", "macos"] # non-empty list of: windows | linux | macos
  engine: "Optimus-Prime-Sentinel-v1"      # non-empty string, max 80 chars

keywords:                                  # non-empty list, max 64 entries
  - code: "AUDIT_PORTS"                    # unique, matches ^[A-Z][A-Z0-9_]*$ (max 64 chars)
    description: "Scan and flag unexpected open TCP/UDP ports" # non-empty string, max 500 chars
    severity: "MEDIUM"                     # LOW | MEDIUM | HIGH | CRITICAL
    action: "REPORT_AND_LOG"               # REPORT_AND_LOG | ALERT_ADMIN | FLAG_FOR_PATCH | RECOMMEND_LOCKDOWN
```

### Allowed `keywords[].code` Values

| Code | CLI Behavior (`v0.3.0`) |
| --- | --- |
| `AUDIT_PORTS` | Read-only TCP connect check against the fixed local port set on loopback |
| `CHECK_SSL` | Read-only TLS 1.2/1.3 check on loopback port 443 |
| `SCAN_DEFAULT_CREDS` | Not implemented; reports `status: "not_executed"` |
| `VERIFY_FIREWALL` | Read-only local OS firewall status query |

Extra or missing keys at the root, `playbook`, or `keywords[i]` level raise `PlaybookError`.

## Loader-Enforced Safety Rules

`load_playbook()` rejects unsafe or malformed inputs with `PlaybookError`:

- **No unsafe YAML tags or `%TAG` constructors:** Composes and parses strictly with `yaml.SafeLoader` / `yaml.safe_load`, preventing arbitrary Python object construction (e.g., `!!python/object/apply:...` or custom tag directives).
- **No YAML merge keys:** Rejects `tag:yaml.org,2002:merge` (`<<`) during node inspection before schema validation so keys cannot be shadowed.
- **No duplicate mapping keys:** Walks every mapping node (top-level and nested) and rejects repeated `(tag, value)` keys.
- **Bounded alias/nesting handling:** Uses cycle-guarded node traversal (`visited` node-ID set), catches `yaml.YAMLError` and `RecursionError`, caps file size at **64 KiB** (`65536` bytes), and caps `keywords` at **64** unique entries. Alias-expanded or malformed structures fail schema validation safely as `PlaybookError`.
- **No path traversal or escape outside `playbooks/`:** Rejects `..` path segments (after normalizing `\` to `/`), absolute paths outside the `playbooks/` root (including Windows drive and UNC paths), and empty paths pointing at the root directory itself.
- **No Windows ADS or ambiguous trailing names:** Rejects any path component containing `:` (Alternate Data Streams) or ending with `.` or a space.
- **No symlinks, junctions, or non-regular files:** Rejects symlinks and junctions at every path component, opens files with `O_NOFOLLOW` where supported, verifies regular-file mode, and checks `(st_dev, st_ino)` identity consistency before, during, and after opening.
- **Strict UTF-8 and non-mapping root rejection:** Decodes strictly as UTF-8 within the 64 KiB limit (UTF-8 BOM is handled without bypassing schema checks), rejects null/control bytes via PyYAML parsing, and rejects non-mapping roots or missing/unknown fields.

## Validation Command

```powershell
optimus-prime --playbook normal-audit.yaml --host 127.0.0.1 --json
```
