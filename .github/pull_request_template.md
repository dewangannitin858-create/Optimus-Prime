## Summary

<!-- Briefly describe what this Pull Request changes and why. -->

- Related issue / assignment: `#`

## Defensive Verification Checklist

Before requesting review, please confirm each item:

- [ ] **Assignment:** This change follows an assigned issue per [`CONTRIBUTING.md`](../CONTRIBUTING.md).
- [ ] **Tests pass:** `pytest -v` completed locally with 0 failures and 0 skipped tests.
- [ ] **Syntax check:** `python -m compileall -q packages tests` completed with no errors.
- [ ] **Whitespace check:** `git diff --check` is clean.
- [ ] **No secrets or local artifacts:** No `.env` files, tokens, keys, certificates, credentials, `private/` notes, or local forensic logs are included.
- [ ] **Security boundaries preserved:** No loopback-only restrictions, `dry_run=True` locks, sandbox hardening flags, local-only model routing rules, or CI action SHA pins were weakened.
- [ ] **No telemetry or external calls:** No tracking, telemetry, or external network fallbacks were added.
- [ ] **Docs updated:** Relevant documentation (such as `README.md`, `CHANGELOG.md`, `playbooks/README.md`, or `SECURITY.md`) has been updated if behavior or interfaces changed.

## Test Output (Optional)

```text
# Paste brief pytest / compileall summary here
```
