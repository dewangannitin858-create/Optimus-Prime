from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SITE_DIR = ROOT / "site"
EXPECTED_CSP = (
    "default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'none';"
)


def test_site_assets_and_logo_present() -> None:
    index_html = SITE_DIR / "index.html"
    styles_css = SITE_DIR / "styles.css"
    app_js = SITE_DIR / "app.js"
    hud_css = SITE_DIR / "hud.css"
    hud_js = SITE_DIR / "hud.js"
    telemetry_js = SITE_DIR / "api" / "telemetry.js"
    vercel_json = SITE_DIR / "vercel.json"
    site_logo = SITE_DIR / "assets" / "optimus-prime-logo.jpg"
    root_logo = ROOT / "assets" / "optimus-prime-logo.jpg"

    for asset in (
        index_html,
        styles_css,
        app_js,
        hud_css,
        hud_js,
        telemetry_js,
        vercel_json,
        site_logo,
        root_logo,
    ):
        assert asset.is_file(), f"missing asset: {asset}"
        assert asset.stat().st_size > 0, f"empty asset: {asset}"

    for asset in (hud_css, hud_js, telemetry_js, vercel_json):
        assert asset.stat().st_size <= 40_000, f"asset unexpectedly large: {asset}"

    assert (
        hashlib.sha256(site_logo.read_bytes()).digest()
        == hashlib.sha256(root_logo.read_bytes()).digest()
    )


def test_site_html_enforces_strict_csp_and_no_inline_code() -> None:
    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    assert f'<meta http-equiv="Content-Security-Policy" content="{EXPECTED_CSP}"' in html
    assert "<style" not in html.casefold()
    assert not re.search(r"""\sstyle\s*=""", html, re.IGNORECASE)
    assert not re.search(r"""\son[a-z]+\s*=""", html, re.IGNORECASE)

    # Only external-src-free script tags are allowed.
    for match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.IGNORECASE | re.DOTALL):
        attrs, body = match.group(1), match.group(2)
        assert 'src="app.js"' in attrs or 'src="hud.js"' in attrs
        assert "http://" not in attrs.casefold()
        assert "https://" not in attrs.casefold()
        assert body.strip() == ""

    assert not re.search(
        r"""<(?:link|img|iframe|object|embed|source)\b[^>]*\b(?:href|src)\s*=\s*["']https?:""",
        html,
        re.IGNORECASE,
    )


def test_site_js_and_css_have_no_dom_sinks_or_external_network_calls() -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    hud_js = (SITE_DIR / "hud.js").read_text(encoding="utf-8")
    css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    hud_css = (SITE_DIR / "hud.css").read_text(encoding="utf-8")

    forbidden_js = (
        "inner" + "HTML",
        "outer" + "HTML",
        "insertAdjacent" + "HTML",
        "document." + "write",
        "ev" + "al(",
        "new Function",
        "XMLHttpRequest",
        "WebSocket",
        "EventSource",
    )
    for token in forbidden_js:
        assert token not in app_js, f"forbidden JS pattern in app.js: {token}"
        assert token not in hud_js, f"forbidden JS pattern in hud.js: {token}"

    assert "wss://" not in app_js
    assert "wss://" not in hud_js
    assert 'fetch("/api/telemetry"' in hud_js
    assert "fetch(\"http://" not in hud_js
    assert "fetch(\"https://" not in hud_js

    assert not re.search(r"""@import\b""", css, re.IGNORECASE)
    assert not re.search(r"""url\(\s*["']?https?:""", css, re.IGNORECASE)
    assert not re.search(r"""@import\b""", hud_css, re.IGNORECASE)
    assert not re.search(r"""url\(\s*["']?https?:""", hud_css, re.IGNORECASE)


def test_site_local_asset_references_resolve() -> None:
    html = (SITE_DIR / "index.html").read_text(encoding="utf-8")
    for match in re.finditer(r"""\b(?:src|href)="([^"]+)""", html):
        target = match.group(1).strip()
        if target.startswith(("#", "http://", "https://", "mailto:", "data:")):
            continue
        rel = target.split("#", 1)[0]
        resolved = (SITE_DIR / rel).resolve()
        resolved.relative_to(SITE_DIR.resolve())
        assert resolved.is_file(), f"broken local site reference: {target}"


def test_hud_sanitizes_allowlisted_events_and_polls_same_origin() -> None:
    hud_js = (SITE_DIR / "hud.js").read_text(encoding="utf-8")
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    assert "new Set([" in hud_js
    assert "optimus:arena-event" in hud_js
    assert "textContent" in hud_js
    assert "AbortController" in hud_js
    assert "15000" in hud_js
    assert "sessionStorage" in hud_js
    assert 'fetch("/api/telemetry"' in hud_js
    assert "JSON.stringify(payload)" in hud_js
    assert "ruleId: ruleId" in hud_js
    assert "verdict: verdict" in hud_js
    assert "slice(0, 42)" in hud_js or "slice(0,42)" in hud_js
    assert "inner" + "HTML" not in hud_js
    assert "outer" + "HTML" not in hud_js
    assert "optimus:arena-event" in app_js
    assert "R7-005_DUP_HOST" in app_js
    assert "CL_TE_SMUGGLING" in app_js
    assert "REDACTION_PASS" in app_js
    assert "TOML_INVALID_BOUND" in app_js
    assert "CONTAINER_AUDIT_FLAG" in app_js
    assert "HTTP_ROUTE_BLOCKED" in hud_js
    assert "HTTP_ROUTE_BLOCKED" in (SITE_DIR / "api" / "telemetry.js").read_text(encoding="utf-8")
    assert "HTTP_AUTH_BLOCKED" in hud_js
    assert "HTTP_AUTH_BLOCKED" in (SITE_DIR / "api" / "telemetry.js").read_text(encoding="utf-8")
    assert "HTTP_HEADER_BLOCKED" in hud_js
    assert "HTTP_HEADER_BLOCKED" in (SITE_DIR / "api" / "telemetry.js").read_text(encoding="utf-8")
    assert "CONTAINER_AUDIT_CLEAN" in hud_js
    assert "CONTAINER_AUDIT_CLEAN" in (SITE_DIR / "api" / "telemetry.js").read_text(encoding="utf-8")
    assert "HTTP_200_BASELINE" in app_js


def test_arena_telemetry_mapping_and_explicit_evaluate_gate() -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    dispatch_start = app_js.index("function dispatchArenaEvent(result)")
    dispatch_end = app_js.index("function renderArenaResult(result, emitTelemetry)", dispatch_start)
    dispatch = app_js[dispatch_start:dispatch_end]
    render_start = dispatch_end
    render_end = app_js.index("function loadArenaModule(key)", render_start)
    render = app_js[render_start:render_end]

    assert 'httpFindingRules.indexOf("HTTP-TE-001") >= 0' in dispatch
    assert 'httpFindingRules.indexOf("HTTP-ROUTE-404") >= 0' in dispatch
    assert 'httpFindingRules.indexOf("HTTP-AUTH-401") >= 0' in dispatch
    assert 'httpFindingRules.indexOf("HTTP-CL-400") >= 0' in dispatch
    assert 'httpFindingRules.indexOf("HTTP-CRLF-002") >= 0' in dispatch
    assert 'httpFindingRules.indexOf("HTTP-HOST-002") >= 0' in dispatch
    assert dispatch.index('httpFindingRules.indexOf("HTTP-CRLF-002")') < dispatch.index(
        'httpFindingRules.indexOf("HTTP-AUTH-401")'
    )
    assert 'ruleId = "HTTP_ROUTE_BLOCKED"' in dispatch
    assert 'ruleId = "CL_TE_SMUGGLING"' in dispatch
    assert 'ruleId = "HTTP_AUTH_BLOCKED"' in dispatch
    assert 'ruleId = "HTTP_HEADER_BLOCKED"' in dispatch
    assert 'ruleId = hasFindings ? "CONTAINER_AUDIT_FLAG" : "CONTAINER_AUDIT_CLEAN"' in dispatch
    assert 'result.verdict !== "CLEAN"' in dispatch
    assert "if (emitTelemetry && result && result.verdict !== \"READY\")" in render

    assert "function evaluateHttp(raw, emitTelemetry)" in app_js
    assert "function evaluateRedaction(raw, emitTelemetry)" in app_js
    assert "function evaluatePolicy(raw, emitTelemetry)" in app_js
    assert "function evaluateContainer(raw, emitTelemetry)" in app_js
    assert "renderArenaResult(mod.evaluate(preset.text, false), false)" in app_js
    assert "renderArenaResult(mod.evaluate(arenaInput.value, false), false)" in app_js
    assert "renderArenaResult(ARENA_MODULES[activeArena].evaluate(arenaInput.value, true), true)" in app_js
    assert "renderArenaResult(ARENA_MODULES[activeArena].evaluate(\"\", false), false)" in app_js


def test_browser_policy_rejects_duplicate_toml_keys() -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    policy_start = app_js.index("function evaluatePolicy(raw, emitTelemetry)")
    policy_end = app_js.index("function isPlaceholderVal(rawVal)", policy_start)
    policy = app_js[policy_start:policy_end]
    assert "var seenKeysBySection = Object.create(null);" in policy
    assert "Object.prototype.hasOwnProperty.call(seenKeysBySection[section], key)" in policy
    assert 'rule: "POLICY-DUPLICATE", status: "BLOCKED"' in policy
    assert 'seenKeysBySection[section][key] = true;' in policy
    assert "continue;" in policy


def test_redaction_newline_display_and_http_content_type_parity() -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    redaction_start = app_js.index("function evaluateRedaction(raw, emitTelemetry)")
    redaction_end = app_js.index("var POLICY_SCHEMA", redaction_start)
    redaction = app_js[redaction_start:redaction_end]
    assert 'var text = pemMasked.replace(/\\r\\n?|\\n/g, " ");' in redaction
    assert r"raw.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi" in redaction
    assert "String.fromCharCode(parseInt(unicode || hex, 16))" in redaction
    assert "var hasControl = /[\\x00-\\x1f\\x7f" in redaction
    assert r"out.replace(/[^A-Za-z0-9 _.<>:=\/?&-]/g," in redaction
    assert "var stripped = out.replace(/[\\x00-\\x1f\\x7f" in redaction

    python_api = (
        ROOT / "packages" / "optimus-prime-server" / "src"
        / "optimus_prime_server" / "api.py"
    ).read_text(encoding="utf-8")
    assert 'content_type_values[0].split(";", 1)[0].strip().casefold()' in python_api
    assert 'ctypes[0].split(";", 1)[0].trim().toLowerCase()' in app_js
    sample = "application/json; charset=utf-8"
    assert sample.split(";", 1)[0].strip().casefold() == "application/json"


def test_http_header_redaction_and_host_trailing_whitespace_parity() -> None:
    from http.client import parse_headers
    from io import BytesIO

    from optimus_prime_server.api import _valid_host_header

    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    python_api = (
        ROOT / "packages" / "optimus-prime-server" / "src"
        / "optimus_prime_server" / "api.py"
    ).read_text(encoding="utf-8")

    assert 'var val = clean.slice(colon + 1).replace(/^[ \\t]*/, "");' in app_js
    assert "value != value.strip()" in python_api
    parsed_host = parse_headers(BytesIO(b"Host: 127.0.0.1 \r\n\r\n")).get_all("Host")[0]
    assert parsed_host == "127.0.0.1 "
    assert not _valid_host_header(parsed_host)
    assert 'detail: "Bare CR or LF detected in a header line."' in app_js
    assert 'detail: "Invalid Host header syntax."' in app_js
    crlf_finding = re.search(
        r'findings\.push\(\{ rule: "HTTP-CRLF-002".*?\}\);',
        app_js,
    )
    host_finding = re.search(
        r'findings\.push\(\{ rule: "HTTP-HOST-002".*?\}\);',
        app_js,
    )
    assert crlf_finding and "line.replace" not in crlf_finding.group(0)
    assert host_finding and "hosts[0]" not in host_finding.group(0)
    assert '{"error": "invalid_host_header"}' in python_api
    assert "self.send_error(400)" in python_api


def test_browser_simulator_covers_high_profile_redaction_and_container_rules() -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    responder = (
        ROOT / "packages" / "optimus-prime-deception" / "src"
        / "optimus_prime_deception" / "responder.py"
    ).read_text(encoding="utf-8")
    container_audit = (
        ROOT / "packages" / "optimus-prime-doctor" / "src"
        / "optimus_prime_doctor" / "container_audit.py"
    ).read_text(encoding="utf-8")

    assert "REDACT-PEM" in app_js
    assert 'rule: "REDACT-CTRL"' in app_js
    assert "PRIVATE KEY-----" in app_js
    assert "client[_-]?secret" in app_js
    assert "refresh_token" in app_js
    assert r"/\x1b\[[0-9;?]*[ -/]*[@-~]/g" in app_js
    assert r"/\bbearer\s+(?:" in app_js
    assert "REDACT-ASSIGN" in app_js
    assert "api[_-]?key" in app_js

    assert "COMPOSE-011" in app_js
    assert "SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL" in app_js
    assert r"USER\s+(?:" in app_js
    assert "IDENTIFIED\\s+BY" in app_js
    assert "DB-005" in app_js
    assert "listen_addresses" in app_js

    assert "_redact_pem_blocks" in responder
    assert "_ANSI_CSI" in responder
    assert "client[_-]?secret" in responder
    assert "refresh_token" in responder
    assert "COMPOSE-011" in container_audit
    assert "DB-005" in container_audit
    assert "postgresql.conf" in container_audit


def test_telemetry_endpoint_is_privacy_and_validation_safe() -> None:
    endpoint = (SITE_DIR / "api" / "telemetry.js").read_text(encoding="utf-8")
    assert "UPSTASH_REDIS_REST_URL" in endpoint
    assert "UPSTASH_REDIS_REST_TOKEN" in endpoint
    assert "503" in endpoint
    assert 'mode: "local", available: false' in endpoint
    assert "byteLength(serialized, \"utf8\") > 256" in endpoint
    assert "ALLOWED_VERDICTS" in endpoint
    assert "ALLOWED_RULE_IDS" in endpoint
    assert "op:visits" in endpoint
    assert "op:probes" in endpoint
    assert "op:blocked" in endpoint
    assert "op:recent" in endpoint
    assert "ltrim/op:recent/0/4" in endpoint
    assert "req.headers[\"content-type\"]" in endpoint
    assert "405" in endpoint
    assert "X-Content-Type-Options" in endpoint
    assert "Referrer-Policy" in endpoint
    assert "Cache-Control" in endpoint
    assert "client_ip" not in endpoint.lower()
    assert "user-agent" not in endpoint.lower()


def test_vercel_headers_keep_api_and_csp_sane() -> None:
    vercel = (SITE_DIR / "vercel.json").read_text(encoding="utf-8")
    assert "connect-src 'self'" in vercel
    assert "frame-ancestors 'none'" in vercel
    assert "X-Content-Type-Options" in vercel
    assert "Referrer-Policy" in vercel
    assert "Permissions-Policy" in vercel


def test_open_challenge_doc_exists_and_tracks_present() -> None:
    doc = ROOT / "OPEN-CHALLENGE.md"
    assert doc.is_file()
    text = doc.read_text(encoding="utf-8")
    for marker in ("Track A", "Track B", "Track C", "Track D", "Track E", "Track F", "127.0.0.1", "SECURITY.md"):
        assert marker in text, f"missing marker in OPEN-CHALLENGE.md: {marker}"
    assert "Open for first verified report" in text


def test_open_challenge_issue_template_parses_cleanly() -> None:
    template_path = ROOT / ".github" / "ISSUE_TEMPLATE" / "open_challenge.yml"
    assert template_path.is_file()
    parsed = yaml.safe_load(template_path.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict)
    assert parsed.get("name") == "Open Challenge Report"
    assert isinstance(parsed.get("description"), str) and parsed["description"]
    body = parsed.get("body")
    assert isinstance(body, list) and len(body) >= 5

    track_fields = [item for item in body if isinstance(item, dict) and item.get("id") == "track"]
    assert len(track_fields) == 1
    assert len(track_fields[0]["attributes"]["options"]) == 6

    checkbox_fields = [
        item for item in body if isinstance(item, dict) and item.get("id") == "scope_confirmation"
    ]
    assert len(checkbox_fields) == 1
    assert all(opt.get("required") is True for opt in checkbox_fields[0]["attributes"]["options"])
    assert "SECURITY.md" in template_path.read_text(encoding="utf-8")
