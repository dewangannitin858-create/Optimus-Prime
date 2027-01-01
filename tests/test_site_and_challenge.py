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
    assert "HTTP_200_BASELINE" in app_js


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
