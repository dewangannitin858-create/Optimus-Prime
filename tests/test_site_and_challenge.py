from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SITE_DIR = ROOT / "site"
EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none';"
)


def test_site_assets_and_logo_present() -> None:
    index_html = SITE_DIR / "index.html"
    styles_css = SITE_DIR / "styles.css"
    app_js = SITE_DIR / "app.js"
    site_logo = SITE_DIR / "assets" / "optimus-prime-logo.jpg"
    root_logo = ROOT / "assets" / "optimus-prime-logo.jpg"

    for asset in (index_html, styles_css, app_js, site_logo, root_logo):
        assert asset.is_file(), f"missing asset: {asset}"
        assert asset.stat().st_size > 0, f"empty asset: {asset}"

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
        assert 'src="app.js"' in attrs
        assert "http://" not in attrs.casefold()
        assert "https://" not in attrs.casefold()
        assert body.strip() == ""

    assert not re.search(
        r"""<(?:link|img|iframe|object|embed|source)\b[^>]*\b(?:href|src)\s*=\s*["']https?:""",
        html,
        re.IGNORECASE,
    )


def test_site_js_and_css_have_no_dom_sinks_or_network_calls() -> None:
    js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")

    forbidden_js = (
        "inner" + "HTML",
        "outer" + "HTML",
        "insertAdjacent" + "HTML",
        "document." + "write",
        "ev" + "al(",
        "new Function",
        "fet" + "ch(",
        "XMLHttpRequest",
        "WebSocket",
        "EventSource",
    )
    for token in forbidden_js:
        assert token not in js, f"forbidden JS pattern found: {token}"

    assert not re.search(r"""@import\b""", css, re.IGNORECASE)
    assert not re.search(r"""url\(\s*["']?https?:""", css, re.IGNORECASE)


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


def test_open_challenge_doc_exists_and_tracks_present() -> None:
    doc = ROOT / "OPEN-CHALLENGE.md"
    assert doc.is_file()
    text = doc.read_text(encoding="utf-8")
    for marker in ("Track A", "Track B", "Track C", "Track D", "Track E", "127.0.0.1", "SECURITY.md"):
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
    assert len(track_fields[0]["attributes"]["options"]) == 5

    checkbox_fields = [
        item for item in body if isinstance(item, dict) and item.get("id") == "scope_confirmation"
    ]
    assert len(checkbox_fields) == 1
    assert all(opt.get("required") is True for opt in checkbox_fields[0]["attributes"]["options"])
    assert "SECURITY.md" in template_path.read_text(encoding="utf-8")
