from __future__ import annotations

import json
import re
import secrets
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from optimus_prime_cli.__main__ import main as cli_main
from optimus_prime_doctor import (
    DEFAULT_SECURITY_POLICY,
    export_static_report,
    load_security_policy,
    render_static_report_html,
)
from optimus_prime_server import RateLimiter, create_server

REPO_ROOT = Path(__file__).resolve().parents[1]
REQUIRED_HEADERS = {
    "cache-control": "no-store",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
}


def _gen_auth() -> str:
    return secrets.token_urlsafe(48)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _start_server(
    *,
    limiter: RateLimiter | None = None,
    max_concurrent_requests: int = 32,
):
    auth = _gen_auth()
    port = _free_port()
    server = create_server(
        auth,
        host="127.0.0.1",
        port=port,
        limiter=limiter,
        max_concurrent_requests=max_concurrent_requests,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port, auth


def _stop_server(server: Any, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def _raw_exchange(port: int, payload: bytes, *, timeout: float = 4.0) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    if b"\r\n\r\n" not in raw:
        return 0, {}, raw
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().casefold()] = v.strip()
    return status, headers, body


def _assert_security_headers(status: int, headers: dict[str, str], body: bytes, auth: str | None = None) -> None:
    for key, expected in REQUIRED_HEADERS.items():
        assert headers.get(key) == expected, f"HTTP {status}: header {key!r}={headers.get(key)!r} != {expected!r}"
    text = body.decode("utf-8", errors="replace")
    assert "Traceback" not in text
    assert "BaseHTTP" not in headers.get("server", "")
    if auth:
        assert auth not in text


# 1. Policy-Tamper Attacks (R7-001 to R7-004)
def test_R7_001_loads_repository_default_policy() -> None:
    policy = load_security_policy(REPO_ROOT / "policies" / "security-limits.toml")
    assert policy == DEFAULT_SECURITY_POLICY
    assert load_security_policy(None) == DEFAULT_SECURITY_POLICY


@pytest.mark.parametrize(
    "bad_toml",
    [
        "[server]\nmax_concurrent_requests = 999999\n",
        "[server]\nmax_body_bytes = -1\n",
        "[server]\nloopback_only = false\n",
        "[server]\nmax_body_bytes = true\n",
        "[server]\nunknown_setting = 1\n",
        "[rogue_section]\nenabled = true\n",
        "[server]\nmax_concurrent_requests = 64\nrequest_queue_size = 16\n",
        "[server]\nhandler_timeout_seconds = nan\n",
        "[server]\nbroken = [\n",
    ],
)
def test_R7_002_policy_rejects_tampered_values_and_unknown_keys(tmp_path: Path, bad_toml: str) -> None:
    policy_file = tmp_path / "bad.toml"
    policy_file.write_text(bad_toml, encoding="utf-8")
    with pytest.raises(ValueError):
        load_security_policy(policy_file)


def test_R7_003_policy_rejects_symlink_and_oversized_and_bad_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.toml"
    outside.write_text("[server]\nloopback_only = true\n", encoding="utf-8")
    link = tmp_path / "link.toml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link.write_text("[server]\nloopback_only = true\n", encoding="utf-8")
        orig = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda p: p == link or orig(p))
    with pytest.raises(ValueError, match="link"):
        load_security_policy(link)

    monkeypatch.undo()
    huge = tmp_path / "huge.toml"
    with huge.open("wb") as stream:
        stream.truncate(64 * 1024 + 1)
    with pytest.raises(ValueError, match="size"):
        load_security_policy(huge)

    invalid_utf8 = tmp_path / "bad_utf8.toml"
    invalid_utf8.write_bytes(b"\xff\xfe[server]\n")
    with pytest.raises(ValueError, match="UTF-8"):
        load_security_policy(invalid_utf8)


# 2. Protocol & Encoding Bypass Re-Attack (R7-004 to R7-011)
def test_R7_004_mixed_case_and_whitespace_header_smuggling_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        req = (
            f"POST /v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"aUtHoRiZaTiOn: Bearer {auth}\r\n"
            f"TrAnSfEr-EnCoDiNg: chunked\r\n"
            f"cOnTeNt-lEnGtH: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        status, headers, body = _raw_exchange(port, req)
        _assert_security_headers(status, headers, body, auth)
        assert status == 400

        req_ws = (
            f"POST /v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {auth}\r\n"
            f"Content-Length : 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        status, headers, body = _raw_exchange(port, req_ws)
        _assert_security_headers(status, headers, body, auth)
        assert status == 400
    finally:
        _stop_server(server, thread)


def test_R7_005_duplicate_host_headers_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        req = (
            f"POST /v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Host: evil.example\r\n"
            f"Authorization: Bearer {auth}\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        status, headers, body = _raw_exchange(port, req)
        _assert_security_headers(status, headers, body, auth)
        assert status == 400
    finally:
        _stop_server(server, thread)


def test_R7_006_absolute_form_request_target_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        req = (
            f"POST http://evil.example/v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {auth}\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        status, headers, body = _raw_exchange(port, req)
        _assert_security_headers(status, headers, body, auth)
        assert status in {400, 404}
    finally:
        _stop_server(server, thread)


def test_R7_007_malformed_transfer_encoding_combos_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        for te_value in ("gzip", "chunked, identity", "identity"):
            req = (
                f"POST /v1/status HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {auth}\r\n"
                f"Transfer-Encoding: {te_value}\r\n"
                f"Content-Length: 2\r\n"
                f"Connection: close\r\n\r\n{{}}"
            ).encode("utf-8")
            status, headers, body = _raw_exchange(port, req)
            _assert_security_headers(status, headers, body, auth)
            assert status == 400
    finally:
        _stop_server(server, thread)


def test_R7_008_invalid_utf8_and_overlong_json_key_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        for raw_body, expected in (
            (b"\xff\xfe", {400}),
            ((b'{"' + b"k" * 5000 + b'":1}'), {413}),
            ((b'{"' + b"k" * 2000 + b'":1}'), {400}),
        ):
            req = (
                f"POST /v1/status HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {auth}\r\n"
                f"Content-Length: {len(raw_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8") + raw_body
            status, headers, body = _raw_exchange(port, req)
            _assert_security_headers(status, headers, body, auth)
            assert status in expected
    finally:
        _stop_server(server, thread)


def test_R7_009_repeated_query_params_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        req = (
            f"POST /v1/status?a=1&a=2 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {auth}\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        status, headers, body = _raw_exchange(port, req)
        _assert_security_headers(status, headers, body, auth)
        assert status == 404
    finally:
        _stop_server(server, thread)


def test_R7_010_mixed_429_503_and_slowloris_burst_recovers() -> None:
    server, thread, port, auth = _start_server(
        limiter=RateLimiter(max_requests=2, window_seconds=60.0),
        max_concurrent_requests=2,
    )
    slow_sock: socket.socket | None = None
    try:
        slow_sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        slow_sock.sendall(b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        deadline = time.monotonic() + 2.0
        while server._connection_slots._value > 1 and time.monotonic() < deadline:  # type: ignore[attr-defined]
            time.sleep(0.01)

        def hit(_idx: int) -> tuple[int, dict[str, str], bytes]:
            req = (
                f"POST /v1/status HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {auth}\r\n"
                f"Content-Length: 2\r\n"
                f"Connection: close\r\n\r\n{{}}"
            ).encode("utf-8")
            return _raw_exchange(port, req, timeout=4.0)

        with ThreadPoolExecutor(max_workers=10) as pool:
            outcomes = list(pool.map(hit, range(10)))

        for status, headers, body in outcomes:
            assert status in {200, 429, 503}
            _assert_security_headers(status, headers, body, auth)

        slow_sock.settimeout(4.0)
        assert slow_sock.recv(4096) == b""
        slow_sock.close()
        slow_sock = None

        deadline = time.monotonic() + 2.0
        while server._connection_slots._value != 2 and time.monotonic() < deadline:  # type: ignore[attr-defined]
            time.sleep(0.02)
        assert server._connection_slots._value == 2  # type: ignore[attr-defined]
    finally:
        if slow_sock is not None:
            slow_sock.close()
        _stop_server(server, thread)


# 3. Deployment Scripts & Static-HTML Safety Audit (R7-011 to R7-013)
def test_R7_011_deployment_scripts_pass_static_safety_audit() -> None:
    scripts_dir = REPO_ROOT / "scripts"
    scripts = sorted(list(scripts_dir.glob("*.ps1")) + list(scripts_dir.glob("*.sh")))
    assert len(scripts) == 6
    banned_patterns = (
        r"(?i)\bInvoke-Expression\b",
        r"(?i)\biex\b",
        r"(?i)(?:^|[;&|\s])eval\s+",
        r"(?i)\b(?:curl|wget)\b[^|\r\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",
        r"0\.0\.0\.0",
        r"(?i)\brm\s+-rf\s+[^\"']",
    )
    for script in scripts:
        content = script.read_text(encoding="utf-8")
        for pattern in banned_patterns:
            assert not re.search(pattern, content), f"unsafe pattern {pattern!r} in {script.name}"


def test_R7_012_static_report_assets_enforce_strict_csp_and_no_dom_sinks() -> None:
    template = (REPO_ROOT / "assets" / "report-template.html").read_text(encoding="utf-8")
    js = (REPO_ROOT / "assets" / "report.js").read_text(encoding="utf-8")
    assert "default-src 'none'; script-src 'self'; style-src 'self';" in template
    for sink in ("innerHTML", "outerHTML", "document.write", "eval(", "Function(", "fetch(", "XMLHttpRequest", "http://", "https://"):
        assert sink not in js, f"unsafe sink or URL {sink!r} in report.js"
    assert "textContent" in js


def test_R7_013_export_report_escapes_xss_and_rejects_traversal_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    template = (REPO_ROOT / "assets" / "report-template.html").read_text(encoding="utf-8")
    xss_payload = {
        "container_audit": {
            "ok": False,
            "scanned_files": ["bad.yml"],
            "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
            "findings": [
                {
                    "rule_id": "TEST-XSS",
                    "severity": "high",
                    "file": "</script><script>alert(1)</script>",
                    "line": 1,
                    "message": "javascript:alert(1)\r\n\x1b[31m\u202e",
                    "snippet": "<img src=x onerror=alert(1)>",
                }
            ],
        },
        "sbom": {"schema_version": "test", "python_version": "3.12", "packages": [], "critical_files": {}},
    }
    rendered = render_static_report_html(xss_payload, template)
    assert "</script><script>" not in rendered
    assert "<img src=x" not in rendered
    assert "\x1b" not in rendered
    assert "\u202e" not in rendered
    assert "\\u003c/script\\u003e\\u003cscript\\u003e" in rendered
    assert "default-src 'none'; script-src 'self'; style-src 'self';" in rendered

    # End-to-end CLI export into temp directory
    out_file = tmp_path / "out" / "report.html"
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--export-report", str(out_file)])
    assert cli_main() == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["exported"] is True
    assert out_file.is_file()
    assert (out_file.parent / "report.css").is_file()
    assert (out_file.parent / "report.js").is_file()

    # Path traversal and non-.html rejected
    with pytest.raises(ValueError, match="traversal"):
        export_static_report(str(tmp_path / ".." / "escape.html"), repo_root=REPO_ROOT)
    with pytest.raises(ValueError, match=r"\.html"):
        export_static_report(tmp_path / "report.txt", repo_root=REPO_ROOT)

    # Symlink target rejected (real or simulated)
    outside = tmp_path / "outside.html"
    outside.write_text("x", encoding="utf-8")
    link = tmp_path / "linked.html"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link.write_text("x", encoding="utf-8")
        orig = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda p: p == link or orig(p))
    with pytest.raises(ValueError, match="link"):
        export_static_report(link, repo_root=REPO_ROOT)
