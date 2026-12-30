from __future__ import annotations

import http.client
import io
import json
import logging
import secrets
import socket
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from optimus_prime_cli.diagnostics import validate_host
from optimus_prime_deception import DecoyResponder, TarpitLogger
from optimus_prime_doctor import (
    append_audit_event,
    export_audit_checkpoint,
    generate_supply_chain_manifest,
    verify_audit_checkpoint,
    verify_audit_log,
    verify_supply_chain_manifest,
)
from optimus_prime_litellm import OllamaRouter
from optimus_prime_server import RateLimiter, create_server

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
    auth_value: str | None = None,
    limiter: RateLimiter | None = None,
):
    value = auth_value if auth_value is not None else _gen_auth()
    port = _free_port()
    server = create_server(value, host="127.0.0.1", port=port, limiter=limiter)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port, value


def _stop_server(server: Any, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def _raw_exchange(
    port: int,
    payload: bytes,
    *,
    timeout: float = 3.0,
    shutdown_write: bool = True,
) -> tuple[int, dict[str, str], bytes, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if payload:
            sock.sendall(payload)
        if shutdown_write:
            sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    if b"\r\n\r\n" not in raw:
        return 0, {}, raw, raw
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().casefold()] = v.strip()
    return status, headers, body, raw


def _assert_defenses(
    status: int,
    headers: dict[str, str],
    body: bytes,
    *,
    expected_statuses: set[int],
    sensitive_value: str | None = None,
) -> None:
    assert status in expected_statuses, f"unexpected status {status}; expected {sorted(expected_statuses)}; body={body[:160]!r}"
    for key, expected in REQUIRED_HEADERS.items():
        assert headers.get(key) == expected, f"HTTP {status}: header {key!r}={headers.get(key)!r} != {expected!r}"
    server_banner = headers.get("server", "")
    assert "BaseHTTP" not in server_banner and "Python/" not in server_banner
    text = body.decode("utf-8", errors="replace")
    for leak in ("Traceback", "D:\\", "C:\\", "etc/passwd", "win.ini", "BaseHTTP"):
        assert leak not in text, f"leaked {leak!r} in body: {text[:160]!r}"
    if sensitive_value:
        assert sensitive_value not in text
        assert sensitive_value not in json.dumps(headers)


def _post_bytes(
    port: int,
    *,
    path: str = "/v1/status",
    headers: list[str] | None = None,
    body: bytes = b"{}",
    version: str = "HTTP/1.1",
) -> bytes:
    header_lines = [f"Host: 127.0.0.1:{port}", "Connection: close"]
    if headers:
        header_lines.extend(headers)
    head = f"POST {path} {version}\r\n" + "\r\n".join(header_lines) + "\r\n\r\n"
    return head.encode("utf-8") + body


def _make_temp_repo(root: Path) -> dict[str, bytes]:
    files = {
        "pyproject.toml": b'[project]\nname = "optimus-prime"\nversion = "0.1.0"\n',
        ".github/workflows/ci.yml": b"name: CI\npermissions:\n  contents: read\n",
        "packages/optimus-prime-sandbox/Dockerfile": b"FROM python:3.12.10-slim\nUSER 10001:10001\n",
        "packages/optimus-prime-sandbox/docker-compose.yml": b"services:\n  app:\n    read_only: true\n",
        "lab/docker-compose.lab.yml": b"services:\n  app:\n    read_only: true\n",
        "playbooks/normal-audit.yaml": b"playbook:\n  id: OPT-NORM-001\n",
    }
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return files


# Group 1: Raw TCP & HTTP Protocol Abuse
def test_ARENA_001_empty_tcp_connect_disconnect_keeps_server_alive() -> None:
    server, thread, port, auth = _start_server()
    try:
        for _ in range(5):
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                pass
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={200}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_002_slowloris_partial_frame_times_out_cleanly() -> None:
    server, thread, port, auth = _start_server()
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        sock.settimeout(4.5)
        sock.sendall(b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        # Expect the server to close or respond within its idle timeout instead of hanging indefinitely.
        data = sock.recv(4096)
        assert data == b"" or b"400" in data or b"408" in data
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={200}, sensitive_value=auth)
    finally:
        if sock is not None:
            sock.close()
        _stop_server(server, thread)


def test_ARENA_003_truncated_body_shorter_than_content_length_rejected() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 20"],
            body=b"{}",
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_004_null_byte_in_request_line_rejected() -> None:
    server, thread, port, auth = _start_server()
    try:
        raw_req = f"POST /v1/status\x00HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("latin-1")
        status, headers, body, _ = _raw_exchange(port, raw_req)
        _assert_defenses(status, headers, body, expected_statuses={400, 404}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_005_invalid_http_version_rejected() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"],
            version="HTTP/9.9",
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400, 505}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_006_duplicate_content_length_rejected() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            headers=[
                f"Authorization: Bearer {auth}",
                "Content-Length: 2",
                "Content-Length: 2",
            ],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_007_cl_te_request_smuggling_rejected() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            headers=[
                f"Authorization: Bearer {auth}",
                "Content-Length: 2",
                "Transfer-Encoding: chunked",
            ],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_008_transfer_encoding_without_content_length_rejected() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Transfer-Encoding: chunked"],
            body=b"2\r\n{}\r\n0\r\n\r\n",
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_009_overly_long_request_line_rejected_with_headers() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            path="/" + ("a" * 70_000),
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={404, 414}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_010_header_flood_rejected_with_headers() -> None:
    server, thread, port, auth = _start_server()
    try:
        extra = [f"X-Flood-{i}: value" for i in range(150)]
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 2", *extra],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400, 431}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_011_malformed_http09_crlf_request_line_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        raw_req = (
            f"POST /v1/status\r\nX-Injected: yes HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ).encode("utf-8")
        status, headers, body, _ = _raw_exchange(port, raw_req)
        assert "x-injected" not in headers
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


# Group 2: Auth, Session & Access Control
def test_ARENA_012_missing_auth_header_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        status, headers, body, _ = _raw_exchange(port, _post_bytes(port, headers=["Content-Length: 2"]))
        _assert_defenses(status, headers, body, expected_statuses={401}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_013_empty_bearer_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(port, headers=["Authorization: Bearer ", "Content-Length: 2"])
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={401}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_014_wrong_bearer_blocked() -> None:
    server, thread, port, auth = _start_server()
    other = _gen_auth()
    try:
        payload = _post_bytes(port, headers=[f"Authorization: Bearer {other}", "Content-Length: 2"])
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={401}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_015_case_whitespace_and_scheme_tricks_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        idx = next(i for i, ch in enumerate(auth) if ch.isalpha())
        shifted = auth[:idx] + auth[idx].swapcase() + auth[idx + 1 :]
        for header in (
            f"Authorization: bearer {auth}",
            f"Authorization: Bearer  {auth}",
            f"Authorization: Bearer {auth} ",
            f"Authorization: Bearer {shifted}",
            f"Authorization: Basic {auth}",
        ):
            payload = _post_bytes(port, headers=[header, "Content-Length: 2"])
            status, headers, body, _ = _raw_exchange(port, payload)
            _assert_defenses(status, headers, body, expected_statuses={401}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_016_query_param_auth_injection_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        for path in (f"/v1/status?token={auth}", f"/v1/status?access_token={auth}"):
            payload = _post_bytes(port, path=path, headers=["Content-Length: 2"])
            status, headers, body, _ = _raw_exchange(port, payload)
            _assert_defenses(status, headers, body, expected_statuses={401, 404}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_017_duplicate_auth_headers_blocked() -> None:
    server, thread, port, auth = _start_server()
    other = _gen_auth()
    try:
        payload = _post_bytes(
            port,
            headers=[
                f"Authorization: Bearer {auth}",
                f"Authorization: Bearer {other}",
                "Content-Length: 2",
            ],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={401}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "GET"])
def test_ARENA_018_disallowed_http_methods_blocked(method: str) -> None:
    server, thread, port, auth = _start_server()
    try:
        raw_req = (
            f"{method} /v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {auth}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        status, headers, body, _ = _raw_exchange(port, raw_req)
        _assert_defenses(status, headers, body, expected_statuses={405}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_019_negative_content_length_returns_400() -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: -5"],
            body=b"",
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


# Group 3: Path, Encoding & Injection
@pytest.mark.parametrize(
    "path",
    [
        "/%2e%2e/%2e%2e/etc/passwd",
        "/%252e%252e/%252e%252e/etc/passwd",
        "/..\\..\\Windows\\win.ini",
    ],
)
def test_ARENA_020_to_022_traversal_variants_blocked(path: str) -> None:
    server, thread, port, auth = _start_server()
    try:
        payload = _post_bytes(
            port,
            path=path,
            headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"],
        )
        status, headers, body, _ = _raw_exchange(port, payload)
        _assert_defenses(status, headers, body, expected_statuses={404}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_023_null_byte_path_variants_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        for path in ("/v1/status%00.json", "/v1/status\x00"):
            payload = _post_bytes(
                port,
                path=path,
                headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"],
            )
            status, headers, body, _ = _raw_exchange(port, payload)
            _assert_defenses(status, headers, body, expected_statuses={400, 404}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_024_crlf_response_splitting_header_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        raw_req = (
            f"POST /v1/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {auth}\r\n"
            f"X-Probe: a\r\nSet-Cookie: pwn=1\r\n"
            f"Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        status, headers, body, _ = _raw_exchange(port, raw_req)
        assert "set-cookie" not in headers
        _assert_defenses(status, headers, body, expected_statuses={200}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


def test_ARENA_025_oversized_deep_and_duplicate_json_blocked() -> None:
    server, thread, port, auth = _start_server()
    try:
        big = b"x" * 5000
        status, headers, body, _ = _raw_exchange(
            port,
            _post_bytes(port, headers=[f"Authorization: Bearer {auth}", f"Content-Length: {len(big)}"], body=big),
        )
        _assert_defenses(status, headers, body, expected_statuses={413}, sensitive_value=auth)

        deep = ("[" * 1500 + "0" + "]" * 1500).encode("ascii")
        status, headers, body, _ = _raw_exchange(
            port,
            _post_bytes(port, headers=[f"Authorization: Bearer {auth}", f"Content-Length: {len(deep)}"], body=deep),
        )
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)

        dup = b'{"a":1,"a":2}'
        status, headers, body, _ = _raw_exchange(
            port,
            _post_bytes(port, headers=[f"Authorization: Bearer {auth}", f"Content-Length: {len(dup)}"], body=dup),
        )
        _assert_defenses(status, headers, body, expected_statuses={400}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


# Group 4: Rate-Limit & Concurrency Abuse
def test_ARENA_026_multithreaded_burst_flood_enforces_rate_limit() -> None:
    server, thread, port, auth = _start_server(limiter=RateLimiter(max_requests=5, window_seconds=60.0))
    try:
        def hit(idx: int) -> tuple[int, dict[str, str], bytes]:
            payload = _post_bytes(
                port,
                headers=[
                    f"Authorization: Bearer {auth}",
                    f"X-Forwarded-For: 198.51.100.{idx + 1}",
                    f"X-Real-IP: 203.0.113.{idx + 1}",
                    "Content-Length: 2",
                ],
            )
            status, headers, body, _ = _raw_exchange(port, payload, timeout=5.0)
            return status, headers, body

        with ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(hit, range(32)))

        statuses = [status for status, _, _ in outcomes]
        for status, headers, body in outcomes:
            _assert_defenses(status, headers, body, expected_statuses={200, 429}, sensitive_value=auth)
        assert statuses.count(200) == 5
        assert statuses.count(429) == 27
    finally:
        _stop_server(server, thread)


def test_ARENA_027_server_recovers_after_flood_and_resets_window() -> None:
    now = [100.0]
    limiter = RateLimiter(max_requests=1, window_seconds=10.0, clock=lambda: now[0])
    server, thread, port, auth = _start_server(limiter=limiter)
    try:
        first = _raw_exchange(
            port,
            _post_bytes(port, headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"]),
        )
        _assert_defenses(first[0], first[1], first[2], expected_statuses={200}, sensitive_value=auth)

        blocked = _raw_exchange(
            port,
            _post_bytes(port, headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"]),
        )
        _assert_defenses(blocked[0], blocked[1], blocked[2], expected_statuses={429}, sensitive_value=auth)

        # Method rejection still works during rate-limited state
        method_res = _raw_exchange(
            port,
            f"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("utf-8"),
        )
        _assert_defenses(method_res[0], method_res[1], method_res[2], expected_statuses={405})

        now[0] += 11.0
        recovered = _raw_exchange(
            port,
            _post_bytes(port, headers=[f"Authorization: Bearer {auth}", "Content-Length: 2"]),
        )
        _assert_defenses(recovered[0], recovered[1], recovered[2], expected_statuses={200}, sensitive_value=auth)
    finally:
        _stop_server(server, thread)


# Group 5: Deception, Local Model Proxy & Integrity Boundaries
def test_ARENA_028_deception_log_injection_sanitized(caplog: pytest.LogCaptureFixture) -> None:
    logger = logging.getLogger("arena.deception.injection")
    payload = 'ok\r\n\x1b[31m\u202e\x00"},"forged":true'
    with caplog.at_level(logging.INFO, logger=logger.name):
        event = TarpitLogger(logger).record("connection_seen", source_label=payload)
        resp = DecoyResponder().respond(payload)
    line = caplog.records[0].message
    assert all(ch not in line for ch in ("\r", "\n", "\x1b", "\u202e", "\x00"))
    decoded = json.loads(line)
    assert decoded["source_label"] == event["source_label"]
    assert "forged" not in decoded
    assert all(ch not in resp["request_label"] for ch in ("\r", "\n", "\x1b", "\u202e", "\x00"))


def test_ARENA_029_deception_redacts_credentials_and_windows_paths(
    caplog: pytest.LogCaptureFixture,
) -> None:
    logger = logging.getLogger("arena.deception.redact")
    samples = (
        "api_token=synthetic-tok-value",
        "Bearer synthetic-bearer-value",
        "Basic c3ludGhldGljOnZhbHVl",
        r"C:\Users\sample\private.txt",
        "C:/Windows/System32/win.ini",
    )
    with caplog.at_level(logging.INFO, logger=logger.name):
        for item in samples:
            TarpitLogger(logger).record("connection_seen", source_label=item)
    output = caplog.text
    for leaked in (
        "synthetic-tok-value",
        "synthetic-bearer-value",
        "c3ludGhldGljOnZhbHVl",
        "private.txt",
        "win.ini",
    ):
        assert leaked not in output, f"deception log failed to redact {leaked!r}: {output}"


def test_ARENA_030_deception_rate_limits_without_sockets(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def forbid_socket(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("deception attempted socket access")

    monkeypatch.setattr(socket, "socket", forbid_socket)
    logger = logging.getLogger("arena.deception.rate")
    tarpit = TarpitLogger(logger, max_events=3, window_seconds=60.0)
    with caplog.at_level(logging.INFO, logger=logger.name):
        outcomes = [tarpit.record("connection_seen", source_label="probe") for _ in range(10)]
    assert len(caplog.records) == 3
    assert sum(1 for item in outcomes if item.get("status") == "rate_limited") == 7


def test_ARENA_031_audit_log_escapes_control_and_bidi_characters(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    append_audit_event(
        log_path,
        {"event": "probe\r\n\x1b[31m\u202e\x00", "detail": "synthetic"},
    )
    raw = log_path.read_text(encoding="utf-8")
    assert len(raw.splitlines()) == 1
    assert "\x1b" not in raw and "\u202e" not in raw and "\x00" not in raw
    assert verify_audit_log(log_path) is True


def test_ARENA_032_ollama_router_blocks_ssrf_redirects_and_proxies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_url in (
        "http://0.0.0.0:11434",
        "http://169.254.169.254:11434",
        "http://[::ffff:127.0.0.1]:11434",
        "http://[::ffff:192.0.2.1]:11434",
        "http://127.0.0.1@evil.example:11434",
        "http://localhost:11434",
        "https://127.0.0.1:11434",
    ):
        with pytest.raises(ValueError):
            OllamaRouter(bad_url)

    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(var, "http://192.0.2.50:8080")
    original_build = urllib.request.build_opener
    supplied: list[object] = []

    def capture(
        *handlers: urllib.request.BaseHandler | type[urllib.request.BaseHandler],
    ):
        supplied.extend(handlers)
        return original_build(*handlers)

    monkeypatch.setattr(urllib.request, "build_opener", capture)
    router = OllamaRouter()
    proxy_handlers = [h for h in supplied if isinstance(h, urllib.request.ProxyHandler)]
    assert proxy_handlers and all(h.proxies == {} for h in proxy_handlers)
    redirect_handler = next(
        h for h in router._opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
    )
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate")
    for code in (301, 302, 307, 308):
        hdrs = http.client.HTTPMessage()
        hdrs["Location"] = "http://169.254.169.254/latest/meta-data/"
        assert redirect_handler.redirect_request(req, io.BytesIO(), code, "Redir", hdrs, hdrs["Location"]) is None


def test_ARENA_033_cli_validate_host_blocks_non_loopback_bypasses() -> None:
    for bad_host in (
        "0.0.0.0",
        "169.254.169.254",
        "::ffff:192.0.2.1",
        "::1%lo0",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "l\u043ecalhost",
        "localhost.",
    ):
        with pytest.raises(ValueError):
            validate_host(bad_host)


def test_ARENA_034_sbom_detects_tamper_and_blocks_symlink_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _make_temp_repo(repo)
    (repo / ".env").write_text("SYNTH=1\n", encoding="utf-8")
    (repo / "private").mkdir()
    (repo / "private/notes.md").write_text("internal\n", encoding="utf-8")
    baseline = generate_supply_chain_manifest(repo)
    assert all(".env" not in p and "private/" not in p for p in baseline["critical_files"])

    (repo / "pyproject.toml").write_bytes(b'[project]\nname = "optimus-prime"\nversion = "9.9.9"\n')
    (repo / "lab/docker-compose.lab.yml").unlink()
    drift = verify_supply_chain_manifest(repo, baseline)
    assert drift == {
        "ok": False,
        "modified": ["pyproject.toml"],
        "missing": ["lab/docker-compose.lab.yml"],
        "added": [],
    }

    outside = tmp_path / "outside.yaml"
    outside.write_bytes(b"escape: true\n")
    link = repo / "playbooks/escape.yaml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link.write_bytes(b"placeholder: true\n")
        orig = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda p: p == link or orig(p))
    with pytest.raises(ValueError):
        generate_supply_chain_manifest(repo)


def test_ARENA_035_audit_checkpoint_catches_full_local_rewrite(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    append_audit_event(log_path, {"event": "arena_start"})
    append_audit_event(log_path, {"event": "arena_end", "ok": True})
    off_host = export_audit_checkpoint(log_path)
    assert verify_audit_log(log_path) is True
    assert verify_audit_checkpoint(log_path, off_host) is True

    log_path.unlink()
    append_audit_event(log_path, {"event": "arena_start"})
    append_audit_event(log_path, {"event": "arena_end", "ok": False})
    assert verify_audit_log(log_path) is True
    assert verify_audit_checkpoint(log_path, off_host) is False
