from __future__ import annotations

import json
import os
import re
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from optimus_prime_deception.responder import _safe_label
from optimus_prime_doctor import (
    AnomalyDetector,
    analyze_jsonl_events,
    audit_containers,
    load_security_policy,
    render_static_report_html,
)
from optimus_prime_doctor import container_audit, policy as policy_module, report_export, sbom
from optimus_prime_server import APIApplication, RateLimiter, create_server, verify_bearer_token


_TOKEN = "SyntheticToken0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ"


@pytest.fixture(scope="module")
def http_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = create_server(
        _TOKEN,
        host="127.0.0.1",
        port=port,
        limiter=RateLimiter(max_requests=1000),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _wire_request(
    port: int,
    request: bytes,
) -> tuple[int, bytes, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
        client.settimeout(2)
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            try:
                data = client.recv(4096)
            except ConnectionResetError:
                break
            if not data:
                break
            chunks.append(data)
    response = b"".join(chunks)
    if b"\r\n\r\n" not in response:
        return 0, b"", response
    head, body = response.split(b"\r\n\r\n", 1)
    status_line = head.split(b"\r\n", 1)[0]
    match = re.match(rb"HTTP/\d\.\d ([0-9]{3}) ", status_line)
    return (int(match.group(1)) if match else 0), head, body


def _post(
    port: int,
    body: bytes = b"{}",
    *,
    headers: tuple[bytes, ...] = (),
    path: bytes = b"/v1/status",
) -> tuple[int, bytes, bytes]:
    defaults = (
        b"Host: 127.0.0.1:" + str(port).encode("ascii"),
        b"Authorization: Bearer " + _TOKEN.encode("ascii"),
        b"Content-Length: " + str(len(body)).encode("ascii"),
        b"Content-Type: application/json",
        b"Connection: close",
    )
    request = b"POST " + path + b" HTTP/1.1\r\n"
    request += b"\r\n".join(headers + defaults) + b"\r\n\r\n" + body
    return _wire_request(port, request)


def _write_text(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


# HTTP/1.1 request framing and header requirements.
@pytest.mark.parametrize(
    ("name", "wire", "expected_status"),
    [
        (
            "missing-host",
            b"POST /v1/status HTTP/1.1\r\nAuthorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            400,
        ),
        (
            "multiple-host",
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            400,
        ),
        (
            "invalid-host-syntax",
            b"POST /v1/status HTTP/1.1\r\nHost: invalid host\r\nAuthorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            400,
        ),
        (
            "transfer-encoding-and-content-length",
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n"
            b"Connection: close\r\n\r\n{}",
            400,
        ),
        (
            "unequal-content-lengths",
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nContent-Length: 2\r\nContent-Length: 3\r\n"
            b"Connection: close\r\n\r\n{}",
            400,
        ),
        (
            "unsupported-transfer-coding",
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n"
            b"Connection: close\r\n\r\n{}",
            400,
        ),
        (
            "invalid-header-name",
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Bad@Header: synthetic\r\nAuthorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            400,
        ),
        (
            "bare-cr",
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r"
            b"Authorization: Bearer "
            + _TOKEN.encode()
            + b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            400,
        ),
        (
            "bare-lf",
            b"POST /v1/status HTTP/1.1\nHost: 127.0.0.1\n"
            b"Authorization: Bearer "
            + _TOKEN.encode()
            + b"\nContent-Length: 2\nConnection: close\n\n{}",
            400,
        ),
    ],
)
def test_http_framing_rejects_malformed_requests(
    http_server: int, name: str, wire: bytes, expected_status: int
) -> None:
    status, headers, _ = _wire_request(http_server, wire)
    assert status == expected_status, name
    assert b"Connection: close" in headers


def test_http_disallowed_method_is_rejected_and_closed(http_server: int) -> None:
    request = (
        b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:"
        + str(http_server).encode()
        + b"\r\nConnection: close\r\n\r\n"
    )
    status, headers, _ = _wire_request(http_server, request)
    assert status in {400, 405, 501}
    assert b"Connection: close" in headers


@pytest.mark.parametrize(
    ("wire", "expected_status"),
    [
        (
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer " + _TOKEN.encode() + b"\r\n"
            b"Content-Length: 2\r\nContent-Type: application/json\r\n"
            b"Connection: close\r\n\r\n{}",
            200,
        ),
        (
            b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Authorization: Bearer SYNTHETIC_BAD_TOKEN\r\nContent-Length: 2\r\n"
            b"Content-Type: application/json\r\nConnection: close\r\n\r\n{}",
            401,
        ),
        (
            b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Connection: close\r\n\r\n",
            405,
        ),
    ],
)
def test_http_valid_baselines_keep_expected_statuses(
    http_server: int, wire: bytes, expected_status: int
) -> None:
    status, _, _ = _wire_request(http_server, wire)
    assert status == expected_status


# Authentication, header multiplicity, and query parsing boundaries.
@pytest.mark.parametrize(
    "header",
    [
        None,
        "Basic SYNTHETIC_BAD_TOKEN",
        "Bearer",
        "Bearer  SYNTHETIC_BAD_TOKEN",
        "Bearer SYNTHETIC_BAD_TOKEN" + "X" * 10000,
    ],
)
def test_bearer_authentication_rejects_boundary_inputs(header: str | None) -> None:
    assert not verify_bearer_token(header, _TOKEN)


def test_duplicate_authorization_headers_are_unauthorized(http_server: int) -> None:
    status, _, body = _post(
        http_server,
        headers=(
            b"Authorization: Bearer " + _TOKEN.encode(),
            b"Authorization: Bearer SYNTHETIC_BAD_TOKEN",
        ),
    )
    assert status == 401
    assert json.loads(body) == {"error": "unauthorized"}


@pytest.mark.parametrize(
    "path",
    [
        "/v1/status?mode=ready&mode=ready",
        "/v1/status?mode=ready",
        "/v1/status?unexpected=synthetic",
    ],
)
def test_query_fields_do_not_change_exact_api_route(path: str) -> None:
    response = APIApplication(_TOKEN, RateLimiter(max_requests=10)).dispatch(
        path=path,
        authorization=f"Bearer {_TOKEN}",
        client_ip="127.0.0.1",
        body=b"{}",
    )
    assert response.status == 404


# JSON request-body and media-type boundaries.
@pytest.mark.parametrize(
    ("body", "expected_status"),
    [
        (b" " * 4097, 413),
        ((b'{"a":' * 500) + b"0" + (b"}" * 500), 400),
        (b'{"a":1,"a":2}', 400),
        (b'{"a":"\xff"}', 400),
        (b'{"value":NaN}', 400),
        (b'{"value":Infinity}', 400),
    ],
)
def test_json_body_validation_returns_clean_client_errors(
    http_server: int, body: bytes, expected_status: int
) -> None:
    status, _, response_body = _post(http_server, body)
    assert 400 <= status < 500
    assert status == expected_status
    assert b"internal" not in response_body.lower()


@pytest.mark.parametrize(
    ("content_type", "expected_status"),
    [
        (b"text/plain", 415),
        (b"application/json; charset=utf-8", 200),
    ],
)
def test_content_type_boundary(
    http_server: int, content_type: bytes, expected_status: int
) -> None:
    status, _, _ = _wire_request(
        http_server,
        b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"Authorization: Bearer "
        + _TOKEN.encode()
        + b"\r\nContent-Length: 2\r\nContent-Type: "
        + content_type
        + b"\r\nConnection: close\r\n\r\n{}",
    )
    assert status == expected_status


# Filesystem path normalization and input hygiene.
@pytest.mark.parametrize(
    "path",
    [
        "../outside.txt",
        "folder/../outside.txt",
        "folder\\..\\outside.txt",
        "folder%2f..%2foutside.txt",
        "folder%5c..%5coutside.txt",
        "report./output.txt",
        "report /output.txt",
        "CON/file.txt",
        "C:\\outside.txt",
    ],
)
def test_manifest_paths_reject_ambiguous_or_nonrelative_inputs(path: str) -> None:
    with pytest.raises(ValueError):
        sbom._validate_relative_path(path)


def test_report_target_accepts_valid_windows_absolute_path() -> None:
    target_path = Path(r"C:\synthetic reports\summary.html")
    if os.name == "nt":
        target = report_export._validate_output_path(target_path)
        assert str(target).casefold().endswith(r"synthetic reports\summary.html".casefold())
    else:
        with pytest.raises(ValueError):
            report_export._validate_output_path(target_path)


@pytest.mark.parametrize(
    "path",
    [
        "report.html/../outside.html",
        "C:\\reports\\NUL.html",
        "C:\\NUL\\report.html",
        "C:\\",
    ],
)
def test_report_output_rejects_traversal_and_reserved_names(path: str) -> None:
    with pytest.raises(ValueError):
        report_export._validate_output_path(path)


def test_report_output_rejects_symlink_target(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as directory:
        link = Path(directory) / "linked.html"
        link.write_text("synthetic", encoding="utf-8")
        original_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda candidate: candidate == link or original_is_symlink(candidate),
        )
        with pytest.raises(ValueError, match="symlink"):
            report_export._validate_output_path(link)


# Authentication, header, cookie, query, and path redaction stay deterministic.
def test_redaction_hides_benign_synthetic_markers() -> None:
    synthetic = (
        "Authorization: Bearer SYNTHETICBADTOKEN123 "
        "Cookie: session=SYNTHETICCOOKIE123 "
        "https://example.invalid/path?token=SYNTHETICQUERY123 "
        r"C:\synthetic\private\report.txt"
    )
    safe = _safe_label(synthetic)
    assert "SYNTHETICBADTOKEN123" not in safe
    assert "SYNTHETICCOOKIE123" not in safe
    assert "SYNTHETICQUERY123" not in safe
    assert r"C:\synthetic\private\report.txt" not in safe
    assert "syntheticprivate" not in safe
    assert "reporttxt" not in safe
    assert container_audit._redact_snippet("api_token=SYNTHETICPLACEHOLDER123") == (
        "api_token=<redacted>"
    )


def test_long_repetitive_redaction_is_bounded_and_repeatable() -> None:
    sample = "synthetic benign label " * 4000
    started = time.perf_counter()
    first = _safe_label(sample)
    elapsed = time.perf_counter() - started
    second = _safe_label(sample)
    assert first == second
    assert elapsed < 1.0


# Policy parsing fails closed on type, range, schema, and file-boundary violations.
@pytest.mark.parametrize(
    "policy_text",
    [
        "[server]\nmax_body_bytes = true\n",
        "[server]\nmax_body_bytes = false\n",
        "[server]\nmax_body_bytes = 64.0\n",
        "[server]\nmax_body_bytes = 0\n",
        "[server]\nmax_body_bytes = -1\n",
        "[server]\nmax_body_bytes = 65537\n",
        "[server]\nmax_concurrent_requests = 10\nrequest_queue_size = 8\n",
        "[server]\nloopback_only = false\n",
        "[server]\nunknown_setting = 1\n",
        "[unknown]\nvalue = 1\n",
        "[server\nmax_body_bytes = 4096\n",
    ],
)
def test_policy_rejects_invalid_toml_contracts(policy_text: str) -> None:
    with tempfile.TemporaryDirectory() as directory:
        policy_path = _write_text(Path(directory) / "policy.toml", policy_text)
        with pytest.raises(ValueError):
            load_security_policy(policy_path)


def test_policy_file_boundaries_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        missing = root / "missing.toml"
        with pytest.raises(ValueError, match="inspect"):
            load_security_policy(missing)

        invalid_utf8 = root / "invalid.toml"
        invalid_utf8.write_bytes(b"[server]\nmax_body_bytes = \xff\n")
        with pytest.raises(ValueError, match="UTF-8"):
            load_security_policy(invalid_utf8)

        oversized = root / "oversized.toml"
        oversized.write_bytes(b"#" * (policy_module.MAX_POLICY_FILE_BYTES + 1))
        with pytest.raises(ValueError, match="size"):
            load_security_policy(oversized)

        real_file = root / "real.toml"
        real_file.write_text("[server]\nmax_body_bytes = 4096\n", encoding="utf-8")
        link = root / "linked.toml"
        try:
            link.symlink_to(real_file)
        except (OSError, NotImplementedError):
            link.write_text(real_file.read_text(encoding="utf-8"), encoding="utf-8")
            original_is_symlink = Path.is_symlink
            monkeypatch.setattr(
                Path,
                "is_symlink",
                lambda candidate: candidate == link or original_is_symlink(candidate),
            )
            with pytest.raises(ValueError, match="symlink"):
                load_security_policy(link)
        else:
            with pytest.raises(ValueError, match="symlink"):
                load_security_policy(link)

# Static auditor contracts cover common configurations and a shell-expansion negative control.
def test_static_auditor_reports_synthetic_policy_violations() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        _write_text(
            root / "Dockerfile",
            "FROM python:latest\nFROM alpine:3.20\nRUN echo synthetic\n",
        )
        _write_text(
            root / "docker-compose.yml",
            "services:\n"
            "  api:\n"
            "    image: example.invalid/api:1.0\n"
            "    privileged: true\n"
            "    network_mode: host\n"
            '    ports: ["0.0.0.0:8080:8080"]\n'
            '    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]\n',
        )
        _write_text(
            root / "gateway-config.toml",
            'bind = "0.0.0.0:9000"\napi_key = "SYNTHETIC_GATEWAY_KEY"\n',
        )
        _write_text(root / "pg_hba.conf", "host all all 127.0.0.1/32 trust\n")
        report = audit_containers(root)
        rule_ids = {finding["rule_id"] for finding in report["findings"]}
        assert {
            "DOCKER-001",
            "DOCKER-002",
            "DOCKER-003",
            "COMPOSE-001",
            "COMPOSE-002",
            "COMPOSE-003",
            "COMPOSE-004",
            "COMPOSE-005",
            "COMPOSE-006",
            "COMPOSE-007",
            "COMPOSE-008",
            "COMPOSE-010",
            "DB-001",
        }.issubset(rule_ids)
        assert "SYNTHETIC_GATEWAY_KEY" not in json.dumps(report)


def test_static_auditor_treats_safe_shell_expansions_as_placeholders() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        _write_text(
            root / "Dockerfile",
            "FROM python:3.12-slim\nUSER 10001:10001\n"
            "ENV API_TOKEN=${API_TOKEN:-}\n",
        )
        _write_text(
            root / "gateway-config.toml",
            "api_" + "token = " + '"${API_TOKEN:-}"\n'
            + "pass" + 'word = "${DB_PASSWORD:-}"\n',
        )
        report = audit_containers(root)
        assert "DOCKER-005" not in {item["rule_id"] for item in report["findings"]}
        assert "COMPOSE-010" not in {item["rule_id"] for item in report["findings"]}


# Static report escaping, confined output paths, and anomaly-record schema.
def test_report_html_escapes_markup_controls_and_preserves_csp() -> None:
    csp = "default-src 'none'; script-src 'self'; style-src 'self'"
    template = (
        '<meta http-equiv="Content-Security-Policy" content="'
        + csp
        + '"><script type="application/json" id="data">'
        + report_export._PLACEHOLDER
        + "</script>"
    )
    payload = {
        "label": '<tag attr="synthetic">& value\u2028next\u2029line',
        "ansi": "\x1b[31mSYNTHETIC\x1b[0m\nsecond line",
    }
    rendered = render_static_report_html(payload, template)
    assert csp in rendered
    assert "<tag" not in rendered
    assert "\\u003ctag" in rendered
    assert "\\u0026" in rendered
    assert "\\u2028" in rendered and "\\u2029" in rendered
    assert "\x1b" not in rendered
    assert "\u2028" not in rendered and "\u2029" not in rendered
    assert "[31mSYNTHETIC[0msecond line" in rendered


def test_report_output_rejects_parent_traversal_and_symlinked_asset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with pytest.raises(ValueError, match="traversal"):
            report_export._validate_output_path(root / ".." / "report.html")

        target = root / "report.html"
        asset = root / "report.css"
        asset.write_text("synthetic", encoding="utf-8")
        original_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda candidate: candidate == asset or original_is_symlink(candidate),
        )
        with pytest.raises(ValueError, match="asset"):
            report_export._validate_output_path(target)


def test_anomaly_jsonl_accepts_bounded_record_shapes_deterministically() -> None:
    with tempfile.TemporaryDirectory() as directory:
        empty = Path(directory) / "empty.jsonl"
        empty.write_bytes(b"")
        assert analyze_jsonl_events(empty)["analyzed_events"] == 0

        events = Path(directory) / "events.jsonl"
        rows = [
            {},
            {"event_type": 7, "source": [], "ts": "not-a-number"},
            {"event_type": "synthetic", "source": "unit", "ts": 1e300},
            {"event_type": "synthetic", "source": "unit", "ts": -1e300},
            {"event_type": "synthetic", "source": "unit", "ts": 1e999},
            {"event_type": "repeat", "source": "same", "payload": "benign", "ts": 10},
            {"event_type": "repeat", "source": "same", "payload": "benign", "ts": 10},
        ]
        events.write_text(
            "".join(json.dumps(row, allow_nan=True) + "\n" for row in rows),
            encoding="utf-8",
        )
        detector = AnomalyDetector(burst_limit=1)
        first = analyze_jsonl_events(events, detector=detector)
        second = analyze_jsonl_events(events, detector=AnomalyDetector(burst_limit=1))
        assert first == second
        assert first["analyzed_events"] == len(rows)
        assert first["malformed_lines"] == 0
        assert first["anomalous_count"] >= 1


@pytest.mark.parametrize("record", ["[]", "null", "true", '"synthetic"'])
def test_anomaly_jsonl_marks_non_object_records_malformed(record: str) -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = _write_text(Path(directory) / "records.jsonl", record + "\n")
        result = analyze_jsonl_events(path)
        assert result["analyzed_events"] == 0
        assert result["malformed_lines"] == 1


def test_anomaly_jsonl_missing_file_is_reported() -> None:
    with tempfile.TemporaryDirectory() as directory:
        with pytest.raises(ValueError, match="inspect"):
            analyze_jsonl_events(Path(directory) / "missing.jsonl")
