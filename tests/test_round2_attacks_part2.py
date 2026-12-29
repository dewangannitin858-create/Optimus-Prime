from __future__ import annotations

import ast
import http.client
import json
import logging
import os
import re
import secrets
import socket
import threading
from pathlib import Path
from typing import Any

import pytest

import beesecure_doctor.doctor as doctor_module
import beesecure_server.api as server_api
from beesecure_deception import DecoyResponder, TarpitLogger
from beesecure_doctor import (
    append_audit_event,
    create_hash_baseline,
    verify_audit_log,
)
from beesecure_doctor.audit_log import MAX_AUDIT_BYTES
from beesecure_server import APIApplication, RateLimiter, create_server, verify_bearer_token

ROOT = Path(__file__).resolve().parents[1]


def _token() -> str:
    return secrets.token_urlsafe(48)


def _mixed_case_token() -> str:
    while True:
        token = _token()
        if any(character.islower() for character in token) and any(
            character.isupper() for character in token
        ):
            return token


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _running_server(
    *,
    limiter: RateLimiter | None = None,
    token: str | None = None,
):
    api_token = token if token is not None else _token()
    server = create_server(api_token, port=_free_port(), limiter=limiter)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, api_token


def _post(
    server: Any,
    token: str,
    *,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    connection.request("POST", "/v1/status", body=b"{}", headers=headers)
    response = connection.getresponse()
    result = (
        response.status,
        {name.casefold(): value for name, value in response.getheaders()},
        response.read(),
    )
    connection.close()
    return result


# Server: 16 independent authentication, request, rate-limit and response probes.
def test_ATK_051_empty_bearer_token_is_rejected() -> None:
    with pytest.raises(ValueError):
        APIApplication("")


def test_ATK_052_whitespace_bearer_token_is_rejected() -> None:
    with pytest.raises(ValueError):
        APIApplication(" " * 48)


def test_ATK_053_short_generated_bearer_token_is_rejected() -> None:
    short_token = secrets.token_urlsafe(12)
    with pytest.raises(ValueError):
        APIApplication(short_token)


def test_ATK_054_truncated_bearer_token_does_not_authenticate() -> None:
    token = _token()
    assert not verify_bearer_token(f"Bearer {token[:16]}", token)


def test_ATK_055_case_shifted_bearer_token_does_not_authenticate() -> None:
    token = _mixed_case_token()
    first_alpha = next(index for index, character in enumerate(token) if character.isalpha())
    altered = token[:first_alpha] + token[first_alpha].swapcase() + token[first_alpha + 1 :]
    assert not verify_bearer_token(f"Bearer {altered}", token)


def test_ATK_056_non_ascii_authorization_header_fails_closed() -> None:
    token = _token()
    app = APIApplication(token)
    response = app.dispatch(
        path="/v1/status",
        authorization="Bearer \u2603",
        client_ip="127.0.0.1",
        body=b"{}",
    )
    assert response.status == 401


def test_ATK_057_basic_scheme_cannot_be_confused_with_bearer() -> None:
    token = _token()
    app = APIApplication(token)
    response = app.dispatch(
        path="/v1/status",
        authorization=f"Basic {token}",
        client_ip="127.0.0.1",
        body=b"{}",
    )
    assert response.status == 401


def test_ATK_058_duplicate_authorization_headers_are_rejected() -> None:
    server, thread, token = _running_server()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.putrequest("POST", "/v1/status")
        connection.putheader("Authorization", f"Bearer {token}")
        connection.putheader("Authorization", "Basic invalid")
        connection.putheader("Content-Length", "2")
        connection.putheader("Content-Type", "application/json")
        connection.endheaders()
        connection.send(b"{}")
        response = connection.getresponse()
        response.read()
        assert response.status in {400, 401}
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ATK_059_x_forwarded_for_cannot_bypass_rate_limit() -> None:
    server, thread, token = _running_server(limiter=RateLimiter(max_requests=1))
    try:
        first = _post(server, token, extra_headers={"X-Forwarded-For": "198.51.100.10"})
        second = _post(server, token, extra_headers={"X-Forwarded-For": "203.0.113.20"})
        assert first[0] == 200
        assert second[0] == 429
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ATK_060_x_real_ip_cannot_bypass_rate_limit() -> None:
    server, thread, token = _running_server(limiter=RateLimiter(max_requests=1))
    try:
        first = _post(server, token, extra_headers={"X-Real-IP": "198.51.100.11"})
        second = _post(server, token, extra_headers={"X-Real-IP": "203.0.113.21"})
        assert first[0] == 200
        assert second[0] == 429
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ATK_061_high_cardinality_rate_limit_state_is_capped() -> None:
    limiter = RateLimiter(max_requests=1, max_clients=7)
    for index in range(50_000):
        limiter.allow(f"synthetic-peer-{index}")
    assert len(limiter._requests) <= 7


def test_ATK_062_oversized_and_missing_content_length_fail_safely() -> None:
    token = _token()
    app = APIApplication(token)
    oversized = app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {token}",
        client_ip="127.0.0.1",
        body=b"x" * (server_api.MAX_BODY_BYTES + 1),
    )
    assert oversized.status == 413

    server, thread, server_token = _running_server(token=token)
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.putrequest("POST", "/v1/status")
        connection.putheader("Authorization", f"Bearer {server_token}")
        connection.endheaders()
        response = connection.getresponse()
        response.read()
        assert response.status == 400
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ATK_063_deep_json_body_returns_bounded_client_error() -> None:
    token = _token()
    app = APIApplication(token)
    body = ("[" * 1500 + "0" + "]" * 1500).encode("ascii")
    response = app.dispatch(
        path="/v1/status",
        authorization=f"Bearer {token}",
        client_ip="127.0.0.1",
        body=body,
    )
    assert response.status == 400
    assert response.body.get("error") in {"invalid_json", "invalid_request"}


def test_ATK_064_unsupported_http_methods_are_rejected() -> None:
    server, thread, _ = _running_server()
    try:
        statuses: list[int] = []
        for method in ("TRACE", "PUT", "DELETE", "PATCH", "OPTIONS"):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            connection.request(method, "/v1/status")
            response = connection.getresponse()
            statuses.append(response.status)
            response.read()
            connection.close()
        assert statuses == [405] * 5
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_ATK_065_path_and_query_injection_are_not_reflected() -> None:
    token = _token()
    app = APIApplication(token)
    for path in ("/../../etc/passwd", "/v1/status?next=../../private"):
        response = app.dispatch(
            path=path,
            authorization=f"Bearer {token}",
            client_ip="127.0.0.1",
            body=b"{}",
        )
        assert response.status == 404
        assert "private" not in json.dumps(response.body)


def test_ATK_066_security_headers_and_errors_suppress_paths_and_traces() -> None:
    server, thread, token = _running_server()
    try:
        status, headers, body = _post(
            server,
            token,
            extra_headers={"X-Forwarded-For": "127.0.0.1"},
        )
        assert status == 200
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("cache-control") == "no-store"
        assert headers.get("x-frame-options") == "DENY"
        assert headers.get("referrer-policy") == "no-referrer"
        assert b"Traceback" not in body
        assert b"BeeSecure" not in body
        assert b"Optimus-Prime" not in body
        error = server_api.APIApplication(token).dispatch(
            path="/../../private/path",
            authorization=f"Bearer {token}",
            client_ip="127.0.0.1",
            body=b"{}",
        )
        assert "private" not in json.dumps(error.body)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


# Deception: 10 log-injection, redaction, rate and non-network probes.
def test_ATK_067_crlf_log_split_is_not_possible(caplog) -> None:
    logger = logging.getLogger("part19.deception.crlf")
    with caplog.at_level(logging.INFO, logger=logger.name):
        TarpitLogger(logger).record("connection_seen", source_label="first\r\nforged")
    assert len(caplog.records) == 1
    assert "\r" not in caplog.records[0].message
    assert "\n" not in caplog.records[0].message


def test_ATK_068_ansi_and_vt100_controls_do_not_reach_logs(caplog) -> None:
    logger = logging.getLogger("part19.deception.ansi")
    with caplog.at_level(logging.INFO, logger=logger.name):
        TarpitLogger(logger).record("connection_seen", source_label="\x1b[2J\x1b[31mred")
    assert len(caplog.records) == 1
    assert "\x1b" not in caplog.records[0].message


def test_ATK_069_bidi_override_is_removed_from_logs(caplog) -> None:
    logger = logging.getLogger("part19.deception.bidi")
    with caplog.at_level(logging.INFO, logger=logger.name):
        TarpitLogger(logger).record("connection_seen", source_label="safe\u202eevil")
    assert len(caplog.records) == 1
    assert "\u202e" not in caplog.records[0].message


def test_ATK_070_json_breakout_quotes_and_backslashes_remain_data(caplog) -> None:
    logger = logging.getLogger("part19.deception.json")
    with caplog.at_level(logging.INFO, logger=logger.name):
        event = TarpitLogger(logger).record(
            "connection_seen",
            source_label='"},"forged":true\\path',
        )
    decoded = json.loads(caplog.records[0].message)
    assert decoded["source_label"] == event["source_label"]
    assert "forged" not in decoded


def test_ATK_071_null_bytes_do_not_escape_into_logs(caplog) -> None:
    logger = logging.getLogger("part19.deception.null")
    with caplog.at_level(logging.INFO, logger=logger.name):
        TarpitLogger(logger).record("connection_seen", source_label="left\x00right")
    assert len(caplog.records) == 1
    assert "\x00" not in caplog.records[0].message


def test_ATK_072_burst_logging_is_rate_limited(caplog) -> None:
    logger = logging.getLogger("part19.deception.burst")
    tarpit = TarpitLogger(logger, max_events=5, window_seconds=60)
    with caplog.at_level(logging.INFO, logger=logger.name):
        last = tarpit.record("connection_seen")
        for _ in range(99):
            last = tarpit.record("connection_seen")
    assert last["status"] == "rate_limited"
    assert len(caplog.records) == 5


def test_ATK_073_sensitive_markers_and_paths_are_redacted(caplog) -> None:
    logger = logging.getLogger("part19.deception.redaction")
    untrusted = "api_token=synthetic-value C:\\Users\\sample\\private.txt"
    with caplog.at_level(logging.INFO, logger=logger.name):
        TarpitLogger(logger).record("connection_seen", source_label=untrusted)
    logged = caplog.records[0].message
    assert "synthetic-value" not in logged
    assert "CUsers" not in logged
    assert "private.txt" not in logged


def test_ATK_074_deception_never_opens_or_binds_a_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden_socket(*_args: object, **_kwargs: object) -> None:
        _ = _args, _kwargs
        raise AssertionError("deception helper attempted a network socket")

    monkeypatch.setattr(socket, "socket", forbidden_socket)
    DecoyResponder().respond("status")
    TarpitLogger(logging.getLogger("part19.deception.socket")).record("connection_seen")


def test_ATK_075_oversized_deception_labels_are_rejected() -> None:
    with pytest.raises(ValueError):
        DecoyResponder().respond("x" * 1_000_000)
    with pytest.raises(ValueError):
        TarpitLogger().record("connection_seen", source_label="x" * 101)


def test_ATK_076_deception_output_has_no_traceback_or_filesystem_path(caplog) -> None:
    logger = logging.getLogger("part19.deception.errors")
    with caplog.at_level(logging.INFO, logger=logger.name):
        TarpitLogger(logger).record(
            "connection_seen",
            source_label="D:\\private\\customer\\evidence.bin",
        )
    output = caplog.text
    assert "Traceback" not in output
    assert "customer" not in output
    assert "evidence.bin" not in output


# Doctor and audit integrity: 12 path, record, checkpoint and file probes.
def _write_audit(path: Path) -> None:
    append_audit_event(path, {"event": "first"})
    append_audit_event(path, {"event": "second"})
    append_audit_event(path, {"event": "third"})


def test_ATK_077_doctor_symlink_escape_is_rejected_or_simulated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    target = root / "linked.txt"
    target.write_text("link simulation", encoding="utf-8")
    original_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda candidate: candidate == target or original_is_symlink(candidate),
    )
    with pytest.raises(ValueError):
        create_hash_baseline([target], root_dir=root)


def test_ATK_078_doctor_rejects_hardlinked_file_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("external alias", encoding="utf-8")
    alias = root / "alias.txt"
    try:
        os.link(outside, alias)
    except OSError:
        alias.write_text("simulated hardlink", encoding="utf-8")
        original_fstat = doctor_module.os.fstat

        class MultipleLinkStat:
            def __init__(self, value: os.stat_result):
                self._value = value

            def __getattr__(self, name: str) -> Any:
                if name == "st_nlink":
                    return 2
                return getattr(self._value, name)

        monkeypatch.setattr(
            doctor_module.os,
            "fstat",
            lambda descriptor: MultipleLinkStat(original_fstat(descriptor)),
        )
    with pytest.raises(ValueError):
        create_hash_baseline([alias], root_dir=root)


def test_ATK_079_parent_directory_hash_path_is_confined(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(ValueError):
        create_hash_baseline(["../outside.txt"], root_dir=root)


def test_ATK_080_modified_audit_record_fails_chain_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_audit(path)
    rows = path.read_text(encoding="utf-8").splitlines()
    middle = json.loads(rows[1])
    middle["event"]["event"] = "rewritten"
    rows[1] = json.dumps(middle)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify_audit_log(path) is False


def test_ATK_081_inserted_audit_record_fails_chain_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_audit(path)
    rows = path.read_text(encoding="utf-8").splitlines()
    rows.insert(1, rows[0])
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify_audit_log(path) is False


def test_ATK_082_deleted_audit_record_fails_chain_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_audit(path)
    rows = path.read_text(encoding="utf-8").splitlines()
    del rows[1]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify_audit_log(path) is False


def test_ATK_083_reordered_audit_records_fail_chain_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_audit(path)
    rows = path.read_text(encoding="utf-8").splitlines()
    rows[0], rows[1] = rows[1], rows[0]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert verify_audit_log(path) is False


def test_ATK_084_truncated_audit_record_fails_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_audit(path)
    path.write_bytes(path.read_bytes()[:-7])
    assert verify_audit_log(path) is False


def test_ATK_085_genesis_hash_tampering_fails_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    append_audit_event(path, {"event": "first"})
    row = json.loads(path.read_text(encoding="utf-8"))
    row["previous_hash"] = "f" * 64
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    assert verify_audit_log(path) is False


def test_ATK_086_nonregular_audit_path_is_rejected(tmp_path: Path) -> None:
    assert verify_audit_log(tmp_path) is False


def test_ATK_087_oversized_audit_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "oversized.jsonl"
    with path.open("wb") as stream:
        stream.truncate(MAX_AUDIT_BYTES + 1)
    assert verify_audit_log(path) is False


def test_ATK_088_canonical_hash_and_external_checkpoint_detect_full_rewrite(
    tmp_path: Path,
) -> None:
    try:
        from beesecure_doctor.audit_log import (
            export_audit_checkpoint,
            verify_audit_checkpoint,
        )
    except ImportError:
        pytest.fail("external audit checkpoint API is missing")

    original = tmp_path / "original.jsonl"
    canonical = tmp_path / "canonical.jsonl"
    rewritten = tmp_path / "rewritten.jsonl"
    first_hash = append_audit_event(original, {"event": "one", "value": 1})
    append_audit_event(original, {"event": "two", "value": 2})
    canonical_hash = append_audit_event(canonical, {"value": 1, "event": "one"})
    assert first_hash == canonical_hash
    append_audit_event(rewritten, {"event": "rewritten-one"})
    append_audit_event(rewritten, {"event": "rewritten-two"})

    checkpoint = export_audit_checkpoint(original)
    assert verify_audit_log(rewritten) is True
    assert verify_audit_checkpoint(original, checkpoint) is True
    assert verify_audit_checkpoint(rewritten, checkpoint) is False


# Sandbox, CI and hygiene: 12 static and anti-abuse probes.
def _compose() -> tuple[str, dict[str, Any]]:
    import yaml

    sandbox = ROOT / "packages" / "beesecure-sandbox"
    compose_text = (sandbox / "docker-compose.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(compose_text)
    return compose_text, data["services"]["optimus-prime"]


def test_ATK_089_sandbox_image_uses_nonroot_user() -> None:
    dockerfile = (ROOT / "packages" / "beesecure-sandbox" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert re.search(r"(?m)^USER\s+(?!root\b)\S+", dockerfile)


def test_ATK_090_sandbox_root_filesystem_is_read_only() -> None:
    _, service = _compose()
    assert service.get("read_only") is True


def test_ATK_091_sandbox_drops_all_capabilities() -> None:
    _, service = _compose()
    assert service.get("cap_drop") == ["ALL"]


def test_ATK_092_sandbox_disallows_privilege_escalation() -> None:
    _, service = _compose()
    assert "no-new-privileges:true" in service.get("security_opt", [])


def test_ATK_093_sandbox_has_process_limit() -> None:
    _, service = _compose()
    assert type(service.get("pids_limit")) is int and service["pids_limit"] <= 128


def test_ATK_094_sandbox_has_cpu_and_memory_limits() -> None:
    _, service = _compose()
    assert "cpus" in service and "mem_limit" in service


def test_ATK_095_sandbox_has_no_privileged_or_host_namespaces() -> None:
    _, service = _compose()
    assert service.get("privileged") is not True
    assert service.get("network_mode") != "host"
    assert service.get("pid") != "host"
    assert service.get("ipc") != "host"
    assert "ports" not in service


def test_ATK_096_sandbox_does_not_mount_docker_socket() -> None:
    _, service = _compose()
    assert all("docker.sock" not in str(volume).casefold() for volume in service.get("volumes", []))


def test_ATK_097_dockerignore_excludes_secrets_and_repository_metadata() -> None:
    ignore = (
        ROOT / "packages" / "beesecure-sandbox" / ".dockerignore"
    ).read_text(encoding="utf-8")
    for excluded in (".env", ".git", "secrets"):
        assert excluded in ignore


def test_ATK_098_hygiene_scanner_covers_dynamic_and_obfuscated_execution() -> None:
    scanner = (ROOT / "tests" / "test_security_hygiene.py").read_text(encoding="utf-8")
    assert "ast.parse" in scanner
    assert "b64decode" in scanner
    assert "__import__" in scanner or "__" + "import__" in scanner
    assert "shell" in scanner


def test_ATK_099_ci_rejects_unsafe_triggers_and_permissions() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pull_request_target" not in workflow
    assert re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", workflow)
    assert "write-all" not in workflow


def test_ATK_100_ci_actions_are_sha_pinned_and_all_package_sources_are_scanned() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    actions = re.findall(r"(?m)^\s+uses:\s+\S+@(\S+)\s*$", workflow)
    assert actions and all(re.fullmatch(r"[0-9a-f]{40}", action) for action in actions)

    package_sources = list((ROOT / "packages").rglob("*.py"))
    assert package_sources
    for path in package_sources:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
