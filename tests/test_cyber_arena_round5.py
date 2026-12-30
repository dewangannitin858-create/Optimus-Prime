from __future__ import annotations

import json
import logging
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from optimus_prime_cli.__main__ import main as cli_main
from optimus_prime_deception import DecoyResponder, TarpitLogger
from optimus_prime_deception.responder import _safe_label
from optimus_prime_doctor import (
    AnomalyDetector,
    BehavioralBaseline,
    analyze_jsonl_events,
    export_audit_checkpoint,
    record_anomaly_alert,
    shannon_entropy,
    verify_audit_checkpoint,
    verify_audit_log,
)
from optimus_prime_server import create_server


def _gen_auth() -> str:
    return secrets.token_urlsafe(48)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _read_http_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    chunks: list[bytes] = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
    raw = b"".join(chunks)
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().casefold()] = v.strip()
    return status, headers, body


# Task 1: Concurrent connection cap & 503 enforcement
def test_connection_cap_rejects_invalid_limits() -> None:
    auth = _gen_auth()
    for bad_limit in (0, -1, True):
        with pytest.raises(ValueError, match="max_concurrent_requests"):
            create_server(auth, port=_free_port(), max_concurrent_requests=bad_limit)


def test_connection_cap_returns_503_and_recovers_without_slot_leak() -> None:
    auth = _gen_auth()
    port = _free_port()
    server = create_server(auth, host="127.0.0.1", port=port, max_concurrent_requests=2)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    held_sockets: list[socket.socket] = []
    try:
        # Hold both slots with stalled partial HTTP requests
        for _ in range(2):
            sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            sock.sendall(b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            held_sockets.append(sock)

        # Wait briefly until both slots are acquired by the server
        deadline = time.monotonic() + 2.0
        while server._connection_slots._value != 0 and time.monotonic() < deadline:  # type: ignore[attr-defined]
            time.sleep(0.02)
        assert server._connection_slots._value == 0  # type: ignore[attr-defined]

        # 3rd connection must get clean HTTP 503 + security headers
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as excess:
            excess.settimeout(2.0)
            excess.sendall(b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            status, headers, body = _read_http_response(excess)
        assert status == 503
        assert headers.get("cache-control") == "no-store"
        assert headers.get("x-frame-options") == "DENY"
        assert headers.get("referrer-policy") == "no-referrer"
        assert headers.get("x-content-type-options") == "nosniff"
        assert json.loads(body) == {"error": "server_busy"}

        # Let stalled sockets hit server timeout / close and verify full slot recovery
        for sock in held_sockets:
            sock.settimeout(4.0)
            assert sock.recv(4096) == b""
            sock.close()
        held_sockets.clear()

        deadline = time.monotonic() + 2.0
        while server._connection_slots._value != 2 and time.monotonic() < deadline:  # type: ignore[attr-defined]
            time.sleep(0.02)
        assert server._connection_slots._value == 2  # type: ignore[attr-defined]

        # Fresh request succeeds cleanly
        req = (
            f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {auth}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ).encode("utf-8")
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as fresh:
            fresh.sendall(req)
            status, headers, body = _read_http_response(fresh)
        assert status == 200
        assert json.loads(body) == {"read_only": True, "status": "ready"}
    finally:
        for sock in held_sockets:
            sock.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


# Task 2: Expanded deception redaction & ReDoS safety
def test_deception_redacts_jwt_cookies_queries_prefixes_and_paths(
    caplog: pytest.LogCaptureFixture,
) -> None:
    jwt_hdr = "eyJ" + "hbGciOiJIUzI1NiJ9"
    jwt_pay = "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0"
    jwt_sig = "synthSigValue_012345"
    jwt_val = f"{jwt_hdr}.{jwt_pay}.{jwt_sig}"
    gh_val = "ghp_" + "a1b2c3d4" * 4
    gh_pat = "github_pat_" + "z9y8x7w6" * 3
    sk_val = "sk-" + "synth0123456789ab"
    akia_val = "AKIA" + "0123456789ABCDEF"

    samples = [
        (f"tok={jwt_val}", jwt_sig),
        ("Cookie: sid=cookieSynthVal; theme=dark", "cookieSynthVal"),
        ("Set-Cookie: session=setCookieSynthVal; HttpOnly", "setCookieSynthVal"),
        ("https://example.invalid/a?token=qTok1&access_token=qAcc2&sig=qSig3", "qTok1"),
        ("https://example.invalid/a?apikey=qApik1&api_key=qApiK2&key=qKey3", "qApik1"),
        ("https://example.invalid/a?secret=qSec1&password=qPass2&ok=visible", "qSec1"),
        (f"val {gh_val}", gh_val),
        (f"val {gh_pat}", gh_pat),
        (f"val {sk_val}", sk_val),
        (f"val {akia_val}", akia_val),
        (r"\\corp-server\share\payroll.xlsx", "payroll"),
        ("file:/etc/shadow", "shadow"),
        ("/home/sample/id_rsa", "id_rsa"),
        ("/root/.bashrc", "bashrc"),
    ]
    for raw, forbidden in samples:
        sanitized = _safe_label(raw)
        assert forbidden not in sanitized, f"failed to redact {forbidden!r} from {raw!r}: {sanitized!r}"

    # Verify query redaction also catches secondary params in the same URL
    query_out = _safe_label("https://example.invalid/a?token=qTok1&sig=qSig3&password=qPass2")
    assert "qSig3" not in query_out and "qPass2" not in query_out

    # End-to-end DecoyResponder & TarpitLogger with zero sockets
    logger = logging.getLogger("round5.deception.redact")
    with caplog.at_level(logging.INFO, logger=logger.name):
        resp = DecoyResponder().respond(f"Bearer {gh_val}")
        TarpitLogger(logger).record("connection_seen", source_label="Cookie: sid=abc987")
    assert gh_val not in resp["request_label"]
    assert "abc987" not in caplog.text


def test_deception_redaction_resists_redos_on_long_inputs() -> None:
    adversarial = [
        "/a/" * 4000,
        "C:\\" + "a\\" * 4000,
        "eyJ" + "a" * 12_000 + "." + "b" * 12_000,
        "Cookie: " + "a=b; " * 2500,
        "?token=" + "x" * 12_000,
        "ghp_" + "A" * 12_000,
        "\\\\" + "s" * 5000 + "\\" + "x" * 5000,
        "a" * 15_000,
    ]
    start = time.monotonic()
    for sample in adversarial:
        _ = _safe_label(sample)
    elapsed = time.monotonic() - start
    assert elapsed < 1.5, f"redaction regexes took too long: {elapsed:.2f}s"


def test_deception_keeps_zero_socket_guarantee(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbid_socket(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("deception must not open sockets")

    monkeypatch.setattr(socket, "socket", forbid_socket)
    DecoyResponder().respond("status")
    TarpitLogger(logging.getLogger("round5.deception.nosock")).record("connection_seen")


# Task 3: Explainable behavioral anomaly detector & --analyze-events CLI
def test_shannon_entropy_and_baseline_privacy() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert round(shannon_entropy("0123456789abcdef"), 6) == 4.0

    benign_marker = "benign_raw_marker_12345"
    baseline = BehavioralBaseline.from_events(
        [
            {"event_type": "port_check", "source": "cli", "payload": benign_marker},
            {"event_type": "port_check", "source": "cli", "payload": "ok"},
        ]
    )
    summary = baseline.to_summary()
    assert benign_marker not in json.dumps(summary)
    assert summary["event_count"] == 2
    assert summary["event_type_counts"] == {"port_check": 2}


def test_anomaly_detector_benign_vs_attack_vectors(tmp_path: Path) -> None:
    benign_events = [
        {"event_type": "port_check", "source": "loopback", "payload": "status ok"}
        for _ in range(5)
    ]
    baseline = BehavioralBaseline.from_events(benign_events)
    detector = AnomalyDetector(baseline, burst_limit=4, burst_window_seconds=60.0)

    # Benign baseline events -> zero false positives
    for idx in range(4):
        res = detector.score_event(
            {"event_type": "port_check", "source": "loopback", "payload": "status ok"},
            now=100.0 + idx,
        )
        assert res.is_anomalous is False
        assert res.severity == "low"

    # Unseen event type + unseen source
    novel = detector.score_event(
        {"event_type": "exfil_attempt", "source": "unknown_host", "payload": "ping"},
        now=105.0,
    )
    assert novel.is_anomalous is True
    assert novel.severity == "medium"
    assert "unseen_event_type" in novel.novel_features
    assert "unseen_source" in novel.novel_features

    # High-entropy obfuscated blob
    high_ent = detector.score_event(
        {
            "event_type": "port_check",
            "source": "loopback",
            "payload": "aB3$dE7!gH9@jK2#mN5%pQ8^rS1&tU4*vW6(xY0)",
        },
        now=200.0,
    )
    assert high_ent.is_anomalous is True
    assert "high_entropy_payload" in high_ent.novel_features

    # Control / ANSI injection
    ctrl = detector.score_event(
        {"event_type": "port_check", "source": "loopback", "payload": "ok\r\n\x1b[31m"},
        now=201.0,
    )
    assert ctrl.is_anomalous is True
    assert "control_chars_detected" in ctrl.novel_features

    # Burst rate trigger on same source within window
    burst_det = AnomalyDetector(baseline, burst_limit=3, burst_window_seconds=60.0)
    last = None
    for idx in range(5):
        last = burst_det.score_event(
            {"event_type": "port_check", "source": "loopback", "payload": "ok"},
            now=300.0 + idx,
        )
    assert last is not None and last.is_anomalous is True
    assert "burst_rate" in last.novel_features

    # Record alert to canonical hash-chained audit log (no raw payload / controls)
    audit_path = tmp_path / "alerts.jsonl"
    raw_blob = "aB3$dE7!gH9@jK2#mN5%pQ8^rS1&tU4*vW6(xY0)"
    entry_hash = record_anomaly_alert(
        audit_path,
        high_ent,
        source_label="loopback\r\n\x1b[31m",
    )
    assert len(entry_hash) == 64
    ckpt = export_audit_checkpoint(audit_path)
    assert verify_audit_log(audit_path) is True
    assert verify_audit_checkpoint(audit_path, ckpt) is True
    audit_text = audit_path.read_text(encoding="utf-8")
    assert raw_blob not in audit_text
    assert "\x1b" not in audit_text


def test_analyze_jsonl_events_and_boundary_rejections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    event_file = tmp_path / "events.jsonl"
    lines = [
        json.dumps({"event_type": "port_check", "source": "loopback", "payload": "ok"}),
        "{not-json raw_sensitive_fragment",
        json.dumps({"event_type": "port_check", "source": "loopback", "payload": "a" * 600}),
        '{"event_type":"dup","event_type":"dup2"}',
        "[1, 2, 3]",
    ]
    event_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = analyze_jsonl_events(event_file)
    assert report["read_only"] is True
    assert report["total_lines"] == 5
    assert report["analyzed_events"] == 2
    assert report["malformed_lines"] == 3
    assert report["anomalous_count"] == 1
    assert "raw_sensitive_fragment" not in json.dumps(report)

    # Size limit & event count limit
    with pytest.raises(ValueError, match="size"):
        analyze_jsonl_events(event_file, max_bytes=16)
    with pytest.raises(ValueError, match="event count"):
        analyze_jsonl_events(event_file, max_events=2)

    # Directory rejection
    with pytest.raises(ValueError, match="regular file"):
        analyze_jsonl_events(tmp_path)

    # Symlink rejection (real or simulated on Windows)
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"event_type":"ok"}\n', encoding="utf-8")
    link = tmp_path / "linked.jsonl"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link.write_text('{"event_type":"ok"}\n', encoding="utf-8")
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda p: p == link or orig_is_symlink(p))
    with pytest.raises(ValueError, match="link"):
        analyze_jsonl_events(link)


def test_cli_analyze_events_flag_and_rejections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    events = tmp_path / "cli_events.jsonl"
    events.write_text(
        json.dumps({"event_type": "port_check", "source": "loopback", "payload": "ok"}) + "\n"
        + json.dumps({"event_type": "probe", "source": "loopback", "payload": "x\x1b[31m"}) + "\n",
        encoding="utf-8",
    )
    before = sorted(str(p) for p in tmp_path.iterdir())
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--analyze-events", str(events)])
    assert cli_main() == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["read_only"] is True
    assert parsed["analyzed_events"] == 2
    assert parsed["anomalous_count"] == 1
    assert sorted(str(p) for p in tmp_path.iterdir()) == before

    # Directory rejected with non-zero exit
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--analyze-events", str(tmp_path)])
    with pytest.raises(SystemExit) as exc_dir:
        cli_main()
    assert exc_dir.value.code != 0

    # Oversized file rejected with non-zero exit
    big = tmp_path / "big.jsonl"
    with big.open("wb") as stream:
        stream.truncate(4 * 1024 * 1024 + 1)
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--analyze-events", str(big)])
    with pytest.raises(SystemExit) as exc_big:
        cli_main()
    assert exc_big.value.code != 0

    # Symlink rejected with non-zero exit
    link = tmp_path / "cli_link.jsonl"
    try:
        link.symlink_to(events)
    except (OSError, NotImplementedError):
        link.write_text("{}\n", encoding="utf-8")
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda p: p == link or orig_is_symlink(p))
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--analyze-events", str(link)])
    with pytest.raises(SystemExit) as exc_link:
        cli_main()
    assert exc_link.value.code != 0
