from __future__ import annotations

import math
import os
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_POLICY_FILE_BYTES = 64 * 1024

_ALLOWED_SCHEMA: dict[str, set[str]] = {
    "server": {
        "max_body_bytes",
        "max_headers",
        "max_request_line_bytes",
        "max_concurrent_requests",
        "handler_timeout_seconds",
        "request_queue_size",
        "max_pending_closes",
        "reject_linger_seconds",
        "loopback_only",
    },
    "rate_limit": {"max_requests", "window_seconds", "max_clients"},
    "anomaly": {
        "threshold",
        "burst_limit",
        "burst_window_seconds",
        "max_event_bytes",
        "max_events",
    },
    "supply_chain": {"max_critical_file_bytes"},
    "container_audit": {"max_audit_file_bytes", "max_scanned_files"},
}

_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "server.max_body_bytes": (64, 64 * 1024),
    "server.max_headers": (8, 256),
    "server.max_request_line_bytes": (1024, 65536),
    "server.max_concurrent_requests": (1, 128),
    "server.request_queue_size": (8, 256),
    "server.max_pending_closes": (1, 512),
    "rate_limit.max_requests": (1, 1000),
    "rate_limit.max_clients": (1, 16384),
    "anomaly.burst_limit": (1, 1000),
    "anomaly.max_event_bytes": (1024, 16 * 1024 * 1024),
    "anomaly.max_events": (1, 100_000),
    "supply_chain.max_critical_file_bytes": (1024, 64 * 1024 * 1024),
    "container_audit.max_audit_file_bytes": (1024, 4 * 1024 * 1024),
    "container_audit.max_scanned_files": (1, 1024),
}

_FLOAT_BOUNDS: dict[str, tuple[float, float]] = {
    "server.handler_timeout_seconds": (0.25, 30.0),
    "server.reject_linger_seconds": (0.05, 2.0),
    "rate_limit.window_seconds": (1.0, 3600.0),
    "anomaly.threshold": (0.05, 1.0),
    "anomaly.burst_window_seconds": (1.0, 3600.0),
}


@dataclass(frozen=True)
class SecurityPolicy:
    max_body_bytes: int = 4096
    max_headers: int = 100
    max_request_line_bytes: int = 65536
    max_concurrent_requests: int = 32
    handler_timeout_seconds: float = 2.0
    request_queue_size: int = 64
    max_pending_closes: int = 128
    reject_linger_seconds: float = 0.25
    loopback_only: bool = True
    rate_limit_max_requests: int = 30
    rate_limit_window_seconds: float = 60.0
    rate_limit_max_clients: int = 4096
    anomaly_threshold: float = 0.35
    anomaly_burst_limit: int = 20
    anomaly_burst_window_seconds: float = 60.0
    anomaly_max_event_bytes: int = 4 * 1024 * 1024
    anomaly_max_events: int = 10_000
    max_critical_file_bytes: int = 16 * 1024 * 1024
    max_audit_file_bytes: int = 1 * 1024 * 1024
    max_scanned_files: int = 256


DEFAULT_SECURITY_POLICY = SecurityPolicy()


def _is_junction(path: Path) -> bool:
    check = getattr(path, "is_junction", None)
    return bool(check()) if callable(check) else False


def _read_bounded_policy(path: Path) -> str:
    if path.is_symlink() or _is_junction(path):
        raise ValueError("policy file may not be a symlink or junction")
    try:
        before = path.lstat()
    except OSError as error:
        raise ValueError("could not inspect policy file") from error
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("policy file must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError("could not safely open policy file") from error
    try:
        opened = os.fstat(descriptor)
        after = path.lstat()
        identity_before = (before.st_dev, before.st_ino)
        identity_opened = (opened.st_dev, opened.st_ino)
        identity_after = (after.st_dev, after.st_ino)
        if (
            not stat.S_ISREG(opened.st_mode)
            or identity_before != identity_opened
            or identity_opened != identity_after
            or opened.st_nlink > 1
        ):
            raise ValueError("policy file changed or has multiple hard links")
        if opened.st_size > MAX_POLICY_FILE_BYTES:
            raise ValueError("policy file exceeds maximum permitted size")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_POLICY_FILE_BYTES + 1)
        if len(raw) > MAX_POLICY_FILE_BYTES:
            raise ValueError("policy file exceeds maximum permitted size")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("policy file must be valid UTF-8") from error
    finally:
        os.close(descriptor)


def _check_int(full_key: str, value: Any) -> int:
    if type(value) is not int:
        raise ValueError(f"policy '{full_key}' must be an integer")
    low, high = _INT_BOUNDS[full_key]
    if not low <= value <= high:
        raise ValueError(f"policy '{full_key}' must be between {low} and {high}")
    return value


def _check_float(full_key: str, value: Any) -> float:
    if type(value) not in {int, float} or not math.isfinite(float(value)):
        raise ValueError(f"policy '{full_key}' must be a finite number")
    numeric = float(value)
    low, high = _FLOAT_BOUNDS[full_key]
    if not low <= numeric <= high:
        raise ValueError(f"policy '{full_key}' must be between {low} and {high}")
    return numeric


def load_security_policy(path: str | Path | None = None) -> SecurityPolicy:
    """Load and fail-closed validate a TOML security limits policy file."""
    if path is None:
        return DEFAULT_SECURITY_POLICY
    raw_text = _read_bounded_policy(Path(path))
    try:
        parsed = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as error:
        raise ValueError("policy file is not valid TOML") from error
    if not isinstance(parsed, dict):
        raise ValueError("policy root must be a table")
    unknown_sections = set(parsed) - set(_ALLOWED_SCHEMA)
    if unknown_sections:
        raise ValueError("policy contains unknown sections")

    for section, allowed_keys in _ALLOWED_SCHEMA.items():
        if section not in parsed:
            continue
        table = parsed[section]
        if not isinstance(table, dict):
            raise ValueError(f"policy section '{section}' must be a table")
        if set(table) - allowed_keys:
            raise ValueError(f"policy section '{section}' contains unknown keys")

    server = parsed.get("server", {})
    rate = parsed.get("rate_limit", {})
    anomaly = parsed.get("anomaly", {})
    supply = parsed.get("supply_chain", {})
    container = parsed.get("container_audit", {})

    loopback_only = server.get("loopback_only", True)
    if loopback_only is not True:
        raise ValueError("policy 'server.loopback_only' must remain true")

    max_concurrent = _check_int(
        "server.max_concurrent_requests",
        server.get("max_concurrent_requests", DEFAULT_SECURITY_POLICY.max_concurrent_requests),
    )
    queue_size = _check_int(
        "server.request_queue_size",
        server.get("request_queue_size", DEFAULT_SECURITY_POLICY.request_queue_size),
    )
    if queue_size < max_concurrent:
        raise ValueError("policy 'server.request_queue_size' must be >= max_concurrent_requests")

    return SecurityPolicy(
        max_body_bytes=_check_int("server.max_body_bytes", server.get("max_body_bytes", DEFAULT_SECURITY_POLICY.max_body_bytes)),
        max_headers=_check_int("server.max_headers", server.get("max_headers", DEFAULT_SECURITY_POLICY.max_headers)),
        max_request_line_bytes=_check_int("server.max_request_line_bytes", server.get("max_request_line_bytes", DEFAULT_SECURITY_POLICY.max_request_line_bytes)),
        max_concurrent_requests=max_concurrent,
        handler_timeout_seconds=_check_float("server.handler_timeout_seconds", server.get("handler_timeout_seconds", DEFAULT_SECURITY_POLICY.handler_timeout_seconds)),
        request_queue_size=queue_size,
        max_pending_closes=_check_int("server.max_pending_closes", server.get("max_pending_closes", DEFAULT_SECURITY_POLICY.max_pending_closes)),
        reject_linger_seconds=_check_float("server.reject_linger_seconds", server.get("reject_linger_seconds", DEFAULT_SECURITY_POLICY.reject_linger_seconds)),
        loopback_only=True,
        rate_limit_max_requests=_check_int("rate_limit.max_requests", rate.get("max_requests", DEFAULT_SECURITY_POLICY.rate_limit_max_requests)),
        rate_limit_window_seconds=_check_float("rate_limit.window_seconds", rate.get("window_seconds", DEFAULT_SECURITY_POLICY.rate_limit_window_seconds)),
        rate_limit_max_clients=_check_int("rate_limit.max_clients", rate.get("max_clients", DEFAULT_SECURITY_POLICY.rate_limit_max_clients)),
        anomaly_threshold=_check_float("anomaly.threshold", anomaly.get("threshold", DEFAULT_SECURITY_POLICY.anomaly_threshold)),
        anomaly_burst_limit=_check_int("anomaly.burst_limit", anomaly.get("burst_limit", DEFAULT_SECURITY_POLICY.anomaly_burst_limit)),
        anomaly_burst_window_seconds=_check_float("anomaly.burst_window_seconds", anomaly.get("burst_window_seconds", DEFAULT_SECURITY_POLICY.anomaly_burst_window_seconds)),
        anomaly_max_event_bytes=_check_int("anomaly.max_event_bytes", anomaly.get("max_event_bytes", DEFAULT_SECURITY_POLICY.anomaly_max_event_bytes)),
        anomaly_max_events=_check_int("anomaly.max_events", anomaly.get("max_events", DEFAULT_SECURITY_POLICY.anomaly_max_events)),
        max_critical_file_bytes=_check_int("supply_chain.max_critical_file_bytes", supply.get("max_critical_file_bytes", DEFAULT_SECURITY_POLICY.max_critical_file_bytes)),
        max_audit_file_bytes=_check_int("container_audit.max_audit_file_bytes", container.get("max_audit_file_bytes", DEFAULT_SECURITY_POLICY.max_audit_file_bytes)),
        max_scanned_files=_check_int("container_audit.max_scanned_files", container.get("max_scanned_files", DEFAULT_SECURITY_POLICY.max_scanned_files)),
    )
