from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import threading
from pathlib import Path
from typing import Any

MAX_AUDIT_BYTES = 16 * 1024 * 1024
MAX_AUDIT_ENTRIES = 100_000
MAX_EVENT_BYTES = 64 * 1024
_ZERO_HASH = "0" * 64
_LOCK = threading.Lock()


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _read_file(path: Path, *, allow_missing: bool = False) -> bytes | None:
    try:
        before = path.lstat()
    except FileNotFoundError:
        return b"" if allow_missing else None
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        return None
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        opened = os.fstat(descriptor)
        after = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or (opened.st_dev, opened.st_ino) != (after.st_dev, after.st_ino)
            or opened.st_size > MAX_AUDIT_BYTES
        ):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(64 * 1024, MAX_AUDIT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_AUDIT_BYTES:
                return None
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate audit record key")
        result[key] = value
    return result


def _validated_records(contents: bytes) -> list[dict[str, Any]] | None:
    if not contents:
        return []
    if not contents.endswith(b"\n"):
        return None
    records: list[dict[str, Any]] = []
    previous_hash = _ZERO_HASH
    for expected_sequence, line in enumerate(contents.splitlines(), start=1):
        if not line or len(line) > MAX_EVENT_BYTES:
            return None
        try:
            record = json.loads(line, object_pairs_hook=_unique_pairs)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return None
        if (
            not isinstance(record, dict)
            or set(record) != {"sequence", "previous_hash", "event", "entry_hash"}
            or type(record["sequence"]) is not int
            or record["sequence"] != expected_sequence
            or record["previous_hash"] != previous_hash
            or not isinstance(record["event"], dict)
            or not isinstance(record["entry_hash"], str)
        ):
            return None
        body = {key: record[key] for key in ("sequence", "previous_hash", "event")}
        try:
            computed_hash = hashlib.sha256(_canonical_json(body)).hexdigest()
        except (TypeError, ValueError, RecursionError):
            return None
        if not hmac.compare_digest(computed_hash, record["entry_hash"]):
            return None
        previous_hash = computed_hash
        records.append(record)
        if len(records) > MAX_AUDIT_ENTRIES:
            return None
    return records


def verify_audit_log(path: str | Path) -> bool:
    contents = _read_file(Path(path))
    if contents is None:
        return False
    return _validated_records(contents) is not None


def export_audit_checkpoint(path: str | Path) -> dict[str, Any]:
    """Return a checkpoint that callers must persist outside the audit log."""
    contents = _read_file(Path(path))
    if contents is None:
        raise ValueError("audit log is not a readable regular file")
    records = _validated_records(contents)
    if records is None:
        raise ValueError("audit log integrity check failed")
    return {
        "record_count": len(records),
        "head_sha256": records[-1]["entry_hash"] if records else _ZERO_HASH,
    }


def verify_audit_checkpoint(path: str | Path, checkpoint: dict[str, Any]) -> bool:
    if (
        type(checkpoint) is not dict
        or set(checkpoint) != {"record_count", "head_sha256"}
        or type(checkpoint["record_count"]) is not int
        or checkpoint["record_count"] < 0
        or not isinstance(checkpoint["head_sha256"], str)
        or len(checkpoint["head_sha256"]) != 64
        or any(character not in "0123456789abcdef" for character in checkpoint["head_sha256"])
    ):
        return False
    contents = _read_file(Path(path))
    if contents is None:
        return False
    records = _validated_records(contents)
    if records is None:
        return False
    actual_head = records[-1]["entry_hash"] if records else _ZERO_HASH
    return (
        len(records) == checkpoint["record_count"]
        and hmac.compare_digest(actual_head, checkpoint["head_sha256"])
    )


def append_audit_event(path: str | Path, event: dict[str, Any]) -> str:
    if not isinstance(event, dict) or any(not isinstance(key, str) for key in event):
        raise ValueError("audit event must be a mapping with string keys")
    try:
        event_bytes = _canonical_json(event)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("audit event must contain bounded JSON data") from error
    if len(event_bytes) > MAX_EVENT_BYTES:
        raise ValueError("audit event exceeds the maximum permitted size")

    log_path = Path(path)
    with _LOCK:
        contents = _read_file(log_path, allow_missing=True)
        if contents is None:
            raise ValueError("audit log is not a regular, untampered file")
        records = _validated_records(contents)
        if records is None:
            raise ValueError("audit log integrity check failed")
        if len(records) >= MAX_AUDIT_ENTRIES:
            raise ValueError("audit log reached its entry limit")

        previous_hash = records[-1]["entry_hash"] if records else _ZERO_HASH
        body = {
            "sequence": len(records) + 1,
            "previous_hash": previous_hash,
            "event": event,
        }
        entry_hash = hashlib.sha256(_canonical_json(body)).hexdigest()
        encoded = _canonical_json({**body, "entry_hash": entry_hash}) + b"\n"
        if len(contents) + len(encoded) > MAX_AUDIT_BYTES:
            raise ValueError("audit log reached its size limit")

        flags = (
            os.O_WRONLY
            | os.O_APPEND
            | os.O_CREAT
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            before = log_path.lstat()
        except FileNotFoundError:
            before = None
        descriptor = os.open(log_path, flags, 0o600)
        try:
            opened = os.fstat(descriptor)
            after = log_path.lstat()
            opened_identity = (opened.st_dev, opened.st_ino)
            if (
                not stat.S_ISREG(opened.st_mode)
                or not stat.S_ISREG(after.st_mode)
                or (before is not None and (before.st_dev, before.st_ino) != opened_identity)
                or opened_identity != (after.st_dev, after.st_ino)
                or log_path.is_symlink()
            ):
                raise ValueError("audit log must be a regular file")
            view = memoryview(encoded)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("audit log append made no progress")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return entry_hash
