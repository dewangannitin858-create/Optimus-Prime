from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone


_COOKIE_HEADER = re.compile(r"(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+")
_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|id_token|oauth[_-]?(?:token|signature)|client[_-]?secret|api[_-]?key|apikey|key|secret[_-]?key|secret|password|sig)=)[^&\s#]+"
)
_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(["']?[A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|pwd)[A-Za-z0-9_]*["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)"""
)
_BEARER_VALUE = re.compile(
    r"""(?i)\bbearer\s+(?:"[^"\r\n]*"|'[^'\r\n]*'|[A-Za-z0-9._~+/=-]+)"""
)
_BASIC_VALUE = re.compile(r"(?i)\bbasic\s+[A-Za-z0-9._~+/=-]+")
_JWT_TOKEN = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_PEM_HEADER = re.compile(r"(?i)-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
_PEM_BEGIN = re.compile(r"(?i)-----BEGIN [^\r\n]*?PRIVATE KEY-----")
_PEM_END = re.compile(r"(?i)-----END [^\r\n]*?PRIVATE KEY-----")
_ANSI_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ESCAPE_SEQUENCE = re.compile(r"\\u([0-9a-f]{4})|\\x([0-9a-f]{2})", re.IGNORECASE)
_CRED_PREFIX = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_UNC_PATH = re.compile(r"\\\\[^\s\\]+\\[^\s]+")
_WINDOWS_PATH = re.compile(r"(?i)(?<![A-Za-z0-9])[A-Z]:[\\/](?:[^\\/\s]+[\\/])*[^\\/\s]+")
_SENSITIVE_LINUX_PATH = re.compile(r"(?<![\w/])/(?:etc|home|root)(?:/[^\s;,)'\"]*)?")
_UNIX_PATH = re.compile(r"(?<![\w:/])/(?:[^/\s]+/)*[^/\s]+")


def _redact_pem_blocks(value: str) -> str:
    parts: list[str] = []
    cursor = 0
    while True:
        begin = _PEM_BEGIN.search(value, cursor)
        if begin is None:
            parts.append(value[cursor:])
            return "".join(parts)
        parts.append(value[cursor : begin.start()])
        end = _PEM_END.search(value, begin.end())
        parts.append("<pem>")
        if end is None:
            return "".join(parts)
        cursor = end.end()


def _safe_label(value: str) -> str:
    value = _ESCAPE_SEQUENCE.sub(
        lambda match: chr(int(match.group(1) or match.group(2), 16)), value
    )
    value = _redact_pem_blocks(value)
    value = _ANSI_CSI.sub("", value)
    value = _COOKIE_HEADER.sub(r"\1: <redacted>", value)
    value = _QUERY_SECRET.sub(r"\1<redacted>", value)
    value = _SECRET_ASSIGNMENT.sub(r"\1<redacted>", value)
    value = _BEARER_VALUE.sub("Bearer <redacted>", value)
    value = _BASIC_VALUE.sub("Basic <redacted>", value)
    value = _JWT_TOKEN.sub("<jwt>", value)
    value = _PEM_HEADER.sub("<pem-header>", value)
    value = _CRED_PREFIX.sub("<redacted>", value)
    value = _UNC_PATH.sub("<path>", value)
    value = _WINDOWS_PATH.sub("<path>", value)
    value = _SENSITIVE_LINUX_PATH.sub("<path>", value)
    value = _UNIX_PATH.sub("<path>", value)
    return re.sub(r"[^A-Za-z0-9 _./:=?&-]", "", value)


@dataclass(frozen=True)
class DecoyResponder:
    service_label: str = "Optimus-Prime decoy"

    def respond(self, request_label: str) -> dict[str, str]:
        if not isinstance(request_label, str) or len(request_label) > 128:
            raise ValueError("request label must be a string of at most 128 characters")
        if not isinstance(self.service_label, str) or len(self.service_label) > 80:
            raise ValueError("service label must be a string of at most 80 characters")
        return {
            "service": _safe_label(self.service_label),
            "status": "available",
            "request_label": _safe_label(request_label),
            "response": "Service status recorded.",
        }


class TarpitLogger:
    def __init__(
        self,
        logger: logging.Logger | None = None,
        *,
        max_events: int = 1000,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(max_events) is not int or max_events < 1:
            raise ValueError("max_events must be a positive integer")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._logger = logger or logging.getLogger("optimus-prime.deception")
        self._max_events = max_events
        self._window_seconds = window_seconds
        self._clock = clock
        self._events: deque[float] = deque()
        self._lock = threading.Lock()

    def record(self, event_type: str, *, source_label: str = "unspecified") -> dict[str, str]:
        if not isinstance(event_type, str) or not re.fullmatch(r"[a-z_]{1,40}", event_type):
            raise ValueError("event_type must be a short lowercase identifier")
        if not isinstance(source_label, str) or len(source_label) > 100:
            raise ValueError("source_label must be a string of at most 100 characters")
        now = self._clock()
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "source_label": _safe_label(source_label).replace(" ", "_"),
        }
        with self._lock:
            cutoff = now - self._window_seconds
            while self._events and self._events[0] <= cutoff:
                self._events.popleft()
            if len(self._events) >= self._max_events:
                return {**event, "status": "rate_limited"}
            self._events.append(now)
        self._logger.info("%s", json.dumps(event, sort_keys=True))
        return event
