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


@dataclass(frozen=True)
class DecoyResponder:
    service_label: str = "BeeSecure decoy"

    def respond(self, request_label: str) -> dict[str, str]:
        if not isinstance(request_label, str) or len(request_label) > 128:
            raise ValueError("request label must be a string of at most 128 characters")
        safe_label = re.sub(r"[^A-Za-z0-9 _.-]", "", request_label)
        if not isinstance(self.service_label, str) or len(self.service_label) > 80:
            raise ValueError("service label must be a string of at most 80 characters")
        safe_service = re.sub(r"[^A-Za-z0-9 _.-]", "", self.service_label)
        return {
            "service": safe_service,
            "status": "available",
            "request_label": safe_label,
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
        self._logger = logger or logging.getLogger("beesecure.deception")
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
            "source_label": re.sub(r"[^A-Za-z0-9_.:-]", "_", source_label),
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
