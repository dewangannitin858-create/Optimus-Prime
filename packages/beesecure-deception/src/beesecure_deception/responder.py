from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class DecoyResponder:
    service_label: str = "BeeSecure decoy"

    def respond(self, request_label: str) -> dict[str, str]:
        if not isinstance(request_label, str) or len(request_label) > 128:
            raise ValueError("request label must be a string of at most 128 characters")
        safe_label = re.sub(r"[^A-Za-z0-9 _.-]", "", request_label)
        return {
            "service": self.service_label,
            "status": "available",
            "request_label": safe_label,
            "response": "Service status recorded.",
        }


class TarpitLogger:
    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._logger = logger or logging.getLogger("beesecure.deception")

    def record(self, event_type: str, *, source_label: str = "unspecified") -> dict[str, str]:
        if not isinstance(event_type, str) or not re.fullmatch(r"[a-z_]{1,40}", event_type):
            raise ValueError("event_type must be a short lowercase identifier")
        if not isinstance(source_label, str) or len(source_label) > 100:
            raise ValueError("source_label must be a string of at most 100 characters")
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "source_label": re.sub(r"[^A-Za-z0-9_.:-]", "_", source_label),
        }
        self._logger.info("%s", json.dumps(event, sort_keys=True))
        return event
