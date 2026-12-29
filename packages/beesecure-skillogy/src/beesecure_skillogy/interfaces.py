from __future__ import annotations

from typing import Any


def deep_interface() -> dict[str, Any]:
    return {
        "level": "DEEP",
        "status": "interface_only",
        "read_only": True,
        "actions_available": False,
    }


def extreme_interface() -> dict[str, Any]:
    return {
        "level": "EXTREME",
        "status": "interface_only",
        "read_only": True,
        "actions_available": False,
    }
