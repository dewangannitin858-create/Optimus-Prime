from __future__ import annotations

import json
import math
import re
from typing import Any

MAX_OBSERVATIONS = 1000
MAX_OBSERVATION_BYTES = 64 * 1024
MAX_OBSERVATION_DEPTH = 16


def _validate_observation(value: Any, depth: int, ancestors: set[int]) -> None:
    if depth > MAX_OBSERVATION_DEPTH:
        raise ValueError("observation nesting exceeds the supported depth")
    if value is None or type(value) in {bool, int}:
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("observation numbers must be finite")
        return
    if type(value) is str:
        if len(value) > 8192:
            raise ValueError("observation text exceeds the supported size")
        return
    if type(value) not in {dict, list}:
        raise ValueError("observations may contain only JSON data")
    identity = id(value)
    if identity in ancestors:
        raise ValueError("cyclic observations are not supported")
    ancestors.add(identity)
    try:
        if isinstance(value, dict):
            if len(value) > 256 or any(
                not isinstance(key, str) or len(key) > 256 for key in value
            ):
                raise ValueError("observation mapping exceeds the supported size")
            for child in value.values():
                _validate_observation(child, depth + 1, ancestors)
        else:
            if len(value) > MAX_OBSERVATIONS:
                raise ValueError("observation list exceeds the supported size")
            for child in value:
                _validate_observation(child, depth + 1, ancestors)
    finally:
        ancestors.remove(identity)


def sentinel_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Summarize already-collected defensive observations without taking action."""
    if not isinstance(state, dict):
        raise ValueError("state must be an object")
    observations = state.get("observations", [])
    if not isinstance(observations, list) or len(observations) > MAX_OBSERVATIONS:
        raise ValueError("observations must be a list")
    _validate_observation(observations, 0, set())
    try:
        encoded_size = len(json.dumps(observations, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("observations are not safe JSON data") from error
    if encoded_size > MAX_OBSERVATION_BYTES:
        raise ValueError("observations exceed the maximum permitted size")
    return {"observations": observations, "agent": "sentinel", "read_only": True}


def _dry_run_plan(
    operation: str,
    target: str,
    *,
    dry_run: bool,
    approved: bool,
) -> dict[str, Any]:
    if dry_run is not True:
        raise ValueError("these nodes are locked to dry_run=True")
    if type(approved) is not bool:
        raise ValueError("approved must be a boolean")
    if not isinstance(target, str) or not target.strip() or len(target) > 512:
        raise ValueError("target must be a non-empty string of at most 512 characters")
    return {
        "operation": operation,
        "target": target,
        "dry_run": True,
        "approved": approved,
        "status": "dry_run_only" if approved else "approval_required",
        "side_effects_performed": False,
    }


def containment_node(
    target: str,
    *,
    dry_run: bool = True,
    approved: bool = False,
) -> dict[str, Any]:
    if not isinstance(target, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", target):
        raise ValueError("containment target must be an identifier")
    return _dry_run_plan("containment", target, dry_run=dry_run, approved=approved)


def auto_patcher_node(
    target: str,
    *,
    dry_run: bool = True,
    approved: bool = False,
) -> dict[str, Any]:
    return _dry_run_plan("patch_simulation", target, dry_run=dry_run, approved=approved)
