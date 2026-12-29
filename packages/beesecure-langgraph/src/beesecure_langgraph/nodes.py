from __future__ import annotations

import re
from typing import Any


def sentinel_agent_node(state: dict[str, Any]) -> dict[str, Any]:
    """Summarize already-collected defensive observations without taking action."""
    if not isinstance(state, dict):
        raise ValueError("state must be an object")
    observations = state.get("observations", [])
    if not isinstance(observations, list):
        raise ValueError("observations must be a list")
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
