from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_CONFIG_BYTES = 16 * 1024
EXPECTED_GRAPHS = {
    "sentinel": "optimus_prime_langgraph.nodes:sentinel_agent_node",
    "containment": "optimus_prime_langgraph.nodes:containment_node",
    "auto_patcher": "optimus_prime_langgraph.nodes:auto_patcher_node",
}


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("graph configuration contains duplicate keys")
        result[key] = value
    return result


def validate_graph_config(config: Any) -> dict[str, Any]:
    if type(config) is not dict or set(config) != {"multitask_strategy", "graphs"}:
        raise ValueError("graph configuration has an unsupported schema")
    if config["multitask_strategy"] != "interrupt":
        raise ValueError("graph multitask strategy must remain interrupt")
    graphs = config["graphs"]
    if type(graphs) is not dict or graphs != EXPECTED_GRAPHS:
        raise ValueError("graph configuration contains unsupported node references")
    return config


def load_graph_config(path: str | Path | None = None) -> dict[str, Any]:
    config_path = Path(path) if path is not None else Path(__file__).with_name("optimus_prime_graph.json")
    try:
        if config_path.stat().st_size > MAX_CONFIG_BYTES:
            raise ValueError("graph configuration exceeds the maximum permitted size")
        raw = config_path.read_bytes()
        if len(raw) > MAX_CONFIG_BYTES:
            raise ValueError("graph configuration exceeds the maximum permitted size")
        parsed = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError(f"could not safely read graph configuration: {error}") from error
    return validate_graph_config(parsed)
