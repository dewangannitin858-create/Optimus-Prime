from collections.abc import Callable

import json
from pathlib import Path

import pytest

from optimus_prime_langgraph import auto_patcher_node, containment_node
from optimus_prime_langgraph.nodes import sentinel_agent_node


@pytest.mark.parametrize("node", [containment_node, auto_patcher_node])
def test_remediation_nodes_are_dry_run_only(
    node: Callable[..., dict[str, object]],
) -> None:
    with pytest.raises(ValueError, match="dry_run=True"):
        node("local-item", dry_run=False)
    plan = node("local-item")
    assert plan["dry_run"] is True
    assert plan["side_effects_performed"] is False
    assert plan["status"] == "approval_required"


def test_approval_does_not_enable_side_effects() -> None:
    plan = containment_node("local-item", approved=True)
    assert plan["status"] == "dry_run_only"
    assert plan["side_effects_performed"] is False


def test_sentinel_rejects_invalid_observations() -> None:
    with pytest.raises(ValueError):
        sentinel_agent_node({"observations": "unexpected"})


def test_graph_configuration_uses_interrupt_strategy() -> None:
    path = (
        Path(__file__).resolve().parents[1]
        / "packages"
        / "optimus-prime-langgraph"
        / "src"
        / "optimus_prime_langgraph"
        / "optimus_prime_graph.json"
    )
    graph = json.loads(path.read_text(encoding="utf-8"))
    assert graph["multitask_strategy"] == "interrupt"
    assert set(graph["graphs"]) == {"sentinel", "containment", "auto_patcher"}
