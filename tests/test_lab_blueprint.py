from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_PATH = ROOT / "lab" / "docker-compose.lab.yml"


def _walk(value: Any) -> Iterator[Any]:
    if isinstance(value, dict):
        yield value
        for key, child in value.items():
            yield str(key)
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)
    else:
        yield str(value)


def test_lab_compose_is_internal_and_hardened() -> None:
    compose = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
    assert isinstance(compose, dict)

    services = compose.get("services")
    networks = compose.get("networks")
    assert isinstance(services, dict) and set(services) == {"optimus-prime"}
    assert (
        isinstance(networks, dict)
        and networks["optimus-prime-lab-internal"]["internal"] is True
    )

    service = services["optimus-prime"]
    assert service["networks"] == ["optimus-prime-lab-internal"]
    assert service["user"] == "10001:10001"
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["pids_limit"] == 64
    assert service["mem_limit"] == "256m"
    assert service["cpus"] == 1.0
    assert "/tmp:rw,noexec,nosuid,size=16m" in service["tmpfs"]

    build = service["build"]
    context = (COMPOSE_PATH.parent / build["context"]).resolve()
    dockerfile = (context / build["dockerfile"]).resolve()
    assert dockerfile == ROOT / "packages" / "optimus-prime-sandbox" / "Dockerfile"

    flattened = list(_walk(compose))
    assert not any(isinstance(item, dict) and "volumes" in item for item in flattened)
    assert not any(isinstance(item, dict) and "ports" in item for item in flattened)
    assert not any(isinstance(item, dict) and item.get("privileged") is True for item in flattened)
    assert not any("docker.sock" in item.casefold() for item in flattened if isinstance(item, str))
    assert not any("0.0.0.0" in item for item in flattened if isinstance(item, str))
