import pytest

from optimus_prime_cli.diagnostics import validate_host, verify_firewall
from optimus_prime_server import create_server


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_accepts_loopback_hosts(host: str) -> None:
    validated = validate_host(host)
    assert validated in {"127.0.0.1", "::1"}


@pytest.mark.parametrize(
    "host",
    ["example.com", "192.0.2.1", "127.0.0.1;whoami", "localhost/../etc", "", " 127.0.0.1"],
)
def test_rejects_non_loopback_or_injected_hosts(host: str) -> None:
    with pytest.raises(ValueError):
        validate_host(host)


def test_verify_firewall_handles_permission_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("optimus_prime_cli.diagnostics._firewall_command", lambda: ["firewall-tool"])

    def fail_with_permission(*args: object, **kwargs: object) -> None:
        raise PermissionError("access denied")

    monkeypatch.setattr("optimus_prime_cli.diagnostics.subprocess.run", fail_with_permission)
    result = verify_firewall()
    assert result["status"] == "permission_denied"
    assert result["read_only"] is True


def test_verify_firewall_does_not_confuse_inactive_with_active(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("optimus_prime_cli.diagnostics._firewall_command", lambda: ["firewall-tool"])
    result = type("Result", (), {"returncode": 0, "stdout": "Status: inactive", "stderr": ""})()
    monkeypatch.setattr("optimus_prime_cli.diagnostics.subprocess.run", lambda *args, **kwargs: result)
    assert verify_firewall()["status"] == "inactive_or_unknown"


@pytest.mark.parametrize("port", [0, -1, 65536, True])
def test_server_rejects_invalid_ports(port: int) -> None:
    with pytest.raises(ValueError, match="port"):
        create_server("t" * 32, port=port)


def test_server_rejects_non_loopback_bind_host() -> None:
    with pytest.raises(ValueError, match="loopback"):
        create_server("t" * 32, host="0.0.0.0")
