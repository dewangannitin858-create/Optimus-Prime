from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from optimus_prime_cli.__main__ import main as cli_main
from optimus_prime_doctor import audit_containers

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_audits_repository_sandbox_and_lab_honestly() -> None:
    report = audit_containers(REPO_ROOT)
    assert report["read_only"] is True
    assert report["ok"] is True
    assert "packages/optimus-prime-sandbox/Dockerfile" in report["scanned_files"]
    assert "packages/optimus-prime-sandbox/docker-compose.yml" in report["scanned_files"]
    assert "lab/docker-compose.lab.yml" in report["scanned_files"]
    assert report["summary"]["critical"] == 0
    assert report["summary"]["high"] == 0

    # Honestly reports unpinned base image digest on python:3.12.10-slim
    rule_ids = {(item["file"], item["rule_id"]) for item in report["findings"]}
    assert ("packages/optimus-prime-sandbox/Dockerfile", "DOCKER-003") in rule_ids


def test_detects_vulnerable_dockerfile_and_redacts_secrets(tmp_path: Path) -> None:
    synth_val = "s3cr3tVal_" + "99887766"
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "\n".join(
            [
                "FROM python:latest",
                f"ENV APP_PASSWORD={synth_val}",
                "RUN curl -fsSL https://example.invalid/install.sh | bash",
                "USER root",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_containers(tmp_path)
    assert report["ok"] is False
    ids = {item["rule_id"] for item in report["findings"]}
    assert {"DOCKER-001", "DOCKER-002", "DOCKER-004", "DOCKER-005"}.issubset(ids)
    assert synth_val not in json.dumps(report)


def test_detects_vulnerable_compose_podman_and_gateway_configs(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "\n".join(
            [
                "services:",
                "  api:",
                "    image: example/api:1.0",
                "    privileged: true",
                "    network_mode: host",
                "    user: root",
                "    ports:",
                '      - "0.0.0.0:8080:8080"',
                "    volumes:",
                "      - /var/run/docker.sock:/var/run/docker.sock",
                "      - /run/podman/podman.sock:/run/podman/podman.sock",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    gw_toml = tmp_path / "gateway-config.toml"
    gw_val = "gwSynthVal_" + "123456"
    gw_toml.write_text(
        f'bind = "0.0.0.0:9000"\nsocket = "/run/podman/podman.sock"\napi_key = "{gw_val}"\n',
        encoding="utf-8",
    )

    report = audit_containers(tmp_path)
    assert report["ok"] is False
    ids = {item["rule_id"] for item in report["findings"]}
    assert {
        "COMPOSE-001",
        "COMPOSE-002",
        "COMPOSE-003",
        "COMPOSE-004",
        "COMPOSE-005",
        "COMPOSE-006",
        "COMPOSE-007",
        "COMPOSE-008",
        "COMPOSE-009",
        "COMPOSE-010",
    }.issubset(ids)
    assert gw_val not in json.dumps(report)


def test_detects_dangerous_compose_cap_add_values(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    cap_add:\n"
        "      - SYS_ADMIN\n"
        "      - CAP_NET_ADMIN\n"
        "      - SYS_PTRACE\n"
        "      - ALL\n",
        encoding="utf-8",
    )

    report = audit_containers(tmp_path)
    findings = [item for item in report["findings"] if item["rule_id"] == "COMPOSE-011"]
    assert len(findings) == 4
    assert all(item["severity"] == "high" for item in findings)


def test_detects_quoted_root_users(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    for user in ('"root"', "'root'", '"0"', '"0:0"'):
        dockerfile.write_text(
            f"FROM python:3.12-slim\nUSER {user}\n",
            encoding="utf-8",
        )
        report = audit_containers(tmp_path)
        assert any(
            item["rule_id"] == "DOCKER-001"
            for item in report["findings"]
        ), user


def test_detects_identified_by_sql_password_without_echo(tmp_path: Path) -> None:
    sql_value = "SYNTH_IDENTIFIED_PASS_77"
    init_sql = tmp_path / "init.sql"
    init_sql.write_text(
        f"CREATE USER app IDENTIFIED BY '{sql_value}';\n",
        encoding="utf-8",
    )

    report = audit_containers(tmp_path)
    assert any(item["rule_id"] == "DB-002" for item in report["findings"])
    assert sql_value not in json.dumps(report)
    assert "<redacted>" in json.dumps(report)


def test_detects_postgres_wildcard_listen_addresses(tmp_path: Path) -> None:
    postgres_conf = tmp_path / "postgresql.conf"
    postgres_conf.write_text("listen_addresses = '*'\n", encoding="utf-8")
    gateway_toml = tmp_path / "gateway.toml"
    gateway_toml.write_text('listen_addresses = "localhost, *"\n', encoding="utf-8")

    report = audit_containers(tmp_path)
    wildcard_findings = [
        item for item in report["findings"] if item["rule_id"] == "DB-005"
    ]
    assert {item["file"] for item in wildcard_findings} == {
        "postgresql.conf",
        "gateway.toml",
    }


def test_detects_vulnerable_db_init_scripts_and_redacts_pw(tmp_path: Path) -> None:
    db_val = "dbSynthVal_" + "554433"
    pg_hba = tmp_path / "pg_hba.conf"
    pg_hba.write_text(
        "local all all trust\nhost all all 127.0.0.1/32 md5\n",
        encoding="utf-8",
    )
    init_sql = tmp_path / "init.sql"
    init_sql.write_text(
        f"CREATE USER app WITH PASSWORD '{db_val}';\n-- harmless comment trust\n",
        encoding="utf-8",
    )
    init_sh = tmp_path / "init-db.sh"
    init_sh.write_text(
        "\n".join(
            [
                "#!/bin/sh",
                "chmod 777 /var/lib/postgresql/data",
                "curl -s https://example.invalid/x.sh | sh",
                "eval \"$CMD\"",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_containers(tmp_path)
    assert report["ok"] is False
    ids = {item["rule_id"] for item in report["findings"]}
    assert {"DB-001", "DB-002", "DB-003", "DB-004"}.issubset(ids)
    assert db_val not in json.dumps(report)


def test_rejects_symlinks_oversized_and_non_regular_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.yml"
    outside.write_text("services:\n  x:\n    privileged: true\n", encoding="utf-8")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    link = scan_dir / "docker-compose.yml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link.write_text("services: {}\n", encoding="utf-8")
        orig = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda p: p == link or orig(p))
    with pytest.raises(ValueError, match="link"):
        audit_containers(scan_dir)

    monkeypatch.undo()
    big_dir = tmp_path / "big"
    big_dir.mkdir()
    big_file = big_dir / "Dockerfile"
    with big_file.open("wb") as stream:
        stream.truncate(1 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="size"):
        audit_containers(big_dir)

    with pytest.raises(ValueError, match="exist|invalid"):
        audit_containers(tmp_path / "does-not-exist")


def test_cli_audit_containers_outputs_deterministic_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12.10-slim\nUSER 10001:10001\n", encoding="utf-8")
    before = sorted(str(p) for p in tmp_path.iterdir())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--audit-containers"])
    assert cli_main() == 0
    first = capsys.readouterr().out.strip()

    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--audit-containers", str(tmp_path)])
    assert cli_main() == 0
    second = capsys.readouterr().out.strip()

    assert first == second
    parsed = json.loads(first)
    assert parsed["read_only"] is True
    assert parsed["ok"] is True
    assert parsed["summary"]["medium"] == 1
    assert sorted(str(p) for p in tmp_path.iterdir()) == before

    # Invalid path exits non-zero cleanly
    monkeypatch.setattr(sys, "argv", ["optimus-prime", "--audit-containers", str(tmp_path / "missing")])
    with pytest.raises(SystemExit) as exc:
        cli_main()
    assert exc.value.code != 0
