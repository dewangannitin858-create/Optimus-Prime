from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

from optimus_prime_cli.__main__ import main as cli_main
from optimus_prime_doctor import (
    generate_supply_chain_manifest,
    verify_supply_chain_manifest,
)
from optimus_prime_doctor.sbom import SCHEMA_VERSION


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _create_temp_repo(root: Path) -> dict[str, bytes]:
    files = {
        "pyproject.toml": b'[project]\nname = "optimus-prime"\nversion = "0.1.0"\n',
        ".github/workflows/ci.yml": b"name: CI\npermissions:\n  contents: read\n",
        "packages/optimus-prime-sandbox/Dockerfile": b"FROM python:3.12.10-slim\nUSER 10001:10001\n",
        "packages/optimus-prime-sandbox/docker-compose.yml": b"services:\n  app:\n    read_only: true\n",
        "lab/docker-compose.lab.yml": b"services:\n  app:\n    read_only: true\n",
        "playbooks/normal-audit.yaml": b"playbook:\n  id: OPT-NORM-001\n",
    }
    for rel_path, content in files.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return files


def test_manifest_is_deterministic_and_matches_sha256(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    files = _create_temp_repo(repo)

    first = generate_supply_chain_manifest(repo)
    second = generate_supply_chain_manifest(repo)

    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["schema_version"] == SCHEMA_VERSION
    assert isinstance(first["python_version"], str) and first["python_version"]

    expected_hashes = {rel: _sha256(data) for rel, data in sorted(files.items())}
    assert list(first["critical_files"].keys()) == sorted(files.keys())
    assert first["critical_files"] == expected_hashes

    package_keys = [(item["name"].casefold(), item["version"]) for item in first["packages"]]
    assert package_keys == sorted(package_keys)
    assert len(package_keys) == len(set(package_keys))


def test_verify_detects_modified_missing_and_swapped_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_temp_repo(repo)
    baseline = generate_supply_chain_manifest(repo)

    clean = verify_supply_chain_manifest(repo, baseline)
    assert clean == {"ok": True, "modified": [], "missing": [], "added": []}

    # Modify a critical file
    (repo / "pyproject.toml").write_bytes(b'[project]\nname = "optimus-prime"\nversion = "0.1.1"\n')
    modified = verify_supply_chain_manifest(repo, baseline)
    assert modified == {"ok": False, "modified": ["pyproject.toml"], "missing": [], "added": []}

    # Delete a critical file
    (repo / "lab/docker-compose.lab.yml").unlink()
    missing = verify_supply_chain_manifest(repo, baseline)
    assert missing == {
        "ok": False,
        "modified": ["pyproject.toml"],
        "missing": ["lab/docker-compose.lab.yml"],
        "added": [],
    }

    # Swap playbook file for a differently named playbook
    (repo / "playbooks/normal-audit.yaml").unlink()
    (repo / "playbooks/extra-audit.yaml").write_bytes(b"playbook:\n  id: OPT-EXTRA-001\n")
    swapped = verify_supply_chain_manifest(repo, baseline)
    assert swapped == {
        "ok": False,
        "modified": ["pyproject.toml"],
        "missing": ["lab/docker-compose.lab.yml", "playbooks/normal-audit.yaml"],
        "added": ["playbooks/extra-audit.yaml"],
    }


def test_manifest_excludes_sensitive_dirs_and_rejects_forbidden_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_temp_repo(repo)
    for rel_path in (
        ".env",
        ".env.local",
        "private/notes.md",
        "private/plan.yaml",
        "secrets/local.key",
        "certs/dev.pem",
    ):
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("synthetic-placeholder", encoding="utf-8")

    manifest = generate_supply_chain_manifest(repo)
    assert all(
        not any(marker in path for marker in (".env", "private/", "secrets/", ".key", ".pem"))
        for path in manifest["critical_files"]
    )

    dummy_digest = "0" * 64
    for bad_path in (".env", "private/notes.md", "../outside.txt", "playbooks/a.yaml::$DATA"):
        with pytest.raises(ValueError):
            verify_supply_chain_manifest(repo, {"critical_files": {bad_path: dummy_digest}})

    (repo / "playbooks/.env.yaml").write_text("ignored: true\n", encoding="utf-8")
    with pytest.raises(ValueError):
        generate_supply_chain_manifest(repo)


def test_manifest_rejects_symlink_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _create_temp_repo(repo)
    outside = tmp_path / "outside.yaml"
    outside.write_bytes(b"outside: true\n")
    link = repo / "playbooks/escape.yaml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link.write_bytes(b"placeholder: true\n")
        original_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda candidate: candidate == link or original_is_symlink(candidate),
        )
    with pytest.raises(ValueError):
        generate_supply_chain_manifest(repo)


def test_manifest_rejects_resolved_escape_and_symlinked_playbooks_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _create_temp_repo(repo)
    outside = tmp_path / "outside.toml"
    outside.write_bytes(b"outside = true\n")
    target = repo / "pyproject.toml"
    original_resolve = Path.resolve

    def simulated_escape(path: Path, *args: object, **kwargs: object) -> Path:
        if path == target:
            return outside
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", simulated_escape)
    with pytest.raises(ValueError):
        generate_supply_chain_manifest(repo)

    monkeypatch.setattr(Path, "resolve", original_resolve)
    playbooks_dir = repo / "playbooks"
    original_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda candidate: candidate == playbooks_dir or original_is_symlink(candidate),
    )
    with pytest.raises(ValueError):
        generate_supply_chain_manifest(repo)


def test_verify_rejects_invalid_expected_manifest_schema(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _create_temp_repo(repo)
    valid_digest = "a" * 64
    for bad_expected in (
        "not-a-dict",
        {},
        {"critical_files": {"pyproject.toml": "A" * 64}},
        {"critical_files": {"pyproject.toml": "short"}},
        {"critical_files": {"playbooks\\normal-audit.yaml": valid_digest}},
    ):
        with pytest.raises(ValueError):
            verify_supply_chain_manifest(repo, bad_expected)  # type: ignore[arg-type]


def test_cli_sbom_flag_outputs_valid_deterministic_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = tmp_path / "repo"
    files = _create_temp_repo(repo)
    before = sorted(str(p.relative_to(repo)) for p in repo.rglob("*"))
    monkeypatch.chdir(repo)

    outputs: list[str] = []
    for argv in (["optimus-prime", "--sbom"], ["optimus-prime", "--sbom", "--json"]):
        monkeypatch.setattr(sys, "argv", argv)
        assert cli_main() == 0
        outputs.append(capsys.readouterr().out.strip())

    assert outputs[0] == outputs[1]
    parsed = json.loads(outputs[0])
    assert parsed["schema_version"] == SCHEMA_VERSION
    assert parsed["critical_files"] == {rel: _sha256(data) for rel, data in sorted(files.items())}

    after = sorted(str(p.relative_to(repo)) for p in repo.rglob("*"))
    assert after == before
