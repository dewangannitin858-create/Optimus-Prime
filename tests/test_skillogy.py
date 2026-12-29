from pathlib import Path

import pytest

from optimus_prime_skillogy import PlaybookError, deep_interface, extreme_interface, load_playbook

ROOT = Path(__file__).resolve().parents[1]


def test_loads_repository_normal_audit_playbook() -> None:
    document = load_playbook("normal-audit.yaml", playbooks_dir=ROOT / "playbooks")
    assert document["playbook"]["level"] == "NORMAL"
    assert len(document["keywords"]) == 4


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("playbook: [", "could not safely read"),
        ("playbook: {}", "document must contain exactly"),
        (
            "playbook:\n  id: x\n  name: x\n  level: NORMAL\n  target_os: [linux]\n"
            "keywords: []\n",
            "exactly the required metadata fields",
        ),
    ],
)
def test_rejects_malformed_or_incomplete_playbooks(
    tmp_path: Path, content: str, message: str
) -> None:
    folder = tmp_path / "playbooks"
    folder.mkdir()
    (folder / "bad.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(PlaybookError, match=message):
        load_playbook("bad.yaml", playbooks_dir=folder)


def test_rejects_unknown_level(tmp_path: Path) -> None:
    source = (ROOT / "playbooks" / "normal-audit.yaml").read_text(encoding="utf-8")
    folder = tmp_path / "playbooks"
    folder.mkdir()
    (folder / "bad.yaml").write_text(source.replace('"NORMAL"', '"UNKNOWN"'), encoding="utf-8")
    with pytest.raises(PlaybookError, match="unknown playbook level"):
        load_playbook("bad.yaml", playbooks_dir=folder)


def test_rejects_path_traversal(tmp_path: Path) -> None:
    playbooks = tmp_path / "playbooks"
    playbooks.mkdir()
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "passwd").write_text("not a real system file", encoding="utf-8")
    with pytest.raises(PlaybookError, match="traversal"):
        load_playbook("../../etc/passwd", playbooks_dir=playbooks)


def test_rejects_oversized_playbook(tmp_path: Path) -> None:
    folder = tmp_path / "playbooks"
    folder.mkdir()
    (folder / "large.yaml").write_bytes(b"x" * 65537)
    with pytest.raises(PlaybookError, match="maximum permitted size"):
        load_playbook("large.yaml", playbooks_dir=folder)


@pytest.mark.parametrize("interface", [deep_interface, extreme_interface])
def test_advanced_interfaces_are_inert(interface) -> None:
    result = interface()
    assert result["status"] == "interface_only"
    assert result["read_only"] is True
    assert result["actions_available"] is False
