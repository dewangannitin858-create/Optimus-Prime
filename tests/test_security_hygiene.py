from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SCAN_SUFFIXES = {".py", ".toml", ".yaml", ".yml", ".json", ".dockerfile"}


def _source_files() -> list[Path]:
    excluded = {".git", ".venv", "__pycache__", "build", "dist"}
    return [
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and not any(part in excluded for part in path.relative_to(ROOT).parts)
        and (path.suffix.lower() in SCAN_SUFFIXES or path.name == "Dockerfile")
    ]


def test_repository_source_security_hygiene() -> None:
    files = _source_files()
    contents = {path: path.read_text(encoding="utf-8", errors="replace") for path in files}
    forbidden = [
        "shell" + "=" + "True",
        "eval" + "(",
        "ex" + "ec" + "(",
        "pick" + "le",
        "yaml." + "load" + "(",
        "os." + "system",
        "subprocess." + "Popen",
        "__" + "import__",
        "importlib." + "import_module",
        "yaml." + "full_load",
        "yaml." + "unsafe_load",
        "mar" + "shal",
        "shel" + "ve",
        "tempfile." + "mktemp",
        "verify=" + "False",
    ]
    for path, content in contents.items():
        for marker in forbidden:
            assert marker not in content, f"forbidden source pattern in {path.relative_to(ROOT)}"

    source_code = "\n".join(
        content for path, content in contents.items() if path.suffix.lower() in {".py", ".toml", ".yaml", ".yml", ".json"}
    )
    excluded_service_name = "telemetry" + "-" + "gateway"
    assert excluded_service_name not in source_code
    markdown_files = list(ROOT.rglob("*.md"))
    markdown_mentions = [
        path
        for path in markdown_files
        if excluded_service_name in path.read_text(encoding="utf-8", errors="replace")
    ]
    assert markdown_mentions == [ROOT / "docs" / "reverse-map.md"]
    secret_assignment = re.compile(
        r"(?i)\b(?:api[_-]?token|api[_-]?key|secret[_-]?key|password)\s*=\s*['\"](?!CHANGE_ME)[^'\"]{12,}['\"]"
    )
    for path, content in contents.items():
        assert not secret_assignment.search(content), f"possible hardcoded secret in {path.relative_to(ROOT)}"
