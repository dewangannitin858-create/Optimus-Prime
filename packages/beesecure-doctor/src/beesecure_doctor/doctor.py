from __future__ import annotations

import csv
import hashlib
import io
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class IntegrityResult:
    path: str
    expected_sha256: str
    actual_sha256: str
    matches: bool


def startup_entries() -> list[str]:
    candidates: list[Path] = []
    if sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming"))
        program_data = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
        candidates.extend(
            (
                appdata / "Microsoft/Windows/Start Menu/Programs/Startup",
                program_data / "Microsoft/Windows/Start Menu/Programs/StartUp",
            )
        )
    elif sys.platform == "darwin":
        candidates.extend(
            (
                Path.home() / "Library/LaunchAgents",
                Path("/Library/LaunchAgents"),
                Path("/Library/LaunchDaemons"),
            )
        )
    else:
        candidates.append(Path.home() / ".config/autostart")
    entries: list[str] = []
    for directory in candidates:
        try:
            entries.extend(str(entry) for entry in directory.iterdir())
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            continue
    return sorted(entries)


def list_processes() -> list[dict[str, str]]:
    if sys.platform.startswith("linux") and Path("/proc").is_dir():
        processes: list[dict[str, str]] = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                name = (entry / "comm").read_text(encoding="utf-8").strip()
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            processes.append({"pid": entry.name, "name": name})
        return processes

    command = ["tasklist", "/FO", "CSV", "/NH"] if sys.platform == "win32" else ["ps", "-axo", "pid=,comm="]
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=5)
    except (PermissionError, FileNotFoundError, subprocess.SubprocessError, OSError) as error:
        raise RuntimeError(f"could not read process listing: {error}") from error
    if result.returncode != 0:
        raise RuntimeError(f"process listing command failed with status {result.returncode}")
    if sys.platform == "win32":
        return [
            {"pid": row[1], "name": row[0]}
            for row in csv.reader(io.StringIO(result.stdout))
            if len(row) >= 2
        ]
    processes = []
    for line in result.stdout.splitlines():
        fields = line.strip().split(maxsplit=1)
        if len(fields) == 2:
            processes.append({"pid": fields[0], "name": fields[1]})
    return processes


def _sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"baseline target must be a regular, non-symlink file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_hash_baseline(paths: Iterable[str | Path]) -> dict[str, str]:
    baseline: dict[str, str] = {}
    for item in paths:
        path = Path(item)
        if path.is_symlink():
            raise ValueError(f"baseline target must not be a symlink: {path}")
        path = path.resolve(strict=True)
        baseline[str(path)] = _sha256(path)
    return baseline


def verify_hash_baseline(baseline: dict[str, str]) -> list[IntegrityResult]:
    if not isinstance(baseline, dict):
        raise ValueError("baseline must be a path-to-SHA-256 mapping")
    results: list[IntegrityResult] = []
    for raw_path, expected in baseline.items():
        if not isinstance(raw_path, str) or not isinstance(expected, str):
            raise ValueError("baseline keys and values must be strings")
        if len(expected) != 64 or any(character not in "0123456789abcdef" for character in expected):
            raise ValueError("baseline values must be lowercase SHA-256 hex digests")
        path = Path(raw_path)
        actual = _sha256(path)
        results.append(IntegrityResult(str(path), expected, actual, actual == expected))
    return results
