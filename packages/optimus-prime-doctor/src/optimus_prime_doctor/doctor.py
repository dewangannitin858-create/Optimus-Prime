from __future__ import annotations

import csv
import hashlib
import io
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable

MAX_HASH_FILE_BYTES = 64 * 1024 * 1024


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


def _confined_path(raw_path: str | Path, root_dir: str | Path) -> Path:
    if not isinstance(raw_path, (str, Path)):
        raise ValueError("baseline paths must be strings or pathlib paths")
    supplied = Path(raw_path)
    if ".." in supplied.parts:
        raise ValueError("parent-directory traversal is not allowed")
    root = Path(root_dir).resolve(strict=True)
    candidate = supplied if supplied.is_absolute() else root / supplied
    try:
        relative = candidate.relative_to(root)
    except ValueError as error:
        raise ValueError("baseline path must remain beneath its root directory") from error
    current = root
    for part in relative.parts:
        current = current / part
        is_junction = getattr(current, "is_junction", lambda: False)
        if current.is_symlink() or is_junction():
            raise ValueError("baseline paths may not contain symlinks or junctions")
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as error:
        raise ValueError("baseline path must resolve beneath its root directory") from error
    if resolved == root:
        raise ValueError("baseline path must name a file below the root directory")
    return resolved


def _open_regular_file(path: Path) -> BinaryIO:
    try:
        before = path.lstat()
    except OSError as error:
        raise ValueError(f"could not inspect baseline file: {path}") from error
    if not stat.S_ISREG(before.st_mode):
        raise ValueError(f"baseline target must be a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"could not safely open baseline file: {path}") from error
    try:
        opened = os.fstat(descriptor)
        after = path.lstat()
        identity_before = (before.st_dev, before.st_ino)
        identity_opened = (opened.st_dev, opened.st_ino)
        identity_after = (after.st_dev, after.st_ino)
        if (
            not stat.S_ISREG(opened.st_mode)
            or identity_before != identity_opened
            or identity_opened != identity_after
            or opened.st_nlink > 1
        ):
            raise ValueError("baseline file changed or has multiple hard links")
        if opened.st_size > MAX_HASH_FILE_BYTES:
            raise ValueError("baseline file exceeds the maximum permitted size")
        return os.fdopen(descriptor, "rb")
    except (OSError, ValueError):
        os.close(descriptor)
        raise


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    total = 0
    with _open_regular_file(path) as stream:
        for chunk in iter(lambda: stream.read(64 * 1024), b""):
            total += len(chunk)
            if total > MAX_HASH_FILE_BYTES:
                raise ValueError("baseline file grew beyond the maximum permitted size")
            digest.update(chunk)
    return digest.hexdigest()


def create_hash_baseline(
    paths: Iterable[str | Path],
    *,
    root_dir: str | Path,
) -> dict[str, str]:
    if isinstance(paths, (str, bytes)):
        raise ValueError("paths must be an iterable of file paths")
    baseline: dict[str, str] = {}
    for item in paths:
        path = _confined_path(item, root_dir)
        baseline[str(path)] = _sha256(path)
    return baseline


def verify_hash_baseline(
    baseline: dict[str, str],
    *,
    root_dir: str | Path,
) -> list[IntegrityResult]:
    if not isinstance(baseline, dict):
        raise ValueError("baseline must be a path-to-SHA-256 mapping")
    results: list[IntegrityResult] = []
    for raw_path, expected in baseline.items():
        if not isinstance(raw_path, str) or not isinstance(expected, str):
            raise ValueError("baseline keys and values must be strings")
        if len(expected) != 64 or any(character not in "0123456789abcdef" for character in expected):
            raise ValueError("baseline values must be lowercase SHA-256 hex digests")
        path = _confined_path(raw_path, root_dir)
        actual = _sha256(path)
        results.append(IntegrityResult(str(path), expected, actual, actual == expected))
    return results
