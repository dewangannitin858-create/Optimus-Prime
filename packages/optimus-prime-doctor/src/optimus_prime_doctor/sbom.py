from __future__ import annotations

import hashlib
import hmac
import importlib.metadata
import os
import platform
import re
import stat
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "optimus-prime.supply-chain/v1"
MAX_CRITICAL_FILE_BYTES = 16 * 1024 * 1024

CRITICAL_RELATIVE_PATHS = (
    "pyproject.toml",
    ".github/workflows/ci.yml",
    "packages/optimus-prime-sandbox/Dockerfile",
    "packages/optimus-prime-sandbox/docker-compose.yml",
    "lab/docker-compose.lab.yml",
)

_FORBIDDEN_PARTS = {".env", "private", "secrets"}
_FORBIDDEN_SUFFIXES = (".pem", ".key", ".crt")
_ENCODED_SEPARATOR_RE = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
_WINDOWS_RESERVED_NAME_RE = re.compile(
    r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", re.IGNORECASE
)


def _is_junction(path: Path) -> bool:
    check = getattr(path, "is_junction", None)
    return bool(check()) if callable(check) else False


def _validate_relative_path(relative_path: str) -> tuple[str, ...]:
    if not isinstance(relative_path, str) or not relative_path or relative_path != relative_path.strip():
        raise ValueError("manifest path must be a non-empty relative string")
    if "\x00" in relative_path:
        raise ValueError("manifest path contains a null byte")
    if _ENCODED_SEPARATOR_RE.search(relative_path):
        raise ValueError("manifest path contains an encoded separator")
    normalized = relative_path.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized:
        raise ValueError("manifest path must be relative without drive or stream markers")
    parts = tuple(normalized.split("/"))
    if any(not part or part in {".", ".."} for part in parts):
        raise ValueError("manifest path contains traversal or empty segments")
    if any(part.endswith((".", " ")) for part in parts):
        raise ValueError("manifest path contains an ambiguous trailing character")
    for part in parts:
        windows_base = part.split(".", 1)[0].rstrip(" .")
        if _WINDOWS_RESERVED_NAME_RE.fullmatch(windows_base):
            raise ValueError("manifest path contains a reserved Windows device name")
        lowered = part.casefold()
        if (
            lowered in _FORBIDDEN_PARTS
            or lowered.startswith(".env.")
            or lowered.endswith(_FORBIDDEN_SUFFIXES)
        ):
            raise ValueError("manifest refuses to inspect sensitive or private paths")
    return parts


def _resolve_repo_root(repo_root: str | Path) -> Path:
    try:
        root = Path(repo_root).resolve(strict=True)
    except (OSError, TypeError, ValueError) as error:
        raise ValueError("repository root must be an existing directory") from error
    if not root.is_dir():
        raise ValueError("repository root must be a directory")
    return root


def _confined_target(root: Path, relative_path: str) -> Path | None:
    parts = _validate_relative_path(relative_path)
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink() or _is_junction(current):
            raise ValueError("critical file path may not traverse symlinks or junctions")
    try:
        resolved = current.resolve(strict=True)
    except FileNotFoundError:
        return None
    except (OSError, RuntimeError) as error:
        raise ValueError("could not resolve critical file path safely") from error
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise ValueError("critical file path escaped repository root") from error
    if resolved == root:
        raise ValueError("critical file path must name a file below repository root")
    return resolved


def _hash_regular_file(path: Path) -> str:
    try:
        before = path.lstat()
    except OSError as error:
        raise ValueError("could not inspect critical file") from error
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or _is_junction(path):
        raise ValueError("critical file must be a regular file, not a link")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError("could not safely open critical file") from error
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
            raise ValueError("critical file changed or has multiple hard links")
        if opened.st_size > MAX_CRITICAL_FILE_BYTES:
            raise ValueError("critical file exceeds the maximum permitted size")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                total += len(chunk)
                if total > MAX_CRITICAL_FILE_BYTES:
                    raise ValueError("critical file grew beyond the maximum permitted size")
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, ValueError):
        raise
    finally:
        os.close(descriptor)


def _discover_critical_paths(root: Path) -> list[str]:
    discovered = set(CRITICAL_RELATIVE_PATHS)
    playbooks_dir = root / "playbooks"
    if playbooks_dir.is_symlink() or _is_junction(playbooks_dir):
        raise ValueError("playbooks directory may not be a symlink or junction")
    if playbooks_dir.exists():
        if not playbooks_dir.is_dir():
            raise ValueError("playbooks path must be a directory")
        for entry in sorted(playbooks_dir.iterdir(), key=lambda item: item.name):
            if entry.suffix != ".yaml":
                continue
            rel = f"playbooks/{entry.name}"
            _validate_relative_path(rel)
            if entry.is_symlink() or _is_junction(entry):
                raise ValueError("playbook file may not be a symlink or junction")
            discovered.add(rel)
    return sorted(discovered)


def _installed_packages() -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    packages: list[dict[str, str]] = []
    for distribution in importlib.metadata.distributions():
        raw_name = distribution.metadata.get("Name")
        raw_version = distribution.version
        if not isinstance(raw_name, str) or not isinstance(raw_version, str):
            continue
        name = raw_name.strip()
        version = raw_version.strip()
        if not name or not version:
            continue
        key = (name.casefold(), version)
        if key in seen:
            continue
        seen.add(key)
        packages.append({"name": name, "version": version})
    packages.sort(key=lambda item: (item["name"].casefold(), item["version"]))
    return packages


def generate_supply_chain_manifest(repo_root: str | Path) -> dict[str, Any]:
    """Generate a deterministic local supply-chain manifest of packages and critical files."""
    root = _resolve_repo_root(repo_root)
    critical_files: dict[str, str] = {}
    for relative_path in _discover_critical_paths(root):
        target = _confined_target(root, relative_path)
        if target is None:
            continue
        critical_files[relative_path] = _hash_regular_file(target)
    return {
        "schema_version": SCHEMA_VERSION,
        "python_version": platform.python_version(),
        "packages": _installed_packages(),
        "critical_files": critical_files,
    }


def _validate_expected_files(expected: Any) -> dict[str, str]:
    if not isinstance(expected, dict):
        raise ValueError("expected manifest must be a dictionary")
    raw_files = expected.get("critical_files")
    if not isinstance(raw_files, dict):
        raise ValueError("expected manifest must contain a critical_files mapping")
    validated: dict[str, str] = {}
    for raw_path, digest in raw_files.items():
        if not isinstance(raw_path, str) or not isinstance(digest, str):
            raise ValueError("expected critical_files keys and digests must be strings")
        parts = _validate_relative_path(raw_path)
        canonical_path = "/".join(parts)
        if canonical_path != raw_path:
            raise ValueError("expected critical_files paths must use canonical POSIX format")
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError("expected critical_files digests must be lowercase SHA-256 hex")
        validated[canonical_path] = digest
    return validated


def verify_supply_chain_manifest(
    repo_root: str | Path,
    expected: dict[str, Any],
) -> dict[str, Any]:
    """Compare current critical-file SHA-256 digests against an expected manifest."""
    expected_files = _validate_expected_files(expected)
    current = generate_supply_chain_manifest(repo_root)
    current_files = current["critical_files"]
    missing = sorted(path for path in expected_files if path not in current_files)
    added = sorted(path for path in current_files if path not in expected_files)
    modified = sorted(
        path
        for path in expected_files
        if path in current_files
        and not hmac.compare_digest(expected_files[path], current_files[path])
    )
    return {
        "ok": not (missing or added or modified),
        "modified": modified,
        "missing": missing,
        "added": added,
    }
