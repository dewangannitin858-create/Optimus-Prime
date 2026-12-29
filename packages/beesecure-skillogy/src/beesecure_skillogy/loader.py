from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

MAX_PLAYBOOK_BYTES = 64 * 1024
LEVELS = {"NORMAL", "DEEP", "EXTREME"}
OPERATING_SYSTEMS = {"windows", "linux", "macos"}
SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
ACTIONS = {"REPORT_AND_LOG", "ALERT_ADMIN", "FLAG_FOR_PATCH", "RECOMMEND_LOCKDOWN"}
KEYWORD_CODES = {"AUDIT_PORTS", "CHECK_SSL", "SCAN_DEFAULT_CREDS", "VERIFY_FIREWALL"}
_PLAYBOOK_KEYS = {"id", "name", "level", "target_os", "engine"}
_KEYWORD_KEYS = {"code", "description", "severity", "action"}


class PlaybookError(ValueError):
    """Raised when a playbook is unsafe or does not match the supported schema."""


def _read_bounded_text(path: Path) -> str:
    try:
        before = path.lstat()
    except OSError as error:
        raise PlaybookError("could not inspect playbook file") from error
    is_junction = getattr(path, "is_junction", lambda: False)
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or is_junction():
        raise PlaybookError("playbook must be a regular file, not a link")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise PlaybookError("could not safely open playbook file") from error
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
        ):
            raise PlaybookError("playbook file changed while it was being opened")
        if opened.st_size > MAX_PLAYBOOK_BYTES:
            raise PlaybookError("playbook exceeds the maximum permitted size")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            contents = stream.read(MAX_PLAYBOOK_BYTES + 1)
        if len(contents) > MAX_PLAYBOOK_BYTES:
            raise PlaybookError("playbook exceeds the maximum permitted size")
        return contents.decode("utf-8")
    except (OSError, UnicodeError) as error:
        raise PlaybookError(f"could not safely read playbook: {error}") from error
    finally:
        os.close(descriptor)


def _reject_duplicate_keys(contents: str) -> None:
    root = yaml.compose(contents, Loader=yaml.SafeLoader)
    visited: set[int] = set()

    def visit(node: Any) -> None:
        identity = id(node)
        if identity in visited:
            return
        visited.add(identity)
        if isinstance(node, MappingNode):
            keys: set[tuple[str, str]] = set()
            for key_node, value_node in node.value:
                if isinstance(key_node, ScalarNode):
                    if key_node.tag == "tag:yaml.org,2002:merge":
                        raise PlaybookError("YAML merge keys are not supported")
                    key = (key_node.tag, key_node.value)
                    if key in keys:
                        raise PlaybookError("duplicate YAML mapping key")
                    keys.add(key)
                visit(key_node)
                visit(value_node)
        elif isinstance(node, SequenceNode):
            for item in node.value:
                visit(item)

    if root is not None:
        visit(root)


def _validate_text(value: Any, field: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise PlaybookError(f"{field} must be a non-empty string of at most {maximum} characters")
    return value


def _validate_document(document: Any) -> dict[str, Any]:
    if not isinstance(document, dict) or set(document) != {"playbook", "keywords"}:
        raise PlaybookError("document must contain exactly 'playbook' and 'keywords'")

    playbook = document["playbook"]
    if not isinstance(playbook, dict) or set(playbook) != _PLAYBOOK_KEYS:
        raise PlaybookError("playbook must contain exactly the required metadata fields")

    _validate_text(playbook["id"], "playbook.id", maximum=80)
    _validate_text(playbook["name"], "playbook.name", maximum=160)
    level = _validate_text(playbook["level"], "playbook.level", maximum=16)
    if level not in LEVELS:
        raise PlaybookError(f"unknown playbook level: {level}")
    _validate_text(playbook["engine"], "playbook.engine", maximum=80)

    target_os = playbook["target_os"]
    if (
        not isinstance(target_os, list)
        or not target_os
        or any(not isinstance(item, str) or item not in OPERATING_SYSTEMS for item in target_os)
    ):
        raise PlaybookError("playbook.target_os must be a non-empty list of supported OS names")

    keywords = document["keywords"]
    if not isinstance(keywords, list) or not keywords or len(keywords) > 64:
        raise PlaybookError("keywords must be a non-empty list with at most 64 entries")
    seen_codes: set[str] = set()
    for index, keyword in enumerate(keywords):
        prefix = f"keywords[{index}]"
        if not isinstance(keyword, dict) or set(keyword) != _KEYWORD_KEYS:
            raise PlaybookError(f"{prefix} must contain exactly the required keyword fields")
        code = _validate_text(keyword["code"], f"{prefix}.code", maximum=64)
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", code):
            raise PlaybookError(f"{prefix}.code has invalid characters")
        if code not in KEYWORD_CODES or code in seen_codes:
            raise PlaybookError(f"{prefix}.code is unknown or duplicated")
        seen_codes.add(code)
        _validate_text(keyword["description"], f"{prefix}.description", maximum=500)
        severity = _validate_text(keyword["severity"], f"{prefix}.severity", maximum=16)
        action = _validate_text(keyword["action"], f"{prefix}.action", maximum=32)
        if severity not in SEVERITIES:
            raise PlaybookError(f"{prefix}.severity is unknown")
        if action not in ACTIONS:
            raise PlaybookError(f"{prefix}.action is unknown")
    return document


def load_playbook(
    path: str | Path = "normal-audit.yaml",
    *,
    playbooks_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Load a bounded YAML playbook located beneath the designated playbooks directory."""
    try:
        root = Path(playbooks_dir) if playbooks_dir is not None else Path.cwd() / "playbooks"
        root = root.resolve(strict=True)
        supplied = Path(path)
    except (OSError, TypeError, ValueError) as error:
        raise PlaybookError("playbook root or path is invalid") from error
    if ".." in str(path).replace("\\", "/").split("/"):
        raise PlaybookError("parent-directory traversal is not allowed")

    candidate = supplied if supplied.is_absolute() else root / supplied
    try:
        lexical_relative = candidate.relative_to(root)
    except ValueError as error:
        raise PlaybookError("playbook path must be beneath playbooks/") from error
    if not lexical_relative.parts:
        raise PlaybookError("playbook path must name a file beneath playbooks/")
    if any(":" in part or part.endswith((".", " ")) for part in lexical_relative.parts):
        raise PlaybookError("playbook path contains a Windows alternate-stream or ambiguous name")
    current = root
    for part in lexical_relative.parts:
        current = current / part
        is_junction = getattr(current, "is_junction", lambda: False)
        if current.is_symlink() or is_junction():
            raise PlaybookError("playbook path may not contain symlinks or junctions")
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError, RuntimeError) as error:
        raise PlaybookError("playbook path must resolve to a file under playbooks/") from error
    if not resolved.is_file():
        raise PlaybookError("playbook path must name a regular file")
    try:
        contents = _read_bounded_text(resolved)
        _reject_duplicate_keys(contents)
        parsed = yaml.safe_load(contents)
    except (yaml.YAMLError, RecursionError) as error:
        raise PlaybookError(f"could not safely read playbook: {error}") from error
    return _validate_document(parsed)
