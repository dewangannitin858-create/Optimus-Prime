from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .container_audit import audit_containers
from .sbom import generate_supply_chain_manifest

_PLACEHOLDER = "__OPTIMUS_REPORT_JSON__"
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
_WINDOWS_RESERVED_NAME_RE = re.compile(
    r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", re.IGNORECASE
)


def _is_junction(path: Path) -> bool:
    check = getattr(path, "is_junction", None)
    return bool(check()) if callable(check) else False


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        return _CONTROL_RE.sub("", value)
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, dict):
        return {
            _CONTROL_RE.sub("", str(key)): _sanitize_value(child)
            for key, child in value.items()
        }
    return value


def _safe_embedded_json(payload: dict[str, Any]) -> str:
    sanitized = _sanitize_value(payload)
    encoded = json.dumps(sanitized, sort_keys=True, ensure_ascii=True)
    return (
        encoded.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_static_report_html(payload: dict[str, Any], template_html: str) -> str:
    """Render an XSS-safe, strict-CSP static HTML report from structured payload data."""
    if not isinstance(payload, dict):
        raise ValueError("report payload must be a dictionary")
    if _PLACEHOLDER not in template_html:
        raise ValueError("report template is missing its data placeholder")
    return template_html.replace(_PLACEHOLDER, _safe_embedded_json(payload), 1)


def _validate_output_path(output_path: str | Path) -> Path:
    raw_str = str(output_path)
    if not raw_str or raw_str != raw_str.strip() or "\x00" in raw_str:
        raise ValueError("report output path is invalid")
    if ".." in raw_str.replace("\\", "/").split("/"):
        raise ValueError("parent-directory traversal is not allowed in report output path")
    target = Path(output_path)
    if target.suffix.casefold() != ".html":
        raise ValueError("report output path must end with .html")
    for idx, part in enumerate(target.parts):
        if idx == 0 and len(target.drive) == 2 and part in {target.drive, target.drive + "\\", target.drive + "/"}:
            continue
        if ":" in part:
            raise ValueError("report output path contains a Windows alternate data stream")
        if part.endswith((".", " ")):
            raise ValueError("report output path contains ambiguous trailing characters")
        windows_base = part.split(".", 1)[0].rstrip(" .")
        if _WINDOWS_RESERVED_NAME_RE.fullmatch(windows_base):
            raise ValueError("report output path contains a reserved Windows device name")
    if target.is_symlink() or _is_junction(target):
        raise ValueError("report output path may not be a symlink or junction")
    if target.exists() and target.is_dir():
        raise ValueError("report output path must be a file, not a directory")
    for sibling_name in ("report.css", "report.js"):
        sibling = target.parent / sibling_name
        if sibling.is_symlink() or _is_junction(sibling):
            raise ValueError("report asset destination may not be a symlink or junction")
    return target


def _write_regular_file(path: Path, content: str) -> None:
    if path.is_symlink() or _is_junction(path):
        raise ValueError("refusing to write through a symlink or junction")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(path, flags, 0o600)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink > 1:
            raise ValueError("refusing to overwrite non-regular or hard-linked file")
        data = content.encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("report write made no progress")
            view = view[written:]
    finally:
        os.close(descriptor)


def _find_assets_dir(repo_root: Path, assets_dir: str | Path | None) -> Path:
    if assets_dir is not None:
        return Path(assets_dir).resolve(strict=True)
    candidate = repo_root / "assets"
    if candidate.is_dir():
        return candidate.resolve(strict=True)
    package_fallback = Path(__file__).resolve().parents[4] / "assets"
    if package_fallback.is_dir():
        return package_fallback.resolve(strict=True)
    raise ValueError("could not locate assets directory for static report templates")


def export_static_report(
    output_path: str | Path,
    *,
    repo_root: str | Path = ".",
    assets_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a strict-CSP offline HTML report summarizing container audit and SBOM data."""
    target = _validate_output_path(output_path)
    root = Path(repo_root).resolve(strict=True)
    resolved_assets = _find_assets_dir(root, assets_dir)

    template = (resolved_assets / "report-template.html").read_text(encoding="utf-8")
    css = (resolved_assets / "report.css").read_text(encoding="utf-8")
    js = (resolved_assets / "report.js").read_text(encoding="utf-8")

    container_report = audit_containers(root)
    sbom_report = generate_supply_chain_manifest(root)
    payload = {
        "container_audit": container_report,
        "sbom": sbom_report,
    }
    html = render_static_report_html(payload, template)

    target.parent.mkdir(parents=True, exist_ok=True)
    _write_regular_file(target, html)
    _write_regular_file(target.parent / "report.css", css)
    _write_regular_file(target.parent / "report.js", js)

    return {
        "exported": True,
        "output": str(target),
        "finding_count": container_report["summary"]["total"],
        "critical_file_count": len(sbom_report["critical_files"]),
        "read_only_scan": True,
    }
