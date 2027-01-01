from __future__ import annotations

import os
import re
import stat
import tomllib
from pathlib import Path
from typing import Any

MAX_AUDIT_FILE_BYTES = 1 * 1024 * 1024
MAX_SCANNED_FILES = 256
_MAX_SNIPPET_LEN = 120

_EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "build",
    "dist",
    "node_modules",
    "private",
    "secrets",
}
_FORBIDDEN_SUFFIXES = (".pem", ".key", ".crt")

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
_URI_CREDS_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_CRED_PREFIX_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16})\b"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|pwd)"
)
_AUTHORIZATION_RE = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s,;]+")
_COOKIE_REDACTION_RE = re.compile(r"(?i)((?:set-)?cookie\s*:\s*[^=\s]+=)[^\s,;]+")
_ASSIGN_SECRET_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|pwd)[A-Za-z0-9_]*)\s*([:=])(?![-+?])\s*("[^"]*"|'[^']*'|[^\s;,]+)"""
)
_SQL_PASSWORD_RE = re.compile(
    r"""(?i)\b((?:with\s+)?password|identified\s+by)\s+(['"])([^'"]+)\2"""
)
_PIPE_TO_SHELL_RE = re.compile(
    r"""(?i)\b(?:curl|wget)\b[^|\r\n]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh)\b"""
)
_EVAL_RE = re.compile(r"""(?i)(?:^|[;&|]\s*)eval\s+""")
_CHMOD_777_RE = re.compile(r"""(?i)\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b""")
_PG_HBA_TRUST_RE = re.compile(r"""(?i)^(?:local|host(?:ssl|nossl)?)\s+\S+\s+\S+\s+(?:\S+\s+)?trust(?:\s|$)""")
_PG_HBA_MD5_RE = re.compile(r"""(?i)^(?:local|host(?:ssl|nossl)?)\s+\S+\s+\S+\s+(?:\S+\s+)?md5(?:\s|$)""")
_PG_TRUST_ENV_RE = re.compile(r"""(?i)\bPOSTGRES_HOST_AUTH_METHOD\s*[:=]\s*["']?trust["']?\b""")
_PORT_WILDCARD_RE = re.compile(r"""(?i)(?:0\.0\.0\.0|\[::\])(?::\d+)?""")
_HOST_NS_RE = re.compile(r"""(?i)^(network_mode|pid|ipc|userns_mode)\s*:\s*["']?host["']?\s*$""")
_PRIVILEGED_RE = re.compile(r"""(?i)^privileged\s*:\s*["']?true["']?\s*$""")
_ROOT_USER_RE = re.compile(r"""(?i)^(?:root|0)(?::(?:root|0|\S+))?$""")
_DANGEROUS_CAPABILITY_RE = re.compile(
    r"(?i)(?<![A-Z0-9_])(?:CAP_)?(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)(?![A-Z0-9_])"
)
_PG_LISTEN_ADDRESSES_RE = re.compile(
    r"""(?i)^listen_addresses\s*=\s*('[^']*'|"[^"]*"|[^#\s]+)\s*(?:#.*)?$"""
)
_DOCKER_SOCK_RE = re.compile(r"""(?i)\b(?:docker|podman)\.sock\b""")
_PLACEHOLDER_VALUES = {"", "change_me", "changeme", "example", "placeholder", "redacted", "none", "null"}


def _is_junction(path: Path) -> bool:
    check = getattr(path, "is_junction", None)
    return bool(check()) if callable(check) else False


def _is_placeholder(raw_value: str) -> bool:
    stripped = raw_value.strip().strip('"').strip("'")
    if not stripped:
        return True
    if stripped.startswith(("$", "${", "%(", "<")):
        return True
    lowered = stripped.casefold()
    return lowered in _PLACEHOLDER_VALUES or lowered.startswith("change_me")


def _redact_snippet(line: str) -> str:
    cleaned = _CONTROL_RE.sub("", line).strip()
    cleaned = _URI_CREDS_RE.sub(r"\1<redacted>@", cleaned)
    cleaned = _AUTHORIZATION_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _COOKIE_REDACTION_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _SQL_PASSWORD_RE.sub(r"\1 '<redacted>'", cleaned)
    cleaned = _ASSIGN_SECRET_RE.sub(r"\1\2<redacted>", cleaned)
    cleaned = _JWT_RE.sub("<jwt>", cleaned)
    cleaned = _CRED_PREFIX_RE.sub("<redacted>", cleaned)
    if len(cleaned) > _MAX_SNIPPET_LEN:
        return cleaned[: _MAX_SNIPPET_LEN - 3] + "..."
    return cleaned


def _add_finding(
    findings: list[dict[str, Any]],
    *,
    file_label: str,
    line: int,
    rule_id: str,
    severity: str,
    message: str,
    snippet: str = "",
) -> None:
    findings.append(
        {
            "file": file_label,
            "line": line,
            "rule_id": rule_id,
            "severity": severity,
            "message": message,
            "snippet": _redact_snippet(snippet) if snippet else "",
        }
    )


def _is_dockerfile(path: Path) -> bool:
    name = path.name
    return (
        name == "Dockerfile"
        or name.startswith("Dockerfile.")
        or name.endswith(".Dockerfile")
        or name == "Containerfile"
        or name.startswith("Containerfile.")
    )


def _is_compose_or_gateway_yaml(path: Path) -> bool:
    lowered = path.name.casefold()
    return path.suffix.casefold() in {".yml", ".yaml"} and any(
        token in lowered for token in ("compose", "podman", "gateway")
    )


def _is_gateway_toml(path: Path) -> bool:
    lowered = path.name.casefold()
    if lowered == "pyproject.toml":
        return False
    return path.suffix.casefold() == ".toml" and any(
        token in lowered for token in ("gateway", "podman", "container")
    )


def _is_db_init_script(path: Path) -> bool:
    return (
        path.name.casefold() in {"pg_hba.conf", "postgresql.conf"}
        or path.suffix.casefold() in {".sql", ".sh", ".bash"}
    )


def _is_candidate_file(path: Path) -> bool:
    lowered = path.name.casefold()
    if lowered == ".env" or lowered.startswith(".env.") or lowered.endswith(_FORBIDDEN_SUFFIXES):
        return False
    return (
        _is_dockerfile(path)
        or _is_compose_or_gateway_yaml(path)
        or _is_gateway_toml(path)
        or _is_db_init_script(path)
    )


def _read_confined_file(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root)
    except ValueError as error:
        raise ValueError("audit target escaped configured root directory") from error
    if any(part == ".." or ":" in part or part.endswith((".", " ")) for part in rel.parts):
        raise ValueError("audit target contains disallowed path segment")
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink() or _is_junction(current):
            raise ValueError("audit target may not contain symlinks or junctions")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError, RuntimeError) as error:
        raise ValueError("audit target must resolve within root directory") from error
    try:
        before = resolved.lstat()
    except OSError as error:
        raise ValueError("could not inspect audit target file") from error
    if not stat.S_ISREG(before.st_mode) or resolved.is_symlink() or _is_junction(resolved):
        raise ValueError("audit target must be a regular file, not a link")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(resolved, flags)
    except OSError as error:
        raise ValueError("could not safely open audit target file") from error
    try:
        opened = os.fstat(descriptor)
        after = resolved.lstat()
        identity_before = (before.st_dev, before.st_ino)
        identity_opened = (opened.st_dev, opened.st_ino)
        identity_after = (after.st_dev, after.st_ino)
        if (
            not stat.S_ISREG(opened.st_mode)
            or identity_before != identity_opened
            or identity_opened != identity_after
            or opened.st_nlink > 1
        ):
            raise ValueError("audit target changed or has multiple hard links")
        if opened.st_size > MAX_AUDIT_FILE_BYTES:
            raise ValueError("audit target file exceeds maximum permitted size")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_AUDIT_FILE_BYTES + 1)
        if len(raw) > MAX_AUDIT_FILE_BYTES:
            raise ValueError("audit target file exceeds maximum permitted size")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("audit target file must be valid UTF-8") from error
    finally:
        os.close(descriptor)


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    for index, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:index]
    return line


def _join_continuations(text: str) -> list[tuple[int, str]]:
    logical: list[tuple[int, str]] = []
    buffer = ""
    start_line = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.rstrip()
        if not buffer:
            start_line = idx
        if stripped.endswith("\\"):
            buffer += stripped[:-1].strip() + " "
        else:
            combined = (buffer + stripped).strip()
            logical.append((start_line, combined))
            buffer = ""
    if buffer:
        logical.append((start_line, buffer.strip()))
    return logical


def _audit_dockerfile(file_label: str, text: str, findings: list[dict[str, Any]]) -> None:
    stages: set[str] = set()
    user_entries: list[tuple[int, str]] = []
    for line_no, raw in _join_continuations(text):
        if not raw or raw.startswith("#"):
            continue
        parts = raw.split(None, 1)
        if len(parts) < 2:
            continue
        instruction, value = parts[0].upper(), parts[1].strip()
        if instruction == "FROM":
            tokens = value.split()
            image_tokens = [tok for tok in tokens if not tok.startswith("--")]
            if not image_tokens:
                continue
            image = image_tokens[0]
            if len(image_tokens) >= 3 and image_tokens[1].upper() == "AS":
                stages.add(image_tokens[2].casefold())
            lowered_img = image.casefold()
            if lowered_img == "scratch" or lowered_img in stages:
                continue
            if "@sha256:" not in lowered_img:
                base = image.split("@", 1)[0]
                last_segment = base.rsplit("/", 1)[-1]
                if ":" not in last_segment or last_segment.endswith(":latest"):
                    _add_finding(
                        findings,
                        file_label=file_label,
                        line=line_no,
                        rule_id="DOCKER-002",
                        severity="high",
                        message="Container base image uses ':latest' or omits an explicit tag.",
                        snippet=raw,
                    )
                else:
                    _add_finding(
                        findings,
                        file_label=file_label,
                        line=line_no,
                        rule_id="DOCKER-003",
                        severity="medium",
                        message="Container base image is not pinned to an immutable @sha256 digest.",
                        snippet=raw,
                    )
        elif instruction == "USER":
            user_entries.append((line_no, value.split()[0].strip("\"'")))
        elif instruction == "RUN":
            if _PIPE_TO_SHELL_RE.search(value):
                _add_finding(
                    findings,
                    file_label=file_label,
                    line=line_no,
                    rule_id="DOCKER-004",
                    severity="high",
                    message="Remote script piped directly into a shell during image build.",
                    snippet=raw,
                )
        elif instruction in {"ENV", "ARG"}:
            for match in _ASSIGN_SECRET_RE.finditer(value):
                key, _, assigned = match.groups()
                if not _is_placeholder(assigned):
                    _add_finding(
                        findings,
                        file_label=file_label,
                        line=line_no,
                        rule_id="DOCKER-005",
                        severity="high",
                        message=f"Potential secret exposed via {instruction} ({key}).",
                        snippet=f"{instruction} {key}=<redacted>",
                    )
    if not user_entries:
        _add_finding(
            findings,
            file_label=file_label,
            line=0,
            rule_id="DOCKER-001",
            severity="high",
            message="Dockerfile does not specify a non-root USER instruction.",
        )
    else:
        final_line, final_user = user_entries[-1]
        if _ROOT_USER_RE.match(final_user):
            _add_finding(
                findings,
                file_label=file_label,
                line=final_line,
                rule_id="DOCKER-001",
                severity="high",
                message="Final container USER resolves to root/UID 0.",
                snippet=f"USER {final_user}",
            )


def _audit_compose_yaml(file_label: str, text: str, findings: list[dict[str, Any]]) -> None:
    services: dict[str, dict[str, Any]] = {}
    in_services = False
    services_indent = -1
    service_indent: int | None = None
    current_service: str | None = None
    current_key: str | None = None
    current_key_indent: int | None = None

    def add_capability_finding(line_no: int) -> None:
        _add_finding(
            findings,
            file_label=file_label,
            line=line_no,
            rule_id="COMPOSE-011",
            severity="high",
            message="Dangerous Linux capability added to a container.",
        )

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        no_comment = _strip_inline_comment(raw_line).rstrip()
        if not no_comment.strip():
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        stripped = no_comment.strip()

        # Global high-signal line checks (also covers gateway YAML without services:)
        if _PRIVILEGED_RE.match(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-001",
                severity="critical",
                message="Privileged container mode is enabled.",
                snippet=stripped,
            )
        ns_match = _HOST_NS_RE.match(stripped)
        if ns_match:
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-002",
                severity="high",
                message=f"Host namespace sharing enabled ({ns_match.group(1)}: host).",
                snippet=stripped,
            )
        if _DOCKER_SOCK_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-003",
                severity="critical",
                message="Docker or Podman socket mount exposes host container control.",
                snippet=stripped,
            )
        if _PORT_WILDCARD_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-004",
                severity="high",
                message="Wildcard non-loopback network binding (0.0.0.0 or [::]) detected.",
                snippet=stripped,
            )
        if re.match(r"""(?i)^user\s*:\s*["']?(?:root|0)(?::\S+)?["']?\s*$""", stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-009",
                severity="high",
                message="Service configures root/UID 0 execution user.",
                snippet=stripped,
            )
        for match in _ASSIGN_SECRET_RE.finditer(stripped):
            key, _, assigned = match.groups()
            if not _is_placeholder(assigned) and not stripped.startswith(("cap_drop", "security_opt")):
                _add_finding(
                    findings,
                    file_label=file_label,
                    line=line_no,
                    rule_id="COMPOSE-010",
                    severity="high",
                    message=f"Potential hardcoded secret in container/gateway config ({key}).",
                    snippet=f"{key}=<redacted>",
                )

        # Track Compose service blocks for missing hardening controls
        if stripped == "services:":
            in_services = True
            services_indent = indent
            service_indent = None
            current_service = None
            current_key = None
            continue
        if in_services and indent <= services_indent and not stripped.startswith("-"):
            in_services = False
            current_service = None
            current_key = None
            continue
        if not in_services:
            continue
        if stripped.endswith(":") and not stripped.startswith("-"):
            key_name = stripped[:-1].strip()
            if service_indent is None or indent == service_indent:
                service_indent = indent
                current_service = key_name
                current_key = None
                current_key_indent = None
                services[current_service] = {
                    "line": line_no,
                    "read_only": False,
                    "cap_drop_all": False,
                    "no_new_priv": False,
                    "pids_limit": False,
                    "resource_limits": False,
                }
                continue
            if current_service is not None and indent > service_indent:
                if current_key_indent is None or indent <= current_key_indent:
                    current_key = key_name
                    current_key_indent = indent
                elif key_name == "limits":
                    services[current_service]["resource_limits"] = True
                continue
        if current_service is None or service_indent is None or indent <= service_indent:
            continue
        svc = services[current_service]
        if ":" in stripped and not stripped.startswith("-"):
            key_part, val_part = stripped.split(":", 1)
            k = key_part.strip().casefold()
            v = val_part.strip().casefold()
            current_key = k
            current_key_indent = indent
            if k == "cap_add" and _DANGEROUS_CAPABILITY_RE.search(v):
                add_capability_finding(line_no)
            if k == "read_only" and v == "true":
                svc["read_only"] = True
            elif k == "cap_drop" and "all" in v:
                svc["cap_drop_all"] = True
            elif k == "security_opt" and "no-new-privileges:true" in v:
                svc["no_new_priv"] = True
            elif k == "pids_limit" and v:
                svc["pids_limit"] = True
            elif k in {"mem_limit", "cpus", "memory"} and v:
                svc["resource_limits"] = True
        elif stripped.startswith("-") and current_key is not None:
            item = stripped[1:].strip().strip('"').strip("'").casefold()
            if current_key == "cap_drop" and item == "all":
                svc["cap_drop_all"] = True
            elif current_key == "cap_add" and _DANGEROUS_CAPABILITY_RE.search(item):
                add_capability_finding(line_no)
            elif current_key == "security_opt" and item == "no-new-privileges:true":
                svc["no_new_priv"] = True

    for name, svc in sorted(services.items()):
        line_no = svc["line"]
        if not svc["read_only"]:
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-005",
                severity="medium",
                message=f"Service '{name}' does not set read_only: true.",
            )
        if not svc["cap_drop_all"]:
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-006",
                severity="medium",
                message=f"Service '{name}' does not drop ALL Linux capabilities.",
            )
        if not svc["no_new_priv"]:
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-007",
                severity="medium",
                message=f"Service '{name}' does not set no-new-privileges:true.",
            )
        if not svc["pids_limit"] or not svc["resource_limits"]:
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="COMPOSE-008",
                severity="medium",
                message=f"Service '{name}' is missing pids_limit or CPU/memory resource limits.",
            )


def _audit_gateway_toml(file_label: str, text: str, findings: list[dict[str, Any]]) -> None:
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        _add_finding(
            findings,
            file_label=file_label,
            line=0,
            rule_id="GATEWAY-000",
            severity="medium",
            message="TOML gateway config could not be parsed cleanly.",
        )
        return

    def walk(node: Any, prefix: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                if key.casefold() == "privileged" and value is True:
                    _add_finding(
                        findings,
                        file_label=file_label,
                        line=0,
                        rule_id="COMPOSE-001",
                        severity="critical",
                        message=f"Privileged mode enabled at '{path}'.",
                    )
                if isinstance(value, str):
                    if key.casefold() == "listen_addresses":
                        addresses = value.strip().strip("\"'").split(",")
                        if any(address.strip() == "*" for address in addresses):
                            _add_finding(
                                findings,
                                file_label=file_label,
                                line=0,
                                rule_id="DB-005",
                                severity="high",
                                message="Postgres listen_addresses includes a wildcard bind.",
                                snippet=f"{path} = {value}",
                            )
                    if _DOCKER_SOCK_RE.search(value):
                        _add_finding(
                            findings,
                            file_label=file_label,
                            line=0,
                            rule_id="COMPOSE-003",
                            severity="critical",
                            message=f"Container socket reference found at '{path}'.",
                            snippet=f"{path} = {value}",
                        )
                    if _PORT_WILDCARD_RE.search(value) or value.strip() == "::":
                        _add_finding(
                            findings,
                            file_label=file_label,
                            line=0,
                            rule_id="COMPOSE-004",
                            severity="high",
                            message=f"Wildcard non-loopback bind found at '{path}'.",
                            snippet=f"{path} = {value}",
                        )
                    if _SENSITIVE_KEY_RE.search(key) and not _is_placeholder(value):
                        _add_finding(
                            findings,
                            file_label=file_label,
                            line=0,
                            rule_id="COMPOSE-010",
                            severity="high",
                            message=f"Potential hardcoded secret at '{path}'.",
                            snippet=f"{path} = <redacted>",
                        )
                else:
                    walk(value, path)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, f"{prefix}[{index}]")

    walk(parsed, "")


def _audit_db_init(file_label: str, text: str, findings: list[dict[str, Any]], *, is_sql: bool) -> None:
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or (is_sql and stripped.startswith("--")):
            continue
        listen_match = _PG_LISTEN_ADDRESSES_RE.match(stripped)
        if listen_match:
            addresses = listen_match.group(1).strip("\"'").split(",")
            if any(address.strip() == "*" for address in addresses):
                _add_finding(
                    findings,
                    file_label=file_label,
                    line=line_no,
                    rule_id="DB-005",
                    severity="high",
                    message="Postgres listen_addresses includes a wildcard bind.",
                    snippet="listen_addresses = '*'",
                )
        if _PG_HBA_TRUST_RE.search(stripped) or _PG_TRUST_ENV_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="DB-001",
                severity="high",
                message="Weak Postgres 'trust' authentication allows passwordless access.",
                snippet=stripped,
            )
        elif _PG_HBA_MD5_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="DB-001",
                severity="medium",
                message="Legacy Postgres 'md5' auth detected; prefer scram-sha-256.",
                snippet=stripped,
            )
        sql_match = _SQL_PASSWORD_RE.search(stripped)
        if sql_match and not _is_placeholder(sql_match.group(3)):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="DB-002",
                severity="high",
                message="Hardcoded database password detected in init script.",
                snippet=stripped,
            )
        else:
            for match in _ASSIGN_SECRET_RE.finditer(stripped):
                key, _, assigned = match.groups()
                if not _is_placeholder(assigned):
                    _add_finding(
                        findings,
                        file_label=file_label,
                        line=line_no,
                        rule_id="DB-002",
                        severity="high",
                        message=f"Potential hardcoded credential in init script ({key}).",
                        snippet=f"{key}=<redacted>",
                    )
        if _PIPE_TO_SHELL_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="DB-003",
                severity="high",
                message="Remote script piped directly into a shell.",
                snippet=stripped,
            )
        elif not is_sql and _EVAL_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="DB-003",
                severity="high",
                message="Dynamic shell 'eval' detected in init script.",
                snippet=stripped,
            )
        if _CHMOD_777_RE.search(stripped):
            _add_finding(
                findings,
                file_label=file_label,
                line=line_no,
                rule_id="DB-004",
                severity="high",
                message="Overly permissive 'chmod 777' / 'a+rwx' detected.",
                snippet=stripped,
            )


def _audit_single_file(path: Path, root: Path, file_label: str, findings: list[dict[str, Any]]) -> None:
    text = _read_confined_file(path, root)
    if _is_dockerfile(path):
        _audit_dockerfile(file_label, text, findings)
    elif _is_compose_or_gateway_yaml(path):
        _audit_compose_yaml(file_label, text, findings)
    elif _is_gateway_toml(path):
        _audit_gateway_toml(file_label, text, findings)
    elif _is_db_init_script(path):
        _audit_db_init(file_label, text, findings, is_sql=path.suffix.casefold() == ".sql")


def _collect_targets(root: Path) -> list[Path]:
    targets: list[Path] = []
    for current_dir, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(current_dir)
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname.casefold() in _EXCLUDED_DIRS:
                continue
            sub = base / dirname
            if sub.is_symlink() or _is_junction(sub):
                raise ValueError("audit directory contains a symlink or junction")
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs
        for filename in sorted(filenames):
            candidate = base / filename
            if not _is_candidate_file(candidate):
                continue
            if candidate.is_symlink() or _is_junction(candidate):
                raise ValueError("audit target file may not be a symlink or junction")
            targets.append(candidate)
            if len(targets) > MAX_SCANNED_FILES:
                raise ValueError("audit target exceeds maximum scanned file count")
    return sorted(targets, key=lambda item: item.relative_to(root).as_posix())


def audit_containers(target_path: str | Path = ".") -> dict[str, Any]:
    """Statically audit local Dockerfile, Compose/Podman/gateway, and DB-init files."""
    raw = Path(target_path)
    if raw.is_symlink() or _is_junction(raw):
        raise ValueError("audit path may not be a symlink or junction")
    try:
        resolved = raw.resolve(strict=True)
    except (OSError, TypeError, ValueError) as error:
        raise ValueError("audit path does not exist or is invalid") from error

    findings: list[dict[str, Any]] = []
    scanned_files: list[str] = []
    if resolved.is_file():
        file_label = resolved.name
        scanned_files.append(file_label)
        _audit_single_file(resolved, resolved.parent, file_label, findings)
    elif resolved.is_dir():
        for target in _collect_targets(resolved):
            label = target.relative_to(resolved).as_posix()
            scanned_files.append(label)
            _audit_single_file(target, resolved, label, findings)
    else:
        raise ValueError("audit path must be a regular file or directory")

    findings.sort(key=lambda item: (item["file"], item["line"], item["rule_id"]))
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        counts[item["severity"]] += 1
    return {
        "ok": counts["critical"] == 0 and counts["high"] == 0,
        "scanned_files": scanned_files,
        "findings": findings,
        "summary": {
            "total": len(findings),
            **counts,
        },
        "read_only": True,
    }
