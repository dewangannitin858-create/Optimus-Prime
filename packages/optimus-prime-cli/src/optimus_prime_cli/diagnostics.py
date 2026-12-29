from __future__ import annotations

import ipaddress
import shutil
import socket
import ssl
import subprocess
import sys
from typing import Any

AUDIT_PORTS = (22, 53, 80, 443, 445, 3389, 8000)


def validate_host(host: str) -> str:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("host must be a non-empty loopback address")
    if any(character in host for character in "\r\n\t/\\@?#%"):
        raise ValueError("host contains disallowed characters")
    if host.casefold() == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError("only localhost or a loopback IP address is permitted") from error
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not address.is_loopback:
        raise ValueError("only localhost or a loopback IP address is permitted")
    return str(address)


def audit_ports(host: str) -> dict[str, Any]:
    target = validate_host(host)
    open_ports: list[int] = []
    for port in AUDIT_PORTS:
        try:
            with socket.create_connection((target, port), timeout=0.25):
                open_ports.append(port)
        except (ConnectionRefusedError, TimeoutError, OSError):
            continue
    return {"check": "AUDIT_PORTS", "host": target, "open_tcp_ports": open_ports, "read_only": True}


def check_ssl(host: str) -> dict[str, Any]:
    target = validate_host(host)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        with socket.create_connection((target, 443), timeout=1.5) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=target) as secure_socket:
                version = secure_socket.version()
                negotiated = secure_socket.cipher()
        cipher_name = negotiated[0] if negotiated else ""
        weak_markers = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")
        status = (
            "valid"
            if version in {"TLSv1.2", "TLSv1.3"}
            and not any(marker in cipher_name.upper() for marker in weak_markers)
            else "invalid_or_weak"
        )
        return {
            "check": "CHECK_SSL",
            "host": target,
            "status": status,
            "tls_version": version,
            "cipher": cipher_name,
            "read_only": True,
        }
    except (OSError, ssl.SSLError, TimeoutError) as error:
        return {
            "check": "CHECK_SSL",
            "host": target,
            "status": "unavailable_or_invalid",
            "detail": str(error)[:200],
            "read_only": True,
        }


def _firewall_command() -> list[str] | None:
    if sys.platform == "win32":
        executable = shutil.which("netsh")
        return [executable, "advfirewall", "show", "allprofiles", "state"] if executable else None
    if sys.platform == "darwin":
        executable = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        return [executable, "--getglobalstate"] if shutil.which(executable) else None
    executable = shutil.which("ufw")
    if executable:
        return [executable, "status"]
    executable = shutil.which("firewall-cmd")
    return [executable, "--state"] if executable else None


def verify_firewall() -> dict[str, Any]:
    command = _firewall_command()
    if command is None:
        return {"check": "VERIFY_FIREWALL", "status": "unavailable", "read_only": True}
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except PermissionError as error:
        return {
            "check": "VERIFY_FIREWALL",
            "status": "permission_denied",
            "detail": str(error)[:200],
            "read_only": True,
        }
    except (FileNotFoundError, subprocess.SubprocessError, OSError) as error:
        return {
            "check": "VERIFY_FIREWALL",
            "status": "unavailable",
            "detail": str(error)[:200],
            "read_only": True,
        }

    output = f"{result.stdout}\n{result.stderr}".strip()
    if result.returncode != 0:
        status = "permission_denied" if "permission" in output.casefold() or "access is denied" in output.casefold() else "unavailable"
    else:
        lines = {
            " ".join(line.casefold().split()).rstrip(".")
            for line in output.splitlines()
            if line.strip()
        }
        active_states = {"on", "state on", "status: active", "active", "running", "firewall is enabled"}
        inactive_states = {
            "off",
            "state off",
            "status: inactive",
            "inactive",
            "not running",
            "firewall is disabled",
        }
        if lines & active_states:
            status = "active"
        elif lines & inactive_states:
            status = "inactive_or_unknown"
        else:
            status = "inactive_or_unknown"
    return {
        "check": "VERIFY_FIREWALL",
        "status": status,
        "detail": output[:300],
        "read_only": True,
    }
