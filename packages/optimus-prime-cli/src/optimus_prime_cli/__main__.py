from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from optimus_prime_doctor import (
    analyze_jsonl_events,
    audit_containers,
    export_static_report,
    generate_supply_chain_manifest,
)
from optimus_prime_skillogy import PlaybookError, load_playbook

from .diagnostics import audit_ports, check_ssl, validate_host, verify_firewall


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run local, read-only Optimus-Prime checks.")
    parser.add_argument("--playbook", default="normal-audit.yaml")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--ssl-host")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--sbom", action="store_true")
    parser.add_argument("--analyze-events", metavar="PATH")
    parser.add_argument("--audit-containers", nargs="?", const=".", metavar="PATH")
    parser.add_argument("--export-report", metavar="PATH")
    return parser


def run(playbook_path: str, host: str, ssl_host: str | None) -> dict[str, Any]:
    host = validate_host(host)
    validated_ssl_host = validate_host(ssl_host) if ssl_host is not None else host
    playbook = load_playbook(playbook_path)
    results: list[dict[str, Any]] = []
    for keyword in playbook["keywords"]:
        code = keyword["code"]
        if code == "AUDIT_PORTS":
            results.append(audit_ports(host))
        elif code == "CHECK_SSL":
            results.append(check_ssl(validated_ssl_host))
        elif code == "VERIFY_FIREWALL":
            results.append(verify_firewall())
        elif code == "SCAN_DEFAULT_CREDS":
            results.append(
                {
                    "check": code,
                    "status": "not_executed",
                    "detail": "Credential checks are not implemented.",
                    "read_only": True,
                }
            )
    return {
        "playbook_id": playbook["playbook"]["id"],
        "target": host,
        "results": results,
    }


def main() -> int:
    parser = _build_parser()
    arguments = parser.parse_args()
    if arguments.sbom:
        try:
            manifest = generate_supply_chain_manifest(Path.cwd())
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(json.dumps(manifest, sort_keys=True))
        return 0
    if arguments.analyze_events is not None:
        try:
            analysis = analyze_jsonl_events(arguments.analyze_events)
        except (OSError, ValueError) as error:
            sanitized = "".join(ch for ch in str(error) if 32 <= ord(ch) <= 126)[:200]
            parser.error(sanitized)
        print(json.dumps(analysis, sort_keys=True))
        return 0
    if arguments.audit_containers is not None:
        try:
            audit_report = audit_containers(arguments.audit_containers)
        except (OSError, ValueError) as error:
            sanitized = "".join(ch for ch in str(error) if 32 <= ord(ch) <= 126)[:200]
            parser.error(sanitized)
        print(json.dumps(audit_report, sort_keys=True))
        return 0
    if arguments.export_report is not None:
        try:
            export_summary = export_static_report(arguments.export_report, repo_root=Path.cwd())
        except (OSError, ValueError) as error:
            sanitized = "".join(ch for ch in str(error) if 32 <= ord(ch) <= 126)[:200]
            parser.error(sanitized)
        print(json.dumps(export_summary, sort_keys=True))
        return 0
    try:
        report = run(arguments.playbook, arguments.host, arguments.ssl_host)
    except (PlaybookError, ValueError) as error:
        parser.error(str(error))
    if arguments.as_json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"Optimus-Prime local audit: {report['playbook_id']}")
        for result in report["results"]:
            print(f"{result['check']}: {result.get('status', 'complete')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
