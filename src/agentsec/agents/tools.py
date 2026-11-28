"""Tools the agents can call. Each wraps a deterministic function (tier 0: no model)."""

from __future__ import annotations

from pathlib import Path

from agentsec.agents.llm import Tool


def _schema(props: dict, required: list[str] | None = None) -> dict:
    # strict tool use: every property required, no extra properties
    return {"type": "object", "properties": props, "required": required or list(props),
            "additionalProperties": False}


_STR = {"type": "string"}


def knowledge_tools(kg) -> list[Tool]:
    return [
        Tool("get_technique", "Look up a MITRE ATT&CK technique by ID (revoked IDs resolve to their replacement).",
             _schema({"technique_id": _STR}),
             lambda technique_id: kg.technique(technique_id.strip().upper().removeprefix("TECHNIQUE:"))
             or f"No ATT&CK technique {technique_id}. Use search_techniques to find one."),
        Tool("search_techniques", "Search active ATT&CK techniques by keyword. platform: e.g. IaaS, or empty for any.",
             _schema({"text": _STR, "platform": _STR}),
             lambda text, platform: kg.search_techniques(text, platform or None)),
        Tool("techniques_for_aws_service", "ATT&CK techniques an AWS service protects against or detects.",
             _schema({"service": _STR}), lambda service: kg.techniques_for_aws_service(service)),
        Tool("compliance_for_prowler_check", "PCI DSS and DORA requirements mapped to a Prowler check ID.",
             _schema({"check_id": _STR}), lambda check_id: kg.compliance_for_prowler_check(check_id)),
        Tool("cve_context", "What the knowledge graph knows about a CVE: KEV status, techniques, CWE route.",
             _schema({"cve": _STR}), lambda cve: kg.cve_context(cve)),
    ]


def code_tools(root: Path, inventory, findings) -> list[Tool]:
    root = Path(root).resolve()

    def read_lines(file: str, start: int, end: int) -> str:
        path = (root / file).resolve()
        if root not in path.parents and path != root:
            raise ValueError("path outside the scanned repository")
        lines = path.read_text(errors="replace").splitlines()
        start, end = max(1, start), min(len(lines), end, start + 200)
        return "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))

    def list_resources(type_filter: str) -> list[dict]:
        return [{"address": r.address, "file": r.file, "lines": [r.start_line, r.end_line]}
                for r in inventory if not type_filter or type_filter in r.type]

    def scanner_findings(resource: str) -> list[dict]:
        return [f.to_dict() for f in findings if not resource or f.resource == resource]

    return [
        Tool("read_file_lines", "Read lines [start, end] of a file in the repository (max 200 lines).",
             _schema({"file": _STR, "start": {"type": "integer"}, "end": {"type": "integer"}}), read_lines),
        Tool("list_resources", "List Terraform resources with file and line range. type_filter may be empty.",
             _schema({"type_filter": _STR}), list_resources),
        Tool("scanner_findings", "Checkov findings, optionally for one resource address (empty for all).",
             _schema({"resource": _STR}), scanner_findings),
    ]
